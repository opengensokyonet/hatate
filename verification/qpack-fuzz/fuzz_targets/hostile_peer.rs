//! Fuzz a whole endpoint, HTTP with extended CONNECT, HTTP Datagrams and
//! WebTransport, in either role, against a peer that keeps no rule on any of
//! its streams and datagrams, and that repeats what it does thousands of
//! times.
//!
//! The other targets say exactly what comes of each octet of one part. This
//! one checks what has to hold whatever the peer does, with all parts at once:
//!
//! - the endpoint does not panic, and its tasks come to rest;
//! - the connection fails only with a code that something the peer sent
//!   allows, and does fail where a rule leaves no choice;
//! - the endpoint ends streams with codes that are defined for that;
//! - as long as the connection lives, a request that keeps the rules is
//!   answered, whatever hangs on the other streams;
//! - the endpoint holds a bounded amount of memory for each open stream, and
//!   little once all streams are over, and never allocates what a length only
//!   claims;
//! - the end of the connection wakes every task, and nothing is left of it.
//!
//! The first octet of the input has options: the role (1), a peer that sends
//! no SETTINGS of itself (2), a decoder stream that takes a few octets (4), and
//! few streams that the endpoint may open (8). The second is the length of the
//! script of the application, which follows. Then come the steps.
#![no_main]
#![feature(impl_trait_in_assoc_type)]

#[path = "hostile_peer/application.rs"]
mod application;
#[path = "hostile_peer/codes.rs"]
mod codes;
mod hostile;
#[path = "hostile_peer/memory.rs"]
mod memory;
#[path = "hostile_peer/peer.rs"]
mod peer;

use std::rc::Rc;

use application::{Common, Selected, serve};
use hatate_connection::{
    ConnectionConfig, ConnectionDriver, error::ConnectionEnd, test_support::memory_layers,
};
use hatate_wire::Role;
use hostile::{Endpoint, Input};
use libfuzzer_sys::fuzz_target;
use nitori_hetero::list::list;
use peer::Peer;

#[global_allocator]
static ALLOCATOR: memory::Marking = memory::Marking;

/// How many steps an input makes at most, with those it repeats.
const STEPS: usize = 4096;
/// The operations of [`Peer::step`], and one that repeats.
const OPERATIONS: u8 = 26;

/// The most octets that an endpoint holds without a stream: 64 KiB of
/// datagrams for requests to come, a dynamic table of 4 KiB in each direction,
/// and its tree and tables.
const IDLE: usize = 128 << 10;
/// The most that it holds more for each stream and each task: a queue of 64 KiB
/// of datagrams, a payload of 64 KiB, a section of 16 KiB, and its records.
const FOR_EACH: usize = 160 << 10;
/// The most that it holds once all streams are over.
const REST: usize = 64 << 10;
/// What the driver keeps besides for each stream of the peer that was open at
/// once: a slot, which it fills again. One takes 160 octets, in lists that
/// double, and 56 on its own.
const SLOT: usize = 2 * 160 + 56;
/// The largest single allocation: a payload of 64 KiB, which is the most that
/// the endpoint reads as one, and what is kept with it.
const LARGEST: usize = 96 << 10;
/// What a list of the tasks that wait, or of those to wake, adds to it for each
/// task, and one of streams for each stream: an entry has 80 octets, and a list
/// that grows doubles.
const ENTRY: usize = 160;
/// What the list of requests that wait for the application adds to it for each:
/// an entry has about 300 octets, and the list doubles.
const UNACCEPTED: usize = 640;
/// What the endpoint holds for a stream that the application did not accept.
/// A request took 412 octets when it was measured, with 1531 of them.
const WAITING: usize = 4 << 10;

fuzz_target!(|data: &[u8]| {
    let before = memory::live();
    memory::take_largest();
    run(Input(data));
    assert_eq!(memory::live(), before, "nothing is left of the connection");
});

fn run(mut input: Input<'_>) {
    let options = input.byte();
    let (client, server) = memory_layers();
    let (role, own, other) = if options & 1 == 0 {
        (Role::Server, server, client)
    } else {
        (Role::Client, client, server)
    };
    let before = memory::live();
    let mut endpoint = memory::running(|| {
        let driver = ConnectionDriver::<Selected>::with_settings(
            own.clone(),
            role,
            ConnectionConfig::default(),
            list![
                (),
                hatate_connection_extended_connect::Settings::default(),
                hatate_connection_datagram::Config::default(),
                hatate_connection_web_transport::Config::default(),
            ],
        );
        Endpoint::new(own.clone(), driver)
    });
    let common = Rc::new(Common {
        spawner: endpoint.spawner.clone(),
        ..Common::default()
    });
    let count = usize::from(input.byte() % 32);
    common.script.borrow_mut().extend(input.bytes(count));
    let mut peer = Peer::new(role, other, own, endpoint.handle.clone(), common.clone());
    if options & 4 != 0 {
        peer.hold_decoder_stream(&mut endpoint, usize::from(options >> 4));
    }
    if options & 8 != 0 {
        peer.limit_streams(4);
    }
    if options & 2 == 0 {
        peer.send_settings();
        peer.open_critical(2);
        peer.open_critical(3);
    }
    if role == Role::Server {
        endpoint.spawn(serve(endpoint.handle.clone(), common.clone()));
    }
    peer.settle(&mut endpoint);

    let (mut listed, mut most) = (0, 0);
    let mut check = |peer: &mut Peer, endpoint: &mut Endpoint<Selected>| {
        peer.settle(endpoint);
        let streams = peer.open() + endpoint.waiting();
        // Those that waited can all have been woken, and the streams have ended.
        let before_step = core::mem::replace(&mut listed, streams);
        let limit = LARGEST + ENTRY * before_step.max(streams) + UNACCEPTED * peer.unaccepted;
        let largest = memory::take_largest();
        assert!(largest <= limit, "{largest} over {limit}");
        let held = memory::live() - before;
        most = most.max(peer.open_of_peer());
        let accepted = streams - peer.not_accepted();
        let limit = IDLE + FOR_EACH * accepted + WAITING * peer.unaccepted;
        assert!(held <= limit, "{held} for {accepted}, {}", peer.unaccepted);
        let ended = ended(peer, endpoint);
        if !ended {
            peer.expected.end_step();
        }
        ended
    };
    let mut steps = 0;
    let mut done: Vec<&[u8]> = Vec::new();
    while !input.is_empty() && steps < STEPS && endpoint.end.is_none() {
        let start = input.0;
        let operation = input.byte() % OPERATIONS;
        if operation + 1 == OPERATIONS {
            let last = usize::from(input.byte() % 4) + 1;
            let again = done[done.len().saturating_sub(last)..].to_vec();
            'repeated: for _ in 0..input.byte() {
                for octets in &again {
                    steps += 1;
                    let mut input = Input(octets);
                    let operation = input.byte() % OPERATIONS;
                    peer.step(&mut endpoint, &mut input, operation);
                    if check(&mut peer, &mut endpoint) || steps >= STEPS {
                        break 'repeated;
                    }
                }
            }
            continue;
        }
        steps += 1;
        peer.step(&mut endpoint, &mut input, operation);
        done.push(&start[..start.len() - input.0.len()]);
        check(&mut peer, &mut endpoint);
    }

    peer.go_on();
    peer.settle(&mut endpoint);
    ended(&mut peer, &endpoint);
    if endpoint.end.is_none() && peer.answers {
        peer.exchange(&mut endpoint);
        ended(&mut peer, &endpoint);
    }
    if endpoint.end.is_none() {
        // No task waits for a stream that the endpoint may not open.
        peer.lift_limits();
        peer.settle(&mut endpoint);
        // All streams end, and the application lets go of them.
        let kept = peer.give_all_up();
        peer.settle(&mut endpoint);
        if common.holding.get() == 0 && !peer.can_wait() && !ended(&mut peer, &endpoint) {
            // The one of a server that accepts requests.
            let left = usize::from(role == Role::Server);
            assert_eq!(
                endpoint.waiting(),
                left,
                "the end of a stream wakes its tasks"
            );
        }
        endpoint.drop_tasks();
        common.clear();
        if role == Role::Server {
            endpoint.spawn(serve(endpoint.handle.clone(), common.clone()));
        }
        peer.settle(&mut endpoint);
        if !ended(&mut peer, &endpoint) {
            let held = memory::live() - before;
            let rest = REST + kept + SLOT * most;
            assert!(held <= rest, "{held} without a stream");
            if peer.answers {
                peer.exchange(&mut endpoint);
                if !ended(&mut peer, &endpoint) {
                    peer.block_too_many(&mut endpoint);
                    ended(&mut peer, &endpoint);
                }
            }
        }
    }
    if endpoint.end.is_some() {
        assert_eq!(
            endpoint.waiting(),
            common.holding.get(),
            "the end wakes every task"
        );
    }
    common.clear();
}

/// Whether the connection ended, which it does only for a reason.
fn ended(peer: &mut Peer, endpoint: &Endpoint<Selected>) -> bool {
    match &endpoint.end {
        None => {
            assert!(!peer.expected.fails, "no failure: {:?}", peer.expected);
            return false;
        }
        Some(ConnectionEnd::Failed { error }) => assert!(
            peer.expected.allows(error.code()),
            "{error:?}, {:?}",
            peer.expected
        ),
        Some(ConnectionEnd::LayerEnded { .. }) => assert!(peer.closed),
        Some(ConnectionEnd::Closed { .. }) => assert!(peer.closed_here),
        Some(end) => panic!("{end:?}"),
    }
    true
}
