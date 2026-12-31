//! The reserved settings and error codes that a connection sends, as its
//! policy chooses them (RFC 9114 §7.2.4.1, §8.1).
mod common;

use std::{
    cell::Cell,
    future::Future as _,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll, Waker},
};

use common::poll_once;
use hatate_connection::{
    ConnectionChoices, ConnectionConfig, ConnectionCore, ConnectionHandle, QpackConfig,
    ReservedValuePolicy,
    test_support::{MemoryBidirectionalStream, MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode, registry::ReservedValue};
use sakuya_var_int::VarInt;

/// The default choices with the policy `V` for reserved values.
struct With<V>(V);

impl<V: ReservedValuePolicy + 'static> ConnectionChoices for With<V> {
    type Layer = MemoryLayer;
    type ReservedValuePolicy = V;
}

type Shared<V> = Rc<hatate_connection::test_support::Driven<With<V>>>;

fn server<V: ReservedValuePolicy + 'static>(policy: V) -> (Shared<V>, MemoryLayer) {
    let (peer, own) = memory_layers();
    let config = ConnectionConfig::<With<V>> {
        qpack: QpackConfig::default(),
        reserved_values: policy,
    };
    let driver = ConnectionCore::with_config(own, Role::Server, config);
    (
        Rc::new(hatate_connection::test_support::Driven::new(driver)),
        peer,
    )
}

fn settle<V: ReservedValuePolicy + 'static>(shared: &Shared<V>) {
    for _ in 0..30 {
        let polled = Pin::new(&mut *shared.driver()).poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(polled, Poll::Pending);
    }
}

/// What the endpoint wrote on its control stream.
fn control_start(peer: &MemoryLayer) -> Vec<u8> {
    let control = peer.accept_unidirectional().expect("the control stream");
    control.read_available()
}

struct Settings(Vec<(ReservedValue, VarInt)>);

impl ReservedValuePolicy for Settings {
    fn settings(&mut self) -> impl IntoIterator<Item = (ReservedValue, VarInt)> {
        self.0.drain(..)
    }
}

#[test]
fn reserved_settings_follow_the_others_and_a_repeated_one_is_left_out() {
    let [a, b] = [0, 1].map(ReservedValue::nth);
    let policy = Settings(vec![
        (b, VarInt::from_u32(5)),
        (a, VarInt::from_u32(0x40)),
        (b, VarInt::from_u32(6)),
    ]);
    let (shared, peer) = server(policy);
    settle(&shared);
    assert_eq!(
        control_start(&peer),
        [
            0x00, 0x04, 0x10, 0x01, 0x50, 0x00, 0x06, 0x80, 0x00, 0x40, 0x00, 0x07, 0x10, //
            0x40, 0x40, 0x05, // 0x40, in two bytes, as 5
            0x21, 0x40, 0x40, // 0x21 as 0x40, in two bytes
        ]
    );
}

#[test]
fn the_unit_policy_sends_no_reserved_setting() {
    let (shared, peer) = server(());
    settle(&shared);
    assert_eq!(
        control_start(&peer),
        [
            0x00, 0x04, 0x0a, 0x01, 0x50, 0x00, 0x06, 0x80, 0x00, 0x40, 0x00, 0x07, 0x10,
        ]
    );
}

/// Gives the reserved error codes from the first on, and counts them.
struct Codes(Rc<Cell<u32>>);

impl ReservedValuePolicy for Codes {
    fn settings(&mut self) -> impl IntoIterator<Item = (ReservedValue, VarInt)> {
        []
    }

    fn no_error_code(&mut self) -> Option<ReservedValue> {
        let asked = self.0.get();
        self.0.set(asked + 1);
        Some(ReservedValue::nth(asked))
    }
}

/// A GET with ":method GET, :scheme https, :authority x, :path /", which the
/// peer sent and has not ended.
fn request(peer: &MemoryLayer) -> MemoryBidirectionalStream {
    let raw = peer.open_bidirectional();
    raw.send
        .write(&[0x01, 0x08, 0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'x']);
    raw
}

#[test]
fn a_server_that_lets_go_of_a_request_sends_the_reserved_code_of_its_policy() {
    let asked = Rc::new(Cell::new(0));
    let (shared, peer) = server(Codes(asked.clone()));
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    settle(&shared);
    assert_eq!(asked.get(), 0);
    let mut accepted = Vec::new();
    for expected in 1..=2 {
        let raw = request(&peer);
        settle(&shared);
        // Asked once for the stream, though nothing is sent yet.
        assert_eq!(asked.get(), expected);
        assert_eq!(raw.send.stopped(), None);
        let Poll::Ready(Ok(ends)) = poll_once(&mut pin!(handle.accept_request())) else {
            panic!("the request arrived");
        };
        accepted.push((raw, ends));
    }
    let (raw, ends) = accepted.remove(0);
    drop(ends.receive);
    assert_eq!(
        raw.send.stopped(),
        Some(ErrorCode::from(ReservedValue::nth(0)))
    );
    // A code of the application is sent as it is.
    let (raw, ends) = accepted.remove(0);
    ends.receive
        .take::<hatate_connection::Http>()
        .value
        .stop_sending(ErrorCode::H3_NO_ERROR);
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_NO_ERROR));
    settle(&shared);
    assert_eq!(asked.get(), 2);
}
