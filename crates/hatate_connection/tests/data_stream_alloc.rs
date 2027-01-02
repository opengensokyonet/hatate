//! Reading the data stream of a request allocates nothing. Alone in its
//! binary, so that no other test allocates meanwhile.
mod common;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    task::Poll,
};

use common::{CONTROL_WITH_SETTINGS, played, poll_once, qpack::static_get, run};
use hatate_connection::{Headers, RequestStreamFrame, quic::BidirectionalStream};
use hatate_wire::Role;
use nitori_io::prelude::*;

/// Counts allocations and passes them to the system allocator.
struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

#[allow(unsafe_code)]
// SAFETY: forwards to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        // SAFETY: the caller upholds `alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller upholds `dealloc`'s contract.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const FRAMES: usize = 200;

/// DATA frames of one byte each, every other one after an unknown frame
/// and a reserved one.
fn content() -> Vec<u8> {
    let mut bytes = Vec::new();
    for index in 0..FRAMES {
        if index % 2 == 0 {
            bytes.extend_from_slice(&[0x2a, 0x01, b'x', 0x21, 0x00]);
        }
        bytes.extend_from_slice(&[0x00, 0x01, u8::try_from(index).unwrap()]);
    }
    bytes
}

#[test]
fn reading_the_data_stream_allocates_nothing() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let _control = played.peer_stream(&CONTROL_WITH_SETTINGS);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&[static_get(), content()].concat());
    raw.send.end();
    let mut accepted = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            accepted = Some(handle.accept_request().await.unwrap());
        })],
    );
    let BidirectionalStream {
        receive,
        send: _send,
    } = accepted.expect("the request");
    let mut rx = receive.into_only();
    let mut head = Box::pin(rx.next_frame::<Headers>());
    let Poll::Ready(Ok(Some(RequestStreamFrame::Headers(_)))) = poll_once(&mut head) else {
        panic!("the head of the request");
    };
    drop(head);
    let mut reader = pin!(rx.into_data_stream().unwrap());

    let mut out = Vec::with_capacity(FRAMES + 1);
    let before = ALLOCATIONS.load(Relaxed);
    {
        let mut read = pin!(reader.as_mut().read_to_end(&mut out));
        let Poll::Ready(total) = poll_once(&mut read) else {
            panic!("the content is all there");
        };
        assert_eq!(total.unwrap().count, FRAMES);
    }
    let allocations = ALLOCATIONS.load(Relaxed) - before;
    let expected: Vec<u8> = (0..FRAMES)
        .map(|index| u8::try_from(index).unwrap())
        .collect();
    assert_eq!(out, expected);
    assert_eq!(allocations, 0);
}
