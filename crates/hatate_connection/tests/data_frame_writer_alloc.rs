//! Writing DATA frames through a buffer the application gives allocates
//! nothing. Alone in its binary, so that no other test allocates meanwhile.
mod common;

use hatate_connection::{Data, HeadersFrame};
use nitori_codec::EncodeInto as _;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    task::Poll,
};

use common::{CONTROL_WITH_SETTINGS, played, poll_once, qpack::static_get, response_headers, run};
use hatate_connection::quic::BidirectionalStream;
use hatate_wire::Role;
use nitori_io::{adapters::UnitWriteBuffer, prelude::*};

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

/// The bytes written through the buffer: 50 frames of 16 bytes, then one
/// of 8.
const CONTENT: usize = 808;

#[test]
fn writing_through_a_unit_write_buffer_allocates_nothing() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let _control = played.peer_stream(&CONTROL_WITH_SETTINGS);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    let mut accepted = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            accepted = Some(handle.accept_request().await.unwrap());
        })],
    );
    let BidirectionalStream {
        receive: _receive,
        send: mut writer,
    } = accepted.expect("the request");
    let head = response_headers(200, &[]);
    let mut write =
        Box::pin(HeadersFrame(&head).encode_into(writer.part_mut::<hatate_connection::Http>()));
    let Poll::Ready(Ok(())) = poll_once(&mut write) else {
        panic!("the head of the response is written");
    };
    drop(write);
    // The in-memory stream keeps what it was written in a queue that grows:
    // grow it first, so that writing the content does not.
    let mut warm = Box::pin(
        Data(nitori_call::DirectAccess(&[0u8; 2 * CONTENT][..]))
            .encode_into(writer.part_mut::<hatate_connection::Http>()),
    );
    let Poll::Ready(Ok(())) = poll_once(&mut warm) else {
        panic!("the warm-up frame is written");
    };
    drop(warm);
    raw.receive.read_available();

    let content: Vec<u8> = (0..CONTENT)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    let before = ALLOCATIONS.load(Relaxed);
    {
        let mut buffer = pin!(
            UnitWriteBuffer::new(
                writer
                    .part_mut::<hatate_connection::Http>()
                    .data_frame_writer(),
                [0u8; 16]
            )
            .unwrap()
        );
        let mut written = pin!(buffer.as_mut().write_all(&content[..], ()));
        let Poll::Ready(Ok(())) = poll_once(&mut written) else {
            panic!("the content is written");
        };
        let mut flushed = pin!(buffer.as_mut().flush());
        let Poll::Ready(Ok(())) = poll_once(&mut flushed) else {
            panic!("the rest is flushed");
        };
    }
    let allocations = ALLOCATIONS.load(Relaxed) - before;
    assert_eq!(allocations, 0);

    let wire = raw.receive.read_available();
    let mut expected = Vec::new();
    for chunk in content.chunks(16) {
        expected.extend_from_slice(&[0x00, u8::try_from(chunk.len()).unwrap()]);
        expected.extend_from_slice(chunk);
    }
    assert_eq!(wire, expected);
}
