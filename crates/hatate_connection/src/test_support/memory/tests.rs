//! The in-memory layers: what the pipes and the pair of layers do.
use alloc::{boxed::Box, sync::Arc, task::Wake, vec::Vec};
use core::{
    future::Future,
    pin::{Pin, pin},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_wire::error_code::ErrorCode;
use nitori_io::{PollReadExt as _, PollWriteExt as _};
use sakuya_var_int::VarInt;

use super::{layer::*, pipe::*};
use crate::quic::{QuicLayer, ReceiveStream, SendStream, StreamId};

/// A waker that counts how often it is woken.
#[derive(Default)]
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting() -> (Arc<Counter>, Waker) {
    let counter = Arc::new(Counter::default());
    (counter.clone(), Waker::from(counter))
}

/// Polls `future` once, with `waker`.
fn poll<F: Future>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

fn id(value: u64) -> StreamId {
    StreamId::new(VarInt::new(value).unwrap())
}

/// Reads what is available from `stream`.
fn read(stream: &mut MemoryReceiveStream) -> Poll<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    let polled = Pin::new(stream).poll_read(&mut Context::from_waker(Waker::noop()), &mut bytes);
    polled.map(|read| read.expect("no failure").map(|_| bytes))
}

fn write(stream: &mut MemorySendStream, bytes: &'static [u8]) -> Result<(), MemoryWriteError> {
    let polled = Pin::new(stream).poll_write(
        &mut Context::from_waker(Waker::noop()),
        &mut Bytes::from_static(bytes),
        &(),
    );
    match polled {
        Poll::Ready(Ok(_)) => Ok(()),
        Poll::Ready(Err(error)) => Err(error),
        Poll::Pending => panic!("a write does not wait"),
    }
}

#[test]
fn a_bidirectional_stream_carries_bytes_both_ways_and_has_the_id_of_its_opener() {
    let (client, server) = memory_layers();
    let Poll::Ready(Ok(mut opened)) =
        poll(pin!(QuicLayer::open_bidirectional(&client)), Waker::noop())
    else {
        panic!("a stream opens at once");
    };
    let Poll::Ready(Ok(mut accepted)) = poll(
        pin!(QuicLayer::accept_bidirectional(&server)),
        Waker::noop(),
    ) else {
        panic!("the stream is there to accept");
    };
    assert_eq!(opened.send.stream_id(), id(0));
    assert_eq!(opened.receive.stream_id(), id(0));
    assert_eq!(accepted.send.stream_id(), id(0));
    assert_eq!(accepted.receive.stream_id(), id(0));
    write(&mut opened.send, b"request").unwrap();
    write(&mut accepted.send, b"response").unwrap();
    assert_eq!(
        read(&mut accepted.receive),
        Poll::Ready(Some(b"request".to_vec()))
    );
    assert_eq!(
        read(&mut opened.receive),
        Poll::Ready(Some(b"response".to_vec()))
    );
    // Nothing more has arrived, and then the end does.
    assert_eq!(read(&mut accepted.receive), Poll::Pending);
    opened.send.finish().unwrap();
    assert_eq!(read(&mut accepted.receive), Poll::Ready(None));
    assert!(accepted.receive.finished());
    assert!(!opened.receive.finished());
    // The ones the server opens are 1, 5, ..., and the client's 0, 4, ...
    assert_eq!(server.open_bidirectional().send.stream_id(), id(1));
    assert_eq!(server.open_bidirectional().send.stream_id(), id(5));
    assert_eq!(client.open_bidirectional().send.stream_id(), id(4));
}

#[test]
fn a_reset_and_a_stop_sending_are_seen_by_the_other_end() {
    let (client, server) = memory_layers();
    let mut opened = client.open_bidirectional();
    let mut accepted = server.accept_bidirectional().expect("the stream");
    accepted
        .receive
        .stop_sending(ErrorCode::H3_REQUEST_REJECTED);
    accepted.send.reset(ErrorCode::H3_REQUEST_CANCELLED);
    assert_eq!(opened.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
    assert_eq!(
        opened.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    // STOP_SENDING is known by the next write or finish.
    assert_eq!(
        write(&mut opened.send, b"x"),
        Err(MemoryWriteError::Stopped {
            code: ErrorCode::H3_REQUEST_REJECTED
        })
    );
    assert_eq!(
        opened.send.finish(),
        Err(MemoryWriteError::Stopped {
            code: ErrorCode::H3_REQUEST_REJECTED
        })
    );
    assert!(!opened.receive.finished());
}

#[test]
fn opening_a_stream_waits_for_the_limit_the_peer_gives() {
    let (client, _server) = memory_layers();
    client.limit_bidirectional_streams(2);
    let (counter, waker) = counting();
    assert!(poll(pin!(QuicLayer::open_bidirectional(&client)), &waker).is_ready());
    assert!(poll(pin!(QuicLayer::open_bidirectional(&client)), &waker).is_ready());
    let mut third = pin!(QuicLayer::open_bidirectional(&client));
    assert!(poll(third.as_mut(), &waker).is_pending());
    assert_eq!(counter.0.load(Ordering::SeqCst), 0);
    // A larger limit wakes the future that waits.
    client.limit_bidirectional_streams(3);
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    let Poll::Ready(Ok(third)) = poll(third.as_mut(), &waker) else {
        panic!("the third stream is allowed");
    };
    assert_eq!(third.send.stream_id(), id(8));
    assert!(poll(pin!(QuicLayer::open_bidirectional(&client)), &waker).is_pending());
}

#[test]
fn two_futures_that_wait_to_open_a_stream_are_both_woken_when_the_limit_rises() {
    let (client, _server) = memory_layers();
    client.limit_bidirectional_streams(0);
    let (first_counter, first_waker) = counting();
    let (second_counter, second_waker) = counting();
    let mut first = pin!(QuicLayer::open_bidirectional(&client));
    let mut second = pin!(QuicLayer::open_bidirectional(&client));
    assert!(poll(first.as_mut(), &first_waker).is_pending());
    assert!(poll(second.as_mut(), &second_waker).is_pending());
    client.limit_bidirectional_streams(2);
    assert_eq!(first_counter.0.load(Ordering::SeqCst), 1);
    assert_eq!(second_counter.0.load(Ordering::SeqCst), 1);
    let Poll::Ready(Ok(first)) = poll(first.as_mut(), &first_waker) else {
        panic!("the first stream is allowed");
    };
    let Poll::Ready(Ok(second)) = poll(second.as_mut(), &second_waker) else {
        panic!("the second stream is allowed");
    };
    assert_eq!(first.send.stream_id(), id(0));
    assert_eq!(second.send.stream_id(), id(4));
}

#[test]
fn a_future_woken_and_dropped_leaves_the_slot_to_the_other() {
    let (client, _server) = memory_layers();
    client.limit_bidirectional_streams(0);
    let (_, first_waker) = counting();
    let (second_counter, second_waker) = counting();
    let mut first = Box::pin(QuicLayer::open_bidirectional(&client));
    let mut second = pin!(QuicLayer::open_bidirectional(&client));
    assert!(poll(first.as_mut(), &first_waker).is_pending());
    assert!(poll(second.as_mut(), &second_waker).is_pending());
    client.limit_bidirectional_streams(1);
    assert_eq!(second_counter.0.load(Ordering::SeqCst), 1);
    // The one that was woken first gives up; the slot is not taken.
    drop(first);
    let Poll::Ready(Ok(second)) = poll(second.as_mut(), &second_waker) else {
        panic!("the slot is the second one's");
    };
    assert_eq!(second.send.stream_id(), id(0));
    assert!(poll(pin!(QuicLayer::open_bidirectional(&client)), &second_waker).is_pending());
}

#[test]
fn dropping_an_accept_future_loses_no_stream() {
    let (client, server) = memory_layers();
    let (counter, waker) = counting();
    let mut accept = Box::pin(QuicLayer::accept_bidirectional(&server));
    assert!(poll(accept.as_mut(), &waker).is_pending());
    let opened = client.open_bidirectional();
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    // The future was woken, and is dropped before it took the stream.
    drop(accept);
    let Poll::Ready(Ok(accepted)) = poll(pin!(QuicLayer::accept_bidirectional(&server)), &waker)
    else {
        panic!("the stream is there for the next accept");
    };
    assert_eq!(accepted.send.stream_id(), opened.send.stream_id());
    assert!(poll(pin!(QuicLayer::accept_bidirectional(&server)), &waker).is_pending());

    let mut accept = Box::pin(QuicLayer::accept_unidirectional(&server));
    assert!(poll(accept.as_mut(), &waker).is_pending());
    let sent = client.open_unidirectional();
    drop(accept);
    let Poll::Ready(Ok(received)) = poll(pin!(QuicLayer::accept_unidirectional(&server)), &waker)
    else {
        panic!("the stream is there for the next accept");
    };
    assert_eq!(received.stream_id(), sent.stream_id());
}

#[test]
fn accepting_waits_for_a_stream_and_ends_with_the_layer() {
    let (client, server) = memory_layers();
    let (counter, waker) = counting();
    let mut accept = pin!(QuicLayer::accept_bidirectional(&server));
    assert!(poll(accept.as_mut(), &waker).is_pending());
    let _stream = client.open_bidirectional();
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    assert!(matches!(poll(accept.as_mut(), &waker), Poll::Ready(Ok(_))));
    let mut accept = pin!(QuicLayer::accept_bidirectional(&server));
    assert!(poll(accept.as_mut(), &waker).is_pending());
    QuicLayer::close(&server, ErrorCode::H3_NO_ERROR);
    assert_eq!(counter.0.load(Ordering::SeqCst), 2);
    assert!(matches!(
        poll(accept.as_mut(), &waker),
        Poll::Ready(Err(MemoryLayerError))
    ));
    assert!(matches!(
        poll(pin!(QuicLayer::open_bidirectional(&client)), &waker),
        Poll::Ready(Err(MemoryLayerError))
    ));
}
