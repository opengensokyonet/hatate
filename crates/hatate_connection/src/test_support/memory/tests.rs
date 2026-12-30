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
use crate::quic::{
    DatagramFrameLimits, DatagramLayer, FinishSending, QuicLayer, ResetStream, SendDatagramError,
    StopSending, StreamId, StreamIdentity,
};
use nitori_sync::IsExclusive;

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

fn shared<E: nitori_sync::IntoShared<nitori_sync::SyncShare>>(end: E) -> E::Shared {
    end.into_shared()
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
fn a_layer_clone_cannot_reacquire_an_end_already_handed_out() {
    let (client, server) = memory_layers();
    let client_again = client.clone();
    let server_again = server.clone();
    let mut local = client.open_bidirectional();
    let mut peer = server.accept_bidirectional().unwrap();
    assert!(server_again.accept_bidirectional().is_none());
    assert!(client_again.accept_bidirectional().is_none());
    assert!(local.send.is_exclusive());
    assert!(local.receive.is_exclusive());
    assert!(peer.send.is_exclusive());
    assert!(peer.receive.is_exclusive());

    write(&mut local.send, b"body").unwrap();
    local.send.finish().unwrap();
    assert_eq!(read(&mut peer.receive), Poll::Ready(Some(b"body".to_vec())));
    assert_eq!(read(&mut peer.receive), Poll::Ready(None));
    assert!(local.send.is_exclusive());
    assert!(peer.receive.is_exclusive());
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

/// Receives a datagram that is there, without waiting.
fn received(layer: &MemoryLayer) -> Option<Bytes> {
    match poll(pin!(layer.receive_datagram()), Waker::noop()) {
        Poll::Ready(Ok(datagram)) => Some(datagram.value),
        Poll::Ready(Err(MemoryLayerError)) => panic!("the layer has not ended"),
        Poll::Pending => None,
    }
}

#[test]
fn a_datagram_is_refused_for_each_of_the_four_reasons() {
    let (client, server) = memory_layers();
    assert_eq!(
        client.datagram_frame_limits(),
        Ok(Some(DatagramFrameLimits {
            guaranteed: 1000,
            peer: 1200
        }))
    );
    client.set_datagram_frame_limits(DatagramFrameLimits {
        guaranteed: 10,
        peer: 20,
    });
    assert_eq!(
        client.datagram_frame_limits(),
        Ok(Some(DatagramFrameLimits {
            guaranteed: 10,
            peer: 20
        }))
    );
    // The limits are the sending end's: the server's stay.
    let limits = server.datagram_frame_limits().unwrap().unwrap();
    assert_eq!(limits.peer, 1200);
    client.send_datagram(Bytes::from_static(&[0; 20])).unwrap();
    assert_eq!(
        client.send_datagram(Bytes::from_static(&[0; 21])),
        Err(SendDatagramError::TooLarge { limit: 20 })
    );

    client.set_datagram_send_queue_full(true);
    assert_eq!(
        client.send_datagram(Bytes::from_static(b"x")),
        Err(SendDatagramError::QueueFull)
    );
    client.set_datagram_send_queue_full(false);
    client.send_datagram(Bytes::from_static(b"x")).unwrap();

    // Datagrams without a payload are taken still.
    client.set_datagram_frame_limits(DatagramFrameLimits {
        guaranteed: 0,
        peer: 0,
    });
    client.send_datagram(Bytes::new()).unwrap();
    client.set_datagram_frame_limits(None);
    assert_eq!(client.datagram_frame_limits(), Ok(None));
    assert_eq!(
        client.send_datagram(Bytes::new()),
        Err(SendDatagramError::NotSupportedByPeer)
    );

    QuicLayer::close(&server, ErrorCode::H3_NO_ERROR);
    assert_eq!(
        client.send_datagram(Bytes::from_static(b"x")),
        Err(SendDatagramError::LayerEnded {
            error: MemoryLayerError
        })
    );
    assert_eq!(
        server.send_datagram(Bytes::from_static(b"x")),
        Err(SendDatagramError::LayerEnded {
            error: MemoryLayerError
        })
    );
}

#[test]
fn datagrams_are_received_whole_and_in_the_order_they_were_sent() {
    let (client, server) = memory_layers();
    assert_eq!(received(&server), None);
    client.send_datagram(Bytes::from_static(b"one")).unwrap();
    client.send_datagram(Bytes::new()).unwrap();
    client.send_datagram(Bytes::from_static(b"three")).unwrap();
    server.send_datagram(Bytes::from_static(b"back")).unwrap();
    assert_eq!(received(&server).as_deref(), Some(&b"one"[..]));
    assert_eq!(received(&server).as_deref(), Some(&b""[..]));
    assert_eq!(received(&server).as_deref(), Some(&b"three"[..]));
    assert_eq!(received(&server), None);
    assert_eq!(received(&client).as_deref(), Some(&b"back"[..]));
    assert_eq!(received(&client), None);
}

#[test]
fn a_receive_future_that_is_dropped_loses_no_datagram() {
    let (client, server) = memory_layers();
    let (counter, waker) = counting();
    let mut receive = Box::pin(server.receive_datagram());
    assert!(poll(receive.as_mut(), &waker).is_pending());
    client.send_datagram(Bytes::from_static(b"one")).unwrap();
    client.send_datagram(Bytes::from_static(b"two")).unwrap();
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    // The future was woken, and is dropped before it was polled.
    drop(receive);
    assert_eq!(received(&server).as_deref(), Some(&b"one"[..]));
    assert_eq!(received(&server).as_deref(), Some(&b"two"[..]));
    assert_eq!(received(&server), None);
}

#[test]
fn two_receive_futures_that_wait_together_are_given_a_datagram_each() {
    let (client, server) = memory_layers();
    let (first_counter, first_waker) = counting();
    let (second_counter, second_waker) = counting();
    let mut first = pin!(server.receive_datagram());
    let mut second = pin!(server.receive_datagram());
    assert!(poll(first.as_mut(), &first_waker).is_pending());
    assert!(poll(second.as_mut(), &second_waker).is_pending());
    client.send_datagram(Bytes::from_static(b"one")).unwrap();
    assert_eq!(first_counter.0.load(Ordering::SeqCst), 1);
    assert_eq!(second_counter.0.load(Ordering::SeqCst), 1);
    let Poll::Ready(Ok(datagram)) = poll(second.as_mut(), &second_waker) else {
        panic!("the datagram is there");
    };
    assert_eq!(datagram.value, &b"one"[..]);
    // The other waits on, and is woken for the next.
    assert!(poll(first.as_mut(), &first_waker).is_pending());
    client.send_datagram(Bytes::from_static(b"two")).unwrap();
    assert_eq!(first_counter.0.load(Ordering::SeqCst), 2);
    let Poll::Ready(Ok(datagram)) = poll(first.as_mut(), &first_waker) else {
        panic!("the datagram is there");
    };
    assert_eq!(datagram.value, &b"two"[..]);
}

#[test]
fn receiving_ends_with_the_layer() {
    let (client, server) = memory_layers();
    let (counter, waker) = counting();
    let mut receive = pin!(server.receive_datagram());
    assert!(poll(receive.as_mut(), &waker).is_pending());
    QuicLayer::close(&client, ErrorCode::H3_NO_ERROR);
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        poll(receive.as_mut(), &waker),
        Poll::Ready(Err(MemoryLayerError))
    ));
    assert!(matches!(
        poll(pin!(client.receive_datagram()), &waker),
        Poll::Ready(Err(MemoryLayerError))
    ));
}

#[test]
fn a_datagram_over_the_receive_queue_bound_is_dropped_and_counted() {
    let (client, server) = memory_layers();
    server.limit_datagram_receive_queue(2);
    for datagram in [&b"one"[..], b"two", b"three"] {
        client
            .send_datagram(Bytes::copy_from_slice(datagram))
            .unwrap();
    }
    assert_eq!(server.dropped_datagrams(), 1);
    assert_eq!(client.dropped_datagrams(), 0);
    assert_eq!(received(&server).as_deref(), Some(&b"one"[..]));
    // There is room again.
    client.send_datagram(Bytes::from_static(b"four")).unwrap();
    assert_eq!(received(&server).as_deref(), Some(&b"two"[..]));
    assert_eq!(received(&server).as_deref(), Some(&b"four"[..]));
    assert_eq!(received(&server), None);
    assert_eq!(server.dropped_datagrams(), 1);
}

#[test]
fn what_the_peer_supports_is_not_told_once_the_layer_ended() {
    use crate::quic::ResetStreamAtLayer as _;

    let (client, server) = memory_layers();
    client.set_datagram_frame_limits(None);
    client.set_peer_advertises_reset_stream_at(false);
    QuicLayer::close(&server, ErrorCode::H3_NO_ERROR);
    for layer in [client, server] {
        assert_eq!(layer.datagram_frame_limits(), Err(MemoryLayerError));
        assert_eq!(
            layer.peer_advertises_reset_stream_at(),
            Err(MemoryLayerError)
        );
    }
}

#[test]
fn the_peer_advertises_reset_stream_at_unless_a_test_says_it_does_not() {
    use crate::quic::ResetStreamAtLayer as _;
    let (client, server) = memory_layers();
    assert_eq!(client.peer_advertises_reset_stream_at(), Ok(true));
    assert_eq!(server.peer_advertises_reset_stream_at(), Ok(true));
    client.set_peer_advertises_reset_stream_at(false);
    assert_eq!(client.peer_advertises_reset_stream_at(), Ok(false));
    // The answer is the end's own: the server's stays.
    assert_eq!(server.peer_advertises_reset_stream_at(), Ok(true));
    client.set_peer_advertises_reset_stream_at(true);
    assert_eq!(client.peer_advertises_reset_stream_at(), Ok(true));
}

#[test]
fn unsupported_reliable_reset_leaves_the_reply_open_for_a_plain_reset() {
    use crate::quic::ResetStreamAt as _;

    let (client, server) = memory_layers();
    server.set_peer_advertises_reset_stream_at(false);
    let stream = client.open_bidirectional();
    let mut reply = server.accept_bidirectional().unwrap().send;
    let code = ErrorCode::H3_REQUEST_CANCELLED;
    assert_eq!(
        reply.reset_stream_at(code, VarInt::ZERO),
        Err(MemoryResetError::NotSupportedByPeer)
    );
    assert_eq!(stream.receive.reset_code(), None);
    assert_eq!(stream.receive.final_size(), None);
    reply.reset(code);
    assert_eq!(stream.receive.reset_code(), Some(code));
    assert_eq!(stream.receive.reliable_size(), None);
}

mod abort;
mod final_size;
mod prefix;
mod reliable;
mod short_write;

#[test]
fn exclusivity_counts_only_copies_of_the_same_end() {
    let (client, server) = memory_layers();
    let local = client.open_bidirectional();
    let peer = server.accept_bidirectional().unwrap();
    let reader = shared(local.receive);
    let writer = shared(local.send);
    assert!(reader.is_exclusive());
    assert!(writer.is_exclusive());

    let another_reader = reader.clone();
    assert!(!reader.is_exclusive());
    assert!(!another_reader.is_exclusive());
    assert!(writer.is_exclusive());
    assert!(peer.send.is_exclusive());

    let another_writer = writer.clone();
    assert!(!writer.is_exclusive());
    assert!(!another_writer.is_exclusive());
    assert!(peer.receive.is_exclusive());
    drop(reader);
    assert!(another_reader.is_exclusive());
    assert!(!writer.is_exclusive());
    drop(another_writer);
    assert!(writer.is_exclusive());
}
