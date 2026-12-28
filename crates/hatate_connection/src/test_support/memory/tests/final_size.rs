//! The final size of a stream, and how far its data reaches.
use super::*;
use crate::quic::{
    AbortReading, LargestReceivedOffset, LocalFinalSize, PeerFinalSize, PeerTermination,
    RequirePrefix, ResetStreamAt,
};

const GONE: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;

fn n(bytes: u32) -> VarInt {
    VarInt::from_u32(bytes)
}

fn peer_end(
    stream: &mut MemoryReceiveStream,
    known: Option<PeerTermination>,
) -> Poll<Result<PeerTermination, MemoryReadError>> {
    stream.poll_final_size(&mut Context::from_waker(Waker::noop()), known)
}

fn local_size(stream: &mut MemorySendStream) -> Poll<Result<VarInt, MemoryWriteError>> {
    stream.poll_final_size(&mut Context::from_waker(Waker::noop()))
}

fn wakes(counter: &Counter) -> usize {
    counter.0.load(Ordering::SeqCst)
}

#[test]
fn a_fin_tells_both_ends_the_size_without_a_read() {
    let (client, server) = memory_layers();
    let mut sender = shared(client.open_unidirectional());
    let mut other = sender.clone();
    let mut reader = shared(server.accept_unidirectional().unwrap());
    write(&mut sender, b"abc").unwrap();
    let (local, local_waker) = counting();
    let (peer, peer_waker) = counting();
    let polled = other.poll_final_size(&mut Context::from_waker(&local_waker));
    assert!(polled.is_pending());
    let polled = reader.poll_final_size(&mut Context::from_waker(&peer_waker), None);
    assert!(polled.is_pending());

    write(&mut sender, b"de").unwrap();
    assert_eq!((wakes(&local), wakes(&peer)), (0, 0));
    sender.finish().unwrap();
    assert_eq!((wakes(&local), wakes(&peer)), (1, 1));
    assert_eq!(local_size(&mut other), Poll::Ready(Ok(n(5))));
    let fin = PeerTermination::Fin { final_size: n(5) };
    assert_eq!(peer_end(&mut reader, None), Poll::Ready(Ok(fin)));
    assert!(peer_end(&mut reader, Some(fin)).is_pending());
    assert!(!reader.reading_ended());
    assert_eq!(read(&mut reader), Poll::Ready(Some(b"abcde".to_vec())));
}

#[test]
fn a_reset_after_the_fin_and_a_smaller_reliable_size_are_new_answers() {
    let (client, server) = memory_layers();
    let mut sender = shared(client.open_unidirectional());
    let mut reader = shared(server.accept_unidirectional().unwrap());
    write(&mut sender, b"abcdef").unwrap();
    sender.finish().unwrap();
    let mut known = PeerTermination::Fin { final_size: n(6) };
    assert_eq!(peer_end(&mut reader, None), Poll::Ready(Ok(known)));
    for reliable_size in [n(4), n(2)] {
        let (peer, waker) = counting();
        let polled = reader.poll_final_size(&mut Context::from_waker(&waker), Some(known));
        assert!(polled.is_pending());
        sender.reset_stream_at(GONE, reliable_size).unwrap();
        assert_eq!(wakes(&peer), 1);
        let end = PeerTermination::Reset {
            final_size: n(6),
            reliable_size,
        };
        assert_eq!(peer_end(&mut reader, Some(known)), Poll::Ready(Ok(end)));
        known = end;
    }
    assert_eq!(local_size(&mut sender), Poll::Ready(Ok(n(6))));
    assert_eq!(reader.largest_received_offset(), Ok(n(6)));
}

#[test]
fn an_ordinary_reset_keeps_nothing_reliable() {
    let (client, server) = memory_layers();
    let mut sender = shared(client.open_unidirectional());
    let mut reader = shared(server.accept_unidirectional().unwrap());
    write(&mut sender, b"abc").unwrap();
    sender.reset(GONE);
    assert_eq!(local_size(&mut sender), Poll::Ready(Ok(n(3))));
    assert_eq!(
        peer_end(&mut reader, None),
        Poll::Ready(Ok(PeerTermination::Reset {
            final_size: n(3),
            reliable_size: n(0),
        }))
    );
}

#[test]
fn a_stop_wakes_the_final_size_wait_alone_on_a_headerless_reply() {
    let (client, server) = memory_layers();
    let mut request = client.open_bidirectional();
    let mut reply = shared(server.accept_bidirectional().unwrap().send);
    let (local, waker) = counting();
    assert!(
        reply
            .poll_final_size(&mut Context::from_waker(&waker))
            .is_pending()
    );
    write(&mut reply, b"abc").unwrap();
    assert_eq!(wakes(&local), 0);

    request.receive.stop_sending(GONE);
    assert_eq!(wakes(&local), 1);
    assert_eq!(local_size(&mut reply), Poll::Ready(Ok(n(3))));
    assert_eq!(request.receive.reset_code(), None);
}

#[test]
fn the_answer_to_a_stop_ends_the_direction_with_its_size() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    sender.require_prefix(n(2)).unwrap();
    let mut sender = shared(sender);
    let mut reader = shared(server.accept_unidirectional().unwrap());
    write(&mut sender, b"abc").unwrap();
    let (local, waker) = counting();
    let polled = sender.poll_final_size(&mut Context::from_waker(&waker));
    assert!(polled.is_pending());
    // Giving up reading does not end the waits for the end of the peer.
    reader.abort_reading(GONE);
    assert_eq!(wakes(&local), 1);
    assert_eq!(local_size(&mut sender), Poll::Ready(Ok(n(3))));
    assert_eq!(
        peer_end(&mut reader, None),
        Poll::Ready(Ok(PeerTermination::Reset {
            final_size: n(3),
            reliable_size: n(2),
        }))
    );
    assert_eq!(reader.largest_received_offset(), Ok(n(3)));
}

#[test]
fn the_largest_received_offset_counts_what_arrived_whoever_reads_it() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut reader = shared(server.accept_unidirectional().unwrap());
    let mut other = reader.clone();
    reader.allow_delivery_to(n(4));
    assert_eq!(reader.largest_received_offset(), Ok(n(0)));
    let (first, first_waker) = counting();
    let (second, second_waker) = counting();
    let polled = reader.poll_received_beyond(&mut Context::from_waker(&first_waker), n(0));
    assert!(polled.is_pending());
    let polled = other.poll_received_beyond(&mut Context::from_waker(&second_waker), n(4));
    assert!(polled.is_pending());

    write(&mut sender, b"abcdef").unwrap();
    sender.finish().unwrap();
    assert!(wakes(&first) > 0);
    let mut noop = Context::from_waker(Waker::noop());
    assert_eq!(
        reader.poll_received_beyond(&mut noop, n(0)),
        Poll::Ready(Ok(n(4)))
    );
    assert_eq!(read(&mut reader), Poll::Ready(Some(b"abcd".to_vec())));
    assert_eq!(reader.largest_received_offset(), Ok(n(4)));
    // Neither the rest nor the end has arrived.
    assert!(peer_end(&mut reader, None).is_pending());
    let polled = other.poll_received_beyond(&mut Context::from_waker(&second_waker), n(4));
    assert!(polled.is_pending());
    let before = wakes(&second);

    reader.allow_delivery_to(n(6));
    assert_eq!(wakes(&second), before + 1);
    assert_eq!(
        other.poll_received_beyond(&mut noop, n(4)),
        Poll::Ready(Ok(n(6)))
    );
    assert!(other.poll_received_beyond(&mut noop, n(6)).is_pending());
}

#[test]
fn a_reset_does_not_take_back_what_arrived() {
    let (client, server) = memory_layers();
    let mut sender = shared(client.open_unidirectional());
    let mut reader = shared(server.accept_unidirectional().unwrap());
    reader.allow_delivery_to(n(4));
    write(&mut sender, b"abcdef").unwrap();
    assert_eq!(reader.largest_received_offset(), Ok(n(4)));
    sender.reset_stream_at(GONE, n(2)).unwrap();
    // The final size is beyond the limit, so the reset has not arrived.
    assert!(peer_end(&mut reader, None).is_pending());
    assert_eq!(reader.largest_received_offset(), Ok(n(4)));
}

#[test]
fn giving_up_reading_does_not_make_the_rest_arrive() {
    let (client, server) = memory_layers();
    let mut sender = shared(client.open_unidirectional());
    let mut reader = shared(server.accept_unidirectional().unwrap());
    reader.allow_delivery_to(n(4));
    write(&mut sender, b"abcdef").unwrap();
    reader.abort_reading(GONE);
    assert_eq!(reader.largest_received_offset(), Ok(n(4)));

    let (received, waker) = counting();
    let polled = reader.poll_received_beyond(&mut Context::from_waker(&waker), n(4));
    assert!(polled.is_pending());
    reader.allow_delivery_to(n(5));
    assert_eq!(wakes(&received), 1);
    assert_eq!(reader.largest_received_offset(), Ok(n(5)));
}

#[test]
fn the_end_of_the_layer_ends_every_wait() {
    let (client, server) = memory_layers();
    let mut sender = shared(client.open_unidirectional());
    let mut reader = shared(server.accept_unidirectional().unwrap());
    let (local, local_waker) = counting();
    let (peer, peer_waker) = counting();
    let (received, received_waker) = counting();
    let polled = sender.poll_final_size(&mut Context::from_waker(&local_waker));
    assert!(polled.is_pending());
    let polled = reader.poll_final_size(&mut Context::from_waker(&peer_waker), None);
    assert!(polled.is_pending());
    let polled = reader.poll_received_beyond(&mut Context::from_waker(&received_waker), n(0));
    assert!(polled.is_pending());

    client.close(ErrorCode::H3_NO_ERROR);
    assert_eq!((wakes(&local), wakes(&peer), wakes(&received)), (1, 1, 1));
    assert_eq!(
        local_size(&mut sender),
        Poll::Ready(Err(MemoryWriteError::LayerClosed))
    );
    assert_eq!(
        peer_end(&mut reader, None),
        Poll::Ready(Err(MemoryReadError::LayerClosed))
    );
    assert_eq!(
        reader.largest_received_offset(),
        Err(MemoryReadError::LayerClosed)
    );
}
