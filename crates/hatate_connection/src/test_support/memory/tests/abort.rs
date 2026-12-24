//! Giving up the reading, and what wakes the copies of an end.
use super::*;
use crate::quic::{AbortReading, ResetReceived, ResetStreamAt};

const GONE: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;
const OTHER: ErrorCode = ErrorCode::H3_NO_ERROR;

fn read_with(
    stream: &mut MemoryReceiveStream,
    waker: &Waker,
) -> Poll<Result<Option<usize>, MemoryReadError>> {
    let mut bytes = Vec::new();
    Pin::new(stream)
        .poll_read(&mut Context::from_waker(waker), &mut bytes)
        .map_ok(|segment| segment.map(|segment| segment.count.get()))
}

fn read_now(stream: &mut MemoryReceiveStream) -> Poll<Result<Option<usize>, MemoryReadError>> {
    read_with(stream, Waker::noop())
}

const ABANDONED: Poll<Result<Option<usize>, MemoryReadError>> =
    Poll::Ready(Err(MemoryReadError::Abandoned { code: GONE }));

#[test]
fn giving_up_wakes_the_reads_of_every_copy_and_stops_the_peer() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut first = shared(server.accept_unidirectional().unwrap());
    let mut second = first.clone();
    let mut third = first.clone();
    let (first_wakes, first_waker) = counting();
    let (second_wakes, second_waker) = counting();
    assert!(read_with(&mut first, &first_waker).is_pending());
    assert!(read_with(&mut second, &second_waker).is_pending());

    third.abort_reading(GONE);
    assert_eq!(first_wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(second_wakes.0.load(Ordering::SeqCst), 1);
    for stream in [&mut first, &mut second, &mut third] {
        assert_eq!(read_now(stream), ABANDONED);
    }
    assert_eq!(
        write(&mut sender, b"late"),
        Err(MemoryWriteError::Stopped { code: GONE })
    );
}

#[test]
fn a_copy_polled_by_another_task_no_longer_wakes_the_previous_one() {
    let (client, server) = memory_layers();
    let _sender = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    let (previous, previous_waker) = counting();
    let (current, current_waker) = counting();
    assert!(read_with(&mut reader, &previous_waker).is_pending());
    assert!(read_with(&mut reader, &current_waker).is_pending());
    reader.abort_reading(GONE);
    assert_eq!(previous.0.load(Ordering::SeqCst), 0);
    assert_eq!(current.0.load(Ordering::SeqCst), 1);
}

#[test]
fn stopping_the_peer_keeps_what_arrived_and_giving_up_discards_it() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    write(&mut sender, b"abc").unwrap();
    reader.stop_sending(OTHER);
    let mut one = [0; 1];
    let polled =
        Pin::new(&mut reader).poll_read(&mut Context::from_waker(Waker::noop()), &mut &mut one[..]);
    assert!(matches!(polled, Poll::Ready(Ok(Some(_)))));
    assert_eq!(&one, b"a");

    reader.abort_reading(GONE);
    assert_eq!(read_now(&mut reader), ABANDONED);
    assert!(reader.read_available().is_empty());
    // The peer keeps the code of the first request.
    assert_eq!(sender.stopped(), Some(OTHER));
    assert_eq!(sender.abandoned(), Some(GONE));
}

#[test]
fn giving_up_does_not_stop_a_peer_whose_end_has_arrived() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    write(&mut sender, b"abc").unwrap();
    sender.finish().unwrap();
    reader.abort_reading(GONE);
    assert_eq!(sender.stopped(), None);
    assert_eq!(read_now(&mut reader), ABANDONED);
}

#[test]
fn giving_up_changes_no_end_that_a_read_reported() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    sender.finish().unwrap();
    assert_eq!(read_now(&mut reader), Poll::Ready(Ok(None)));
    reader.abort_reading(GONE);
    assert_eq!(read_now(&mut reader), Poll::Ready(Ok(None)));

    let mut sender = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    sender.reset(OTHER);
    let reset = Poll::Ready(Err(MemoryReadError::Reset { code: OTHER }));
    assert_eq!(read_now(&mut reader), reset);
    reader.abort_reading(GONE);
    assert_eq!(read_now(&mut reader), reset);
    assert_eq!(sender.abandoned(), None);
}

#[test]
fn giving_up_does_nothing_once_the_layer_ended() {
    let (client, server) = memory_layers();
    let sender = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    QuicLayer::close(&server, OTHER);
    reader.abort_reading(GONE);
    assert_eq!(
        read_now(&mut reader),
        Poll::Ready(Err(MemoryReadError::LayerClosed))
    );
    assert_eq!(sender.stopped(), None);
}

#[test]
fn a_reset_wakes_the_writes_of_every_other_copy() {
    let (client, server) = memory_layers();
    let mut first = shared(client.open_unidirectional());
    let mut second = first.clone();
    let mut third = first.clone();
    lock(&first.pipe).limit_write(0);
    let _reader = server.accept_unidirectional().unwrap();
    let (first_wakes, first_waker) = counting();
    let (second_wakes, second_waker) = counting();
    let write_with = |stream: &mut MemorySendStream, waker: &Waker| {
        Pin::new(stream)
            .poll_write(
                &mut Context::from_waker(waker),
                &mut Bytes::from_static(b"x"),
                &(),
            )
            .map_ok(|_| ())
    };
    assert!(write_with(&mut first, &first_waker).is_pending());
    assert!(write_with(&mut second, &second_waker).is_pending());
    third.reset(GONE);
    assert_eq!(first_wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(second_wakes.0.load(Ordering::SeqCst), 1);
    for stream in [&mut first, &mut second] {
        assert_eq!(
            write_with(stream, Waker::noop()),
            Poll::Ready(Err(MemoryWriteError::Reset { code: GONE }))
        );
    }
}

#[test]
fn a_wait_for_the_reset_reads_nothing_and_every_later_read_reports_it() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    write(&mut sender, b"abc").unwrap();
    let (wakes, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    assert!(reader.poll_reset_received(&mut cx).is_pending());
    sender.reset(OTHER);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    let reset = MemoryReadError::Reset { code: OTHER };
    for _ in 0..2 {
        assert_eq!(reader.poll_reset_received(&mut cx), Poll::Ready(reset));
    }
    assert_eq!(read_now(&mut reader), Poll::Ready(Err(reset)));

    // What a reset keeps is read before the reset is reported.
    let mut kept = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    write(&mut kept, b"abc").unwrap();
    kept.reset_stream_at(OTHER, VarInt::from_u32(2)).unwrap();
    assert!(reader.poll_reset_received(&mut cx).is_pending());
    assert_eq!(reader.read_available(), b"ab");
    assert_eq!(reader.poll_reset_received(&mut cx), Poll::Ready(reset));

    // The end of the stream is no failure.
    let mut finished = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    finished.finish().unwrap();
    assert!(reader.poll_reset_received(&mut cx).is_pending());
    assert_eq!(read_now(&mut reader), Poll::Ready(Ok(None)));
    assert!(reader.poll_reset_received(&mut cx).is_pending());
}

#[test]
fn a_read_and_a_wait_for_the_reset_keep_a_waker_each() {
    let (client, server) = memory_layers();
    // Whichever of the two waits last leaves the other its waker.
    for read_first in [true, false] {
        let mut sender = client.open_unidirectional();
        let mut reader = server.accept_unidirectional().unwrap();
        let (reads, read_waker) = counting();
        let (resets, reset_waker) = counting();
        let mut cx = Context::from_waker(&reset_waker);
        if read_first {
            assert!(read_with(&mut reader, &read_waker).is_pending());
            assert!(reader.poll_reset_received(&mut cx).is_pending());
        } else {
            assert!(reader.poll_reset_received(&mut cx).is_pending());
            assert!(read_with(&mut reader, &read_waker).is_pending());
        }
        // Bytes are nothing to the wait for the reset, which goes on.
        write(&mut sender, b"abc").unwrap();
        assert_eq!(reads.0.load(Ordering::SeqCst), 1);
        assert_eq!(resets.0.load(Ordering::SeqCst), 0);
        assert_eq!(read_now(&mut reader), Poll::Ready(Ok(Some(3))));
        assert!(read_with(&mut reader, &read_waker).is_pending());
        sender.reset(OTHER);
        assert_eq!(reads.0.load(Ordering::SeqCst), 2);
        assert_eq!(resets.0.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn a_later_wait_for_the_reset_replaces_the_waker_of_the_earlier_one() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    let (earlier, earlier_waker) = counting();
    let (later, later_waker) = counting();
    for waker in [&earlier_waker, &later_waker] {
        let mut cx = Context::from_waker(waker);
        assert!(reader.poll_reset_received(&mut cx).is_pending());
    }
    sender.reset(OTHER);
    assert_eq!(earlier.0.load(Ordering::SeqCst), 0);
    assert_eq!(later.0.load(Ordering::SeqCst), 1);
}

#[test]
fn the_read_of_the_last_byte_a_reset_keeps_wakes_a_copy_that_waits_for_it() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut reader = shared(server.accept_unidirectional().unwrap());
    let mut waiting = reader.clone();
    write(&mut sender, b"abc").unwrap();
    sender.reset_stream_at(OTHER, VarInt::from_u32(2)).unwrap();
    let (wakes, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    assert!(waiting.poll_reset_received(&mut cx).is_pending());
    assert_eq!(read_now(&mut reader), Poll::Ready(Ok(Some(2))));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        waiting.poll_reset_received(&mut cx),
        Poll::Ready(MemoryReadError::Reset { code: OTHER })
    );
}

#[test]
fn a_direction_is_over_once_its_reads_report_no_more() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut reader = shared(server.accept_unidirectional().unwrap());
    let copy = reader.clone();
    write(&mut sender, b"abc").unwrap();
    sender.finish().unwrap();
    reader.stop_sending(OTHER);
    // The bytes that arrived are still to be read, and then the end.
    assert!(!copy.reading_ended());
    assert_eq!(read_now(&mut reader), Poll::Ready(Ok(Some(3))));
    assert!(!copy.reading_ended());
    assert_eq!(read_now(&mut reader), Poll::Ready(Ok(None)));
    assert!(copy.reading_ended());

    let sender = client.open_unidirectional();
    let mut reader = shared(server.accept_unidirectional().unwrap());
    let copy = reader.clone();
    reader.abort_reading(GONE);
    assert!(copy.reading_ended());
    drop(sender);

    let _sender = client.open_unidirectional();
    let reader = server.accept_unidirectional().unwrap();
    assert!(!reader.reading_ended());
    QuicLayer::close(&server, OTHER);
    assert!(reader.reading_ended());
}

#[test]
fn a_direction_is_over_once_a_read_reports_its_reset() {
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut reader = shared(server.accept_unidirectional().unwrap());
    let copy = reader.clone();
    write(&mut sender, b"abc").unwrap();
    sender.reset(OTHER);
    assert!(!copy.reading_ended());
    assert!(matches!(read_now(&mut reader), Poll::Ready(Err(_))));
    assert!(copy.reading_ended());

    let mut sender = client.open_unidirectional();
    let mut reader = server.accept_unidirectional().unwrap();
    write(&mut sender, b"abc").unwrap();
    sender.reset_stream_at(OTHER, VarInt::from_u32(2)).unwrap();
    assert!(!reader.reading_ended());
    assert_eq!(read_now(&mut reader), Poll::Ready(Ok(Some(2))));
    assert!(!reader.reading_ended());
    assert!(matches!(read_now(&mut reader), Poll::Ready(Err(_))));
    assert!(reader.reading_ended());
}
