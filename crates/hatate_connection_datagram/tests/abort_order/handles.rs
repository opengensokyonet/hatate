//! What the connection keeps of the ends of a request, and when it lets go:
//! the QUIC layer ends a direction when its last share is dropped.
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    task::Wake,
};

use hatate_connection::{
    ReleasedReceiveStream, RequestReceiveStream, RequestSendStream, Server,
    quic::{
        AbortReading as _, FinishSending as _, ResetStream as _, ResetStreamAt as _,
        StopSending as _,
    },
};
use sakuya_var_int::VarInt;

use super::{
    waiting::{Wakes, assert_both_aborted, ok, responding},
    *,
};

const CODE: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;

/// The shares that are left of the reading and the writing end.
fn shares(peer: &MemoryBidirectionalStream) -> (usize, usize) {
    (
        peer.send.receiving_handles(),
        peer.receive.sending_handles(),
    )
}

/// A request that the application has read the head of and answered, with
/// the driver of the connection.
fn answered() -> (Case, Stream<Server>, MemoryBidirectionalStream) {
    let (mut case, mut stream, peer) = responding(64);
    complete(
        &mut case.driver,
        HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert_eq!(shares(&peer), (2, 2));
    (case, stream, peer)
}

fn raw_receive(stream: ReceiveEnd<Shared, Server>) -> RequestReceiveStream<Shared> {
    match stream.take::<hatate_connection::Http>().value.into_stream() {
        Ok(ReleasedReceiveStream::Frames(frames)) => frames.into_io(),
        _ => panic!("the reader is in its stream"),
    }
}

#[test]
fn nothing_is_kept_of_an_end_that_the_reader_or_the_writer_is_done_with() {
    let (_case, stream, peer) = answered();
    drop(stream.receive);
    assert_eq!(shares(&peer), (0, 2));
    drop(stream.send);
    assert_eq!(shares(&peer), (0, 0));

    let (_case, stream, peer) = answered();
    stream
        .send
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
    assert_eq!(shares(&peer), (2, 0));

    let (_case, stream, peer) = answered();
    stream
        .send
        .take::<hatate_connection::Http>()
        .value
        .reset(CODE);
    assert_eq!(shares(&peer), (2, 0));

    let (_case, stream, peer) = answered();
    stream
        .receive
        .take::<hatate_connection::Http>()
        .value
        .stop_sending(CODE);
    assert_eq!(shares(&peer), (0, 2));
}

#[test]
fn nothing_is_kept_of_an_end_that_was_given_up_and_is_dropped() {
    let (_case, stream, peer) = answered();
    let receive = raw_receive(stream.receive);
    let send = stream
        .send
        .take::<hatate_connection::Http>()
        .value
        .into_stream();
    assert_eq!(shares(&peer), (2, 2));
    drop(receive);
    assert_eq!(shares(&peer), (0, 2));
    drop(send);
    assert_eq!(shares(&peer), (0, 0));
}

#[test]
fn a_receiving_end_that_was_given_up_closes_when_reading_is_abandoned() {
    let (_case, stream, peer) = answered();
    let mut receive = raw_receive(stream.receive);
    // What arrived can still be read, and the direction is open.
    receive.stop_sending(CODE);
    assert_eq!(shares(&peer), (2, 2));
    receive.abort_reading(CODE);
    assert_eq!(shares(&peer), (1, 2));
}

#[test]
fn a_sending_end_that_was_given_up_closes_when_it_ends() {
    type End = fn(&mut RequestSendStream<Shared>);
    let ends: [End; 3] = [
        |stream| stream.finish().unwrap(),
        |stream| stream.reset(CODE),
        |stream| stream.reset_stream_at(CODE, VarInt::from_u32(1)).unwrap(),
    ];
    for end in ends {
        let (_case, stream, peer) = answered();
        let mut send = stream
            .send
            .take::<hatate_connection::Http>()
            .value
            .into_stream();
        end(&mut send);
        assert_eq!(shares(&peer), (2, 1));
    }
}

/// A task that panics when it is woken.
struct Panics;

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        panic!("the task panics");
    }
}

#[test]
fn a_task_that_panics_as_one_end_is_aborted_does_not_keep_the_other() {
    for (reader_panics, writer_panics) in [(true, false), (false, true), (true, true)] {
        let (mut case, mut stream, peer) = responding(0);
        let woken = Arc::new(Wakes::default());
        let waker = |panics: bool| {
            if panics {
                Waker::from(Arc::new(Panics))
            } else {
                Waker::from(woken.clone())
            }
        };
        let (reader, writer) = (waker(reader_panics), waker(writer_panics));
        let mut read = pin!(
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        );
        let mut write =
            pin!(HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()));
        let polled = read.as_mut().poll(&mut Context::from_waker(&reader));
        assert!(polled.is_pending());
        let polled = write.as_mut().poll(&mut Context::from_waker(&writer));
        assert!(polled.is_pending());
        assert!(catch_unwind(AssertUnwindSafe(|| case.receive_datagram())).is_err());
        assert_both_aborted(&peer);
        let woken = woken.0.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(woken != 0, !(reader_panics && writer_panics));
    }
}
