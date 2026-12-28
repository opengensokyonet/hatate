//! What a protocol part that keeps the components of a request uses of them:
//! one component out of a complete end, the view of the content, and reads that
//! leave the stop of the peer for later.
use alloc::{sync::Arc, task::Wake};
use core::{
    pin::{Pin, pin},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};

use hatate_wire::error_code::ErrorCode;
use nitori_call::{CallSlot, Segmented};
use nitori_driver::nitori_hetero::list::List1;
use nitori_io::{AtEnd, ReadChunk, Write as _};

use super::*;
use crate::{
    Http, Server,
    quic::ResetStream as _,
    request_stream::tests::received::{data_frame, frame, get, request_with, trailers},
};

type Content = ContentSource<Shared, Server>;

/// A component past the head of a request with `lines`, on a stream with
/// `rest` after it.
fn past_head(
    rig: &mut Rig,
    lines: &[(&str, &str)],
    rest: &[u8],
) -> (Receive<Server>, MemorySendStream) {
    let bytes = [&*request_with(lines), rest].concat();
    let (mut http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let head = rig.run(next(&mut http));
    assert!(matches!(head, Ok(Seen::Headers(_))), "{head:?}");
    (http, peer)
}

#[test]
fn a_component_goes_on_out_of_its_end() {
    let mut rig = Rig::new();
    let record = RequestRecord::new();
    let bytes = [get(), data_frame(b"ab")].concat();
    let (http, peer) = rig.http_receive(Server, &bytes, &record);
    let id = http.id();
    let mut end: ReceiveEnd<Shared, Server> = ReceiveEnd::from_parts(List1(http, List0));
    let head = rig.run(next(end.part_mut::<Http>()));
    assert!(matches!(head, Ok(Seen::Headers(_))), "{head:?}");

    let mut http = end.into_only();
    assert_eq!(http.id(), id);
    assert_eq!(peer.stopped(), None);
    let data = rig.run(next(&mut http));
    assert_eq!(data.unwrap(), Seen::Data(b"ab".to_vec()));

    let (http, written) = rig.http_send(Server, &record);
    let id = http.id();
    let end: SendEnd<Shared, Server> = SendEnd::from_parts(List1(http, List0));
    let http = end.into_only();
    assert_eq!(http.id(), id);
    assert_eq!(written.peer.reset_code(), None);
}

/// The slot keeps how far the move to the next frame came, from one view of the
/// content to the next.
#[test]
fn the_content_is_read_through_a_view_for_each_poll() {
    let mut rig = Rig::new();
    let (mut http, peer) = past_head(
        &mut rig,
        &[],
        &[data_frame(b"ab"), [0x00].to_vec()].concat(),
    );
    let cx = &mut Context::from_waker(Waker::noop());
    let mut slot = pin!(CallSlot::new());

    assert!(Content::next_segment(Pin::new(&http.content_view())).is_some());
    let ready = Content::poll_ready(slot.as_mut(), Pin::new(&mut http.content_view()), cx);
    assert!(matches!(ready, Poll::Ready(Ok(()))), "{ready:?}");
    assert!(Content::next_segment(Pin::new(&http.content_view())).is_none());
    let read = Content::poll_read_chunk(Pin::new(&mut http.content_view()), cx, most());
    let Poll::Ready(Ok(Some(segment))) = read else {
        panic!("the payload came");
    };
    assert_eq!(segment.chunk.as_ref(), b"ab");

    // The Length of the next frame did not come.
    assert!(Content::next_segment(Pin::new(&http.content_view())).is_some());
    let ready = Content::poll_ready(slot.as_mut(), Pin::new(&mut http.content_view()), cx);
    assert!(ready.is_pending());
    peer.write(b"\x01c");
    peer.end();
    let ready = Content::poll_ready(slot.as_mut(), Pin::new(&mut http.content_view()), cx);
    assert!(matches!(ready, Poll::Ready(Ok(()))), "{ready:?}");
    let read = Content::poll_read_chunk(Pin::new(&mut http.content_view()), cx, most());
    let Poll::Ready(Ok(Some(segment))) = read else {
        panic!("the payload came");
    };
    assert_eq!(segment.chunk.as_ref(), b"c");
    let ready = Content::poll_ready(slot.as_mut(), Pin::new(&mut http.content_view()), cx);
    assert!(matches!(ready, Poll::Ready(Ok(()))), "{ready:?}");
    let end = Content::poll_at_end(Pin::new(&mut http.content_view()), cx);
    assert!(matches!(end, Poll::Ready(Ok(true))), "{end:?}");
}

/// How often the task that writes at the peer was woken.
#[derive(Default)]
struct Woken(AtomicUsize);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn a_read_that_gives_the_stream_up_stops_the_peer_only_when_dropped() {
    // More content than announced, and trailers after less.
    for rest in [
        data_frame(b"abc"),
        [data_frame(b"a"), trailers(&[("x-t", "v")])].concat(),
    ] {
        for defers in [false, true] {
            let mut rig = Rig::new();
            let lines = [("content-length", "2")];
            // It writes the bytes all the same, and then has no room.
            rig.peer.limit_next_write(0);
            let (mut http, mut peer) = past_head(&mut rig, &lines, &rest);
            if defers {
                http.defer_stops();
            }
            let woken = Arc::new(Woken::default());
            let waker = Waker::from(woken.clone());
            let written = MemorySendStream::poll_write(
                Pin::new(&mut nitori_call::Receiver::view(Pin::new(&mut peer))),
                &mut Context::from_waker(&waker),
                &mut &b"more"[..],
                &(),
            );
            assert!(written.is_pending());

            let error = loop {
                match rig.run(next(&mut http)) {
                    Ok(Seen::Data(data)) => assert_eq!(data, b"a"),
                    Ok(other) => panic!("{other:?}"),
                    Err(error) => break error,
                }
            };
            assert!(matches!(error, ReadError::Malformed { .. }), "{error:?}");
            let stopped = Some(ErrorCode::H3_MESSAGE_ERROR);
            assert_eq!(peer.stopped(), stopped.filter(|_| !defers));
            assert_eq!(woken.0.load(Ordering::Relaxed), usize::from(!defers));

            // The holder finds no stream to stop, and the code stays.
            http.stop_in_place(ErrorCode::H3_REQUEST_CANCELLED);
            assert_eq!(peer.stopped(), stopped.filter(|_| !defers));
            let error = rig.run(next(&mut http));
            assert!(matches!(error, Err(ReadError::Failed)), "{error:?}");
            drop(http);
            assert_eq!(peer.stopped(), stopped);
            assert_eq!(woken.0.load(Ordering::Relaxed), 1);
        }
    }
}

#[test]
fn a_peer_that_is_done_or_broke_the_connection_is_not_stopped_later() {
    let short = [("content-length", "2")];
    // A reset, the end after too little content, and a DATA frame after the
    // trailers.
    let late = [trailers(&[("x-t", "v")]), data_frame(b"a")].concat();
    for (lines, rest, reset) in [
        (&[][..], data_frame(b"a"), true),
        (&short[..], data_frame(b"a"), false),
        (&[][..], late, false),
        (&[][..], frame(0x05, &[0]), false),
    ] {
        let mut rig = Rig::new();
        let (mut http, mut peer) = past_head(&mut rig, lines, &rest);
        http.defer_stops();
        if reset {
            peer.reset(ErrorCode::H3_REQUEST_CANCELLED);
        } else {
            peer.end();
        }
        while let Ok(seen) = rig.run(next(&mut http)) {
            assert_ne!(seen, Seen::End);
        }
        drop(http);
        assert_eq!(peer.stopped(), None);
    }
}

#[test]
fn asking_for_content_before_the_head_does_not_consume_the_message() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"body")].concat();
    let (mut http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    peer.end();
    let cx = &mut Context::from_waker(Waker::noop());
    let end = Content::poll_at_end(Pin::new(&mut http.content_view()), cx);
    assert!(matches!(end, Poll::Ready(Err(ReadError::HeadPending))));
    assert_eq!(peer.stopped(), None);
    assert!(matches!(rig.run(next(&mut http)), Ok(Seen::Headers(_))));
    assert_eq!(
        rig.run(next(&mut http)).unwrap(),
        Seen::Data(b"body".to_vec())
    );
    assert_eq!(rig.run(next(&mut http)).unwrap(), Seen::End);
}
