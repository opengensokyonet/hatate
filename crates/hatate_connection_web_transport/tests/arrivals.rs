//! Incoming WebTransport streams on both sides of the CONNECT response.
mod common;

use hatate_wire_web_transport::StreamErrorCode;
use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use common::{
    End, EstablishedPair, Wt, complete, connect, default_pair, establish, poll, read_response,
    request_streams, response, settle, var_int, write_response,
};
use hatate_connection::{
    HeadersFrame,
    quic::{StreamId, StreamIdentity},
    test_support::{MemoryBidirectionalStream, MemorySendStream},
};
use hatate_connection_web_transport::Session;
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE};
use nitori_codec::EncodeInto as _;
use nitori_io::{
    ReadChunkHostExt as _, SkipHostExt as _,
    calls::{ReadToEndHostExt as _, WriteAllHostExt as _},
};
use sakuya_var_int::VarInt;

fn uni(peer: &End<Wt>, session: StreamId, data: &[u8]) -> MemorySendStream {
    let stream = peer.layer.open_unidirectional();
    // A longer encoding of 0x54 also has to disappear before the first read.
    stream.write(&[0x80, 0, 0, 0x54]);
    stream.write(&var_int(session.get().get()));
    stream.write(data);
    stream
}

fn bi(peer: &End<Wt>, session: StreamId, data: &[u8]) -> MemoryBidirectionalStream {
    let stream = peer.layer.open_bidirectional();
    stream.send.write(&[0x40, 0x41]);
    stream.send.write(&var_int(session.get().get()));
    stream.send.write(data);
    stream
}

fn rejected(stream: &MemoryBidirectionalStream, code: ErrorCode) {
    assert_eq!(stream.send.stopped(), Some(code));
    assert_eq!(stream.receive.reset_code(), Some(code));
    assert_eq!(stream.receive.reliable_size(), Some(VarInt::ZERO));
    assert_eq!(stream.receive.final_size(), Some(VarInt::ZERO));
}

#[test]
fn server_holds_predeclaration_streams_in_each_arrival_order_until_success() {
    let (c, s) = default_pair();
    let request = request_streams(&c, &s, connect("/early"));
    let id = request.server.receive.id();
    let mut opened = Vec::new();
    for data in [b"first".as_slice(), b"second"] {
        let u = uni(&c, id, data);
        let b = bi(&c, id, data);
        u.end();
        b.send.end();
        settle(&c, &s);
        opened.push((u, b, data));
    }
    let server = Session::declare(request.server).unwrap();
    let streams = server.share();
    assert!(poll(pin!(streams.accept_unidirectional())).is_pending());
    assert!(poll(pin!(streams.accept_bidirectional())).is_pending());
    let _server = crate::common::running(write_response(&[&c, &s], server, response(200)));

    for (u, b, data) in opened {
        let mut incoming = complete(&[&c, &s], streams.accept_unidirectional())
            .ok()
            .unwrap();
        assert_eq!(incoming.id(), u.stream_id());
        let mut body = Vec::new();
        complete(&[&c, &s], Pin::new(&mut incoming).read_to_end(&mut body))
            .ok()
            .unwrap();
        assert_eq!(body, data);

        let mut duplex = complete(&[&c, &s], streams.accept_bidirectional())
            .ok()
            .unwrap();
        assert_eq!(duplex.receive.id(), b.send.stream_id());
        assert_eq!(duplex.send.id(), b.send.stream_id());
        body.clear();
        complete(
            &[&c, &s],
            Pin::new(&mut duplex.receive).read_to_end(&mut body),
        )
        .ok()
        .unwrap();
        assert_eq!(body, data);
    }
    assert!(poll(pin!(streams.accept_unidirectional())).is_pending());
    assert!(poll(pin!(streams.accept_bidirectional())).is_pending());
}

#[test]
fn client_clone_can_accept_after_cancellation_only_once_the_response_is_read() {
    let (c, s) = default_pair();
    let request = request_streams(&c, &s, connect("/client"));
    let client = Session::declare(request.client).unwrap();
    let server = Session::declare(request.server).unwrap();
    let streams = client.share();
    let u = uni(&s, client.id(), b"abc");
    let b = bi(&s, client.id(), b"def");
    settle(&c, &s);
    {
        let mut cancelled = pin!(streams.accept_unidirectional());
        assert!(poll(cancelled.as_mut()).is_pending());
    }
    let clone = streams.clone();
    let mut waiting = pin!(clone.accept_unidirectional());
    let mut duplex = pin!(streams.accept_bidirectional());
    assert!(poll(waiting.as_mut()).is_pending());
    assert!(poll(duplex.as_mut()).is_pending());
    let _server = crate::common::running(write_response(&[&c, &s], server, response(200)));
    assert!(poll(waiting.as_mut()).is_pending());
    assert!(poll(duplex.as_mut()).is_pending());
    let _client = crate::common::running(read_response(&c, &s, client, 200));
    let mut incoming = complete(&[&c, &s], waiting).ok().unwrap();
    assert_eq!(incoming.id(), u.stream_id());
    let accepted = complete(&[&c, &s], duplex).ok().unwrap();
    assert_eq!(accepted.receive.id(), b.send.stream_id());
    let skipped = complete(&[&c, &s], Pin::new(&mut incoming).skip(1usize))
        .ok()
        .unwrap();
    assert_eq!(skipped, Some(1));
    let byte = complete(&[&c, &s], incoming.read_chunk_unpin(NonZeroUsize::MIN))
        .ok()
        .unwrap()
        .unwrap();
    assert_eq!(&byte.chunk[..], b"b");
    assert!(poll(pin!(streams.accept_unidirectional())).is_pending());
}

#[test]
fn rejected_or_undeclared_connect_discards_early_and_late_streams() {
    for declare in [true, false] {
        let (c, s) = default_pair();
        let mut request = request_streams(&c, &s, connect("/not-established"));
        let id = request.server.receive.id();
        let early = bi(&c, id, b"before");
        let u = uni(&c, id, b"queued");
        settle(&c, &s);
        assert_eq!(early.send.stopped(), None);
        assert_eq!(u.stopped(), None);
        if declare {
            let server = Session::declare(request.server).unwrap();
            let streams = server.share();
            let _server =
                crate::common::rejected(write_response(&[&c, &s], server, response(404)), 404);
            assert!(complete(&[&c, &s], streams.accept_bidirectional()).is_err());
            rejected(&early, WT_SESSION_GONE);
        } else {
            complete(
                &[&c, &s],
                HeadersFrame(response(200))
                    .encode_into(request.server.send.part_mut::<hatate_connection::Http>()),
            )
            .ok()
            .unwrap();
            rejected(&early, WT_SESSION_GONE);
        }
        assert_eq!(u.stopped(), Some(WT_SESSION_GONE));
        let late = bi(&c, id, b"after");
        settle(&c, &s);
        rejected(&late, WT_SESSION_GONE);
        assert_eq!(s.layer.closed(), None);
    }
}

#[test]
fn connection_limit_counts_both_kinds_across_connect_requests_and_rejects_only_newcomers() {
    let (c, s) = default_pair();
    let mut other = request_streams(&c, &s, connect("/other"));
    let request = request_streams(&c, &s, connect("/kept"));
    let server = Session::declare(request.server).unwrap();
    let streams = server.share();
    let other_stream = uni(&c, other.server.receive.id(), b"other");
    let u = uni(&c, server.id(), b"first");
    let first = bi(&c, server.id(), b"second");
    let second = bi(&c, server.id(), b"third");
    settle(&c, &s);
    let excess = bi(&c, server.id(), b"excess");
    settle(&c, &s);
    rejected(&excess, WT_BUFFERED_STREAM_REJECTED);
    assert_eq!(other_stream.stopped(), None);
    let _server = crate::common::running(write_response(&[&c, &s], server, response(200)));
    let accepted = complete(&[&c, &s], streams.accept_unidirectional())
        .ok()
        .unwrap();
    assert_eq!(accepted.id(), u.stream_id());
    for raw in [&first, &second] {
        let incoming = complete(&[&c, &s], streams.accept_bidirectional())
            .ok()
            .unwrap();
        assert_eq!(incoming.receive.id(), raw.send.stream_id());
    }
    assert!(poll(pin!(streams.accept_bidirectional())).is_pending());
    assert!(poll(pin!(streams.accept_unidirectional())).is_pending());
    complete(
        &[&c, &s],
        HeadersFrame(response(404))
            .encode_into(other.server.send.part_mut::<hatate_connection::Http>()),
    )
    .ok()
    .unwrap();
    assert_eq!(other_stream.stopped(), Some(WT_SESSION_GONE));
}

#[test]
fn termination_reaches_held_halves_and_preserves_an_application_reset() {
    let pair = EstablishedPair::new();
    let (c, s) = (&pair.client, &pair.server);
    let streams = pair.server_session.session.clone();
    let id = pair.server_session.session.id();
    let u = uni(c, id, b"open");
    let live = bi(c, id, b"live");
    settle(c, s);
    let chosen = bi(c, id, b"chosen");
    let mut held = complete(&[c, s], streams.accept_unidirectional())
        .ok()
        .unwrap();
    let mut active = complete(&[c, s], streams.accept_bidirectional())
        .ok()
        .unwrap();
    let mut reset = complete(&[c, s], streams.accept_bidirectional())
        .ok()
        .unwrap();
    assert_eq!(active.receive.id(), live.send.stream_id());
    assert_eq!(reset.receive.id(), chosen.send.stream_id());
    complete(
        &[c, s],
        Pin::new(&mut reset.send).write_all(&b"abc"[..], ()),
    )
    .ok()
    .unwrap();
    reset
        .send
        .reset_at(StreamErrorCode::new(7), VarInt::from_u32(1))
        .ok()
        .unwrap();
    reset
        .receive
        .stop_sending(StreamErrorCode::new(9))
        .ok()
        .unwrap();
    let code = chosen.receive.reset_code().unwrap();
    let stopped = chosen.send.stopped().unwrap();
    assert_ne!(code, WT_SESSION_GONE);
    assert_ne!(stopped, WT_SESSION_GONE);
    assert_eq!(chosen.receive.reliable_size(), Some(VarInt::from_u32(1)));
    assert_eq!(chosen.receive.final_size(), Some(VarInt::from_u32(3)));
    assert_eq!(u.stopped(), None);
    assert_eq!(live.send.stopped(), None);
    assert_eq!(live.receive.reset_code(), None);

    pin!(pair.server_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .ok()
        .unwrap();
    assert_eq!(u.stopped(), Some(WT_SESSION_GONE));
    rejected(&live, WT_SESSION_GONE);
    assert_eq!(chosen.send.stopped(), Some(stopped));
    assert_eq!(chosen.receive.reset_code(), Some(code));
    assert_eq!(chosen.receive.reliable_size(), Some(VarInt::from_u32(1)));
    assert_eq!(chosen.receive.final_size(), Some(VarInt::from_u32(3)));
    assert_eq!(chosen.receive.read_available(), b"a");
    assert!(complete(&[c, s], held.read_chunk_unpin(NonZeroUsize::MIN)).is_err());
    assert!(complete(&[c, s], active.receive.read_chunk_unpin(NonZeroUsize::MIN)).is_err());
    assert!(complete(&[c, s], Pin::new(&mut active.send).write_all(&b"x"[..], ())).is_err());
}

#[derive(Default)]
struct Notified(AtomicBool);

impl Wake for Notified {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn cancelling_a_waiter_keeps_other_wakes_and_old_handles_cannot_take_a_new_sessions_streams() {
    let pair = EstablishedPair::new();
    let (c, s) = (&pair.client, &pair.server);
    let id = pair.server_session.session.id();
    let streams = pair.server_session.session.clone();
    let clone = streams.clone();
    let signal = Arc::new(Notified::default());
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    let mut waiting = pin!(streams.accept_unidirectional());
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    {
        let mut cancelled = pin!(clone.accept_unidirectional());
        assert!(poll(cancelled.as_mut()).is_pending());
    }
    let first = uni(c, id, b"first");
    settle(c, s);
    assert!(signal.0.swap(false, Ordering::Relaxed));
    let Poll::Ready(Ok(received)) = waiting.as_mut().poll(&mut cx) else {
        panic!("woken accept did not return the stream")
    };
    assert_eq!(received.id(), first.stream_id());
    let mut ending = pin!(clone.accept_unidirectional());
    assert!(ending.as_mut().poll(&mut cx).is_pending());
    pin!(pair.server_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .ok()
        .unwrap();
    assert!(signal.0.load(Ordering::Relaxed));
    drop(pair.client_session);

    let sessions = establish(c, s, "/new");
    let new_server = sessions.server_session;
    assert_ne!(new_server.session.id(), id);
    let late = bi(c, id, b"late");
    let fresh = uni(c, new_server.session.id(), b"fresh");
    settle(c, s);
    rejected(&late, WT_SESSION_GONE);
    assert!(matches!(ending.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
    assert!(complete(&[c, s], streams.accept_unidirectional()).is_err());
    let next = new_server.session.clone();
    let received = complete(&[c, s], next.accept_unidirectional())
        .ok()
        .unwrap();
    assert_eq!(received.id(), fresh.stream_id());
    assert!(poll(pin!(next.accept_bidirectional())).is_pending());
}

mod accept_waiters {
    use super::*;
    use common::Shared;
    use hatate_connection_web_transport::{SharedSession, StreamsEndedError};
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct Calls(AtomicUsize);

    impl Wake for Calls {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Calls {
        fn count(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Direction {
        Uni,
        Bi,
    }

    impl Direction {
        async fn accept(
            self,
            streams: &SharedSession<Shared<Wt>>,
        ) -> Result<StreamId, StreamsEndedError> {
            Ok(match self {
                Self::Uni => streams.accept_unidirectional().await?.id(),
                Self::Bi => streams.accept_bidirectional().await?.receive.id(),
            })
        }

        fn arrive(self, pair: &EstablishedPair) -> StreamId {
            let session = pair.server_session.session.id();
            let id = match self {
                Self::Uni => uni(&pair.client, session, b"uni").stream_id(),
                Self::Bi => bi(&pair.client, session, b"bi").send.stream_id(),
            };
            settle(&pair.client, &pair.server);
            id
        }
    }

    #[test]
    fn replacing_or_cancelling_one_accept_does_not_replace_its_sibling() {
        for kind in [Direction::Uni, Direction::Bi] {
            for cancel_moved in [true, false] {
                for same_handle in [false, true] {
                    let pair = EstablishedPair::new();
                    let streams = pair.server_session.session.clone();
                    let clone = streams.clone();
                    let original = Arc::new(Calls::default());
                    let replacement = Arc::new(Calls::default());
                    let shared = Waker::from(original.clone());
                    let moved = Waker::from(replacement.clone());
                    let mut cx = Context::from_waker(&shared);
                    let mut other = Context::from_waker(&moved);
                    let mut a = Box::pin(kind.accept(&streams));
                    let mut b = Box::pin(kind.accept(if same_handle { &streams } else { &clone }));
                    assert!(a.as_mut().poll(&mut cx).is_pending());
                    assert!(b.as_mut().poll(&mut cx).is_pending());
                    assert!(b.as_mut().poll(&mut other).is_pending());

                    // Only one call remains eligible. Which task owns it depends
                    // on which of the two calls with the same first waker survived.
                    let (mut waiting, active, stale) = if cancel_moved {
                        drop(b);
                        (a, original, replacement)
                    } else {
                        drop(a);
                        (b, replacement, original)
                    };
                    let before = active.count();
                    let obsolete = stale.count();
                    let id = kind.arrive(&pair);
                    assert!(
                        active.count() > before,
                        "{kind:?}, cancel_moved={cancel_moved}"
                    );
                    assert_eq!(stale.count(), obsolete);
                    assert!(matches!(poll(waiting.as_mut()), Poll::Ready(Ok(got)) if got == id));
                    assert!(poll(pin!(kind.accept(&streams))).is_pending());
                }
            }
        }
    }

    #[test]
    fn dropping_a_notified_accept_cannot_cancel_a_later_registration() {
        for kind in [Direction::Uni, Direction::Bi] {
            let pair = EstablishedPair::new();
            let streams = pair.server_session.session.clone();
            let clone = streams.clone();
            let calls = Arc::new(Calls::default());
            let shared = Waker::from(calls.clone());
            let mut cx = Context::from_waker(&shared);
            let mut old = Box::pin(kind.accept(&streams));
            assert!(old.as_mut().poll(&mut cx).is_pending());
            let first = kind.arrive(&pair);
            assert!(calls.count() > 0);

            // Another call consumes the arrival before the notified call
            // runs. Reuse the same task for a new wait, then cancel the old one.
            assert!(matches!(poll(pin!(kind.accept(&clone))), Poll::Ready(Ok(id)) if id == first));
            let mut fresh = pin!(kind.accept(&clone));
            assert!(fresh.as_mut().poll(&mut cx).is_pending());
            drop(old);
            let before = calls.count();
            let second = kind.arrive(&pair);
            assert_ne!(first, second);
            assert!(calls.count() > before, "{kind:?}");
            assert!(matches!(fresh.as_mut().poll(&mut cx), Poll::Ready(Ok(id)) if id == second));
            assert!(poll(pin!(kind.accept(&streams))).is_pending());
        }
    }

    #[test]
    fn termination_wakes_each_current_task_and_no_superseded_task() {
        for kind in [Direction::Uni, Direction::Bi] {
            let pair = EstablishedPair::new();
            let streams = pair.server_session.session.clone();
            let clone = streams.clone();
            let first = Arc::new(Calls::default());
            let second = Arc::new(Calls::default());
            let stale = Arc::new(Calls::default());
            let shared = Waker::from(first.clone());
            let moved = Waker::from(second.clone());
            let obsolete = Waker::from(stale.clone());
            let mut cx = Context::from_waker(&shared);
            let mut other = Context::from_waker(&moved);
            let mut a = pin!(kind.accept(&streams));
            let mut b = pin!(kind.accept(&clone));
            assert!(a.as_mut().poll(&mut cx).is_pending());
            assert!(b.as_mut().poll(&mut cx).is_pending());
            assert!(
                b.as_mut()
                    .poll(&mut Context::from_waker(&obsolete))
                    .is_pending()
            );
            assert!(b.as_mut().poll(&mut other).is_pending());
            {
                let mut cancelled = pin!(kind.accept(&streams));
                assert!(cancelled.as_mut().poll(&mut cx).is_pending());
            }
            let before = (first.count(), second.count(), stale.count());
            pin!(pair.server_session)
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED)
                .ok()
                .unwrap();
            assert!(
                first.count() > before.0 && second.count() > before.1,
                "{kind:?}"
            );
            assert_eq!(stale.count(), before.2);
            assert!(matches!(a.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
            assert!(matches!(b.as_mut().poll(&mut other), Poll::Ready(Err(_))));
        }
    }
}
