//! The same for what waits in the QUIC layer, which wakes a task from the very
//! call that ends its stream or the connection.
use std::{
    cell::RefCell,
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use hatate_connection::{Client, RequestStreamFrame, quic::QuicLayer};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{OpenError, Session, StreamAccessError};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_io::{ReadChunkHostExt as _, prelude::*};
use sakuya_var_int::VarInt;

use super::{
    BORROW, DROPPED, GONE, Owner, TASK, Task, WOKEN,
    common::{
        EstablishedPair, complete, default_pair, poll, response, settle, var_int, wire_connect,
    },
    reset, run, wait,
};

/// What a task waits for in the QUIC layer.
#[derive(Clone, Copy, Debug)]
enum Waits {
    /// The layer takes no more bytes of the stream.
    Write,
    /// The peer has not acknowledged the finished stream.
    Commit,
    /// The peer wrote nothing yet.
    Read,
    /// The peer allows no more streams.
    Open,
}

const WAITS: [Waits; 4] = [Waits::Write, Waits::Commit, Waits::Read, Waits::Open];

/// A task that waits on the session of the client until the wait fails.
fn task(pair: &EstablishedPair, waits: Waits) -> Task {
    let streams = pair.client_session.session.clone();
    match waits {
        Waits::Write | Waits::Commit => {
            // The stream header, and nothing after it.
            pair.client.layer.limit_next_write(3);
            let Poll::Ready(Ok(mut stream)) = poll(pin!(streams.open_unidirectional())) else {
                panic!("the peer allows the stream");
            };
            Box::pin(async move {
                if let Waits::Write = waits {
                    let stream = Pin::new(&mut stream);
                    let written = stream.write_all(b"data".as_slice(), ()).await;
                    assert!(written.is_err());
                } else {
                    stream.finish().unwrap();
                    assert!(stream.all_data_committed().await.is_err());
                }
            })
        }
        Waits::Read => {
            let Poll::Ready(Ok(stream)) = poll(pin!(streams.open_bidirectional())) else {
                panic!("the peer allows the stream");
            };
            Box::pin(async move {
                let mut stream = stream;
                let read = stream.receive.read_chunk_unpin(NonZeroUsize::MIN).await;
                assert!(read.is_err());
            })
        }
        Waits::Open => {
            pair.client.layer.limit_unidirectional_streams(0);
            Box::pin(async move {
                assert!(streams.open_unidirectional().await.is_err());
            })
        }
    }
}

/// Has the task wait, whose waker runs it there and then, or drops it.
pub(super) fn start(task: Task, runs: bool) {
    GONE.set(false);
    TASK.set(Some(task));
    run(Arc::new(Owner { runs }));
    assert!(!GONE.get(), "the task waits");
}

#[test]
fn the_end_of_a_session_wakes_a_blocked_write_outside_the_connection() {
    ends_with_the_session(Waits::Write);
}

#[test]
fn the_end_of_a_session_wakes_a_wait_for_the_acknowledgement_outside_the_connection() {
    ends_with_the_session(Waits::Commit);
}

#[test]
fn the_end_of_a_session_wakes_a_read_outside_the_connection() {
    ends_with_the_session(Waits::Read);
}

fn ends_with_the_session(waits: Waits) {
    for runs in [false, true] {
        let pair = EstablishedPair::new();
        start(task(&pair, waits), runs);
        let mut session = pin!(pair.client_session);
        session
            .writer
            .abort(ErrorCode::H3_REQUEST_CANCELLED)
            .unwrap();
        assert!(GONE.get(), "runs: {runs}");
    }
}

#[test]
fn an_error_of_the_connection_wakes_what_waits_in_the_layer_outside_the_connection() {
    for waits in WAITS {
        for runs in [false, true] {
            let pair = EstablishedPair::new();
            let mut driver = pair.client.shared.take_driver();
            start(task(&pair, waits), runs);
            // A second QPACK encoder stream (RFC 9204 §4.2).
            pair.server.layer.open_unidirectional().write(&[2]);
            assert!(poll(pin!(&mut driver)).is_ready());
            assert!(GONE.get(), "{waits:?}, runs: {runs}");
            assert!(TASK.with_borrow(Option::is_none));
            assert_eq!(
                pair.client.layer.closed(),
                Some((true, ErrorCode::H3_STREAM_CREATION_ERROR))
            );
        }
    }
}

/// What the application does with a stream after a wait it gave up, whose
/// waker the layer still has.
#[derive(Clone, Copy, Debug)]
enum Then {
    Finish,
    Reset,
    Drop,
}

/// Has the wakers of the test borrow the connection of the client.
fn borrow_client(pair: &EstablishedPair) {
    super::probe_connection(&pair.client.shared);
}

#[test]
fn the_end_of_a_stream_wakes_a_write_that_was_given_up_outside_the_connection() {
    for then in [Then::Finish, Then::Reset, Then::Drop] {
        let pair = EstablishedPair::new();
        borrow_client(&pair);
        let streams = pair.client_session.session.clone();
        pair.client.layer.limit_next_write(3);
        let Poll::Ready(Ok(mut stream)) = poll(pin!(streams.open_unidirectional())) else {
            panic!("the peer allows the stream");
        };
        let mut write = Box::pin(Pin::new(&mut stream).write_all(b"data".as_slice(), ()));
        wait(0, write.as_mut());
        drop(write);
        reset();
        match then {
            Then::Finish => stream.finish().unwrap(),
            Then::Reset => stream
                .reset_at(StreamErrorCode::new(3), VarInt::ZERO)
                .unwrap(),
            Then::Drop => drop(stream),
        }
        assert_eq!((WOKEN.get(), DROPPED.get()), ([1, 0, 0], 1), "{then:?}");
    }
}

#[test]
fn stopping_a_stream_wakes_a_read_that_was_given_up_outside_the_connection() {
    let pair = EstablishedPair::new();
    borrow_client(&pair);
    // The peer resets its side at once.
    pair.server.layer.enable_reliable_replies();
    let streams = pair.client_session.session.clone();
    let Poll::Ready(Ok(mut stream)) = poll(pin!(streams.open_bidirectional())) else {
        panic!("the peer allows the stream");
    };
    let mut read = Box::pin(stream.receive.read_chunk_unpin(NonZeroUsize::MIN));
    wait(0, read.as_mut());
    drop(read);
    reset();
    stream
        .receive
        .stop_sending(StreamErrorCode::new(3))
        .unwrap();
    assert_eq!((WOKEN.get(), DROPPED.get()), ([1, 0, 0], 1));
}

#[test]
fn a_new_wait_for_the_acknowledgement_lets_go_of_the_old_waker_outside_the_connection() {
    let pair = EstablishedPair::new();
    borrow_client(&pair);
    let streams = pair.client_session.session.clone();
    let Poll::Ready(Ok(mut stream)) = poll(pin!(streams.open_unidirectional())) else {
        panic!("the peer allows the stream");
    };
    stream.finish().unwrap();
    reset();
    let mut committed = pin!(stream.all_data_committed());
    wait(0, committed.as_mut());
    wait(1, committed.as_mut());
    assert_eq!((WOKEN.get(), DROPPED.get()), ([0; 3], 1));
}

#[test]
fn a_new_wait_for_a_stream_to_open_lets_go_of_the_old_waker_outside_the_connection() {
    let pair = EstablishedPair::new();
    borrow_client(&pair);
    pair.client.layer.limit_unidirectional_streams(0);
    let streams = pair.client_session.session.clone();
    let mut opening = pin!(streams.open_unidirectional());
    reset();
    wait(0, opening.as_mut());
    wait(1, opening.as_mut());
    assert_eq!((WOKEN.get(), DROPPED.get()), ([0; 3], 1));
}

#[test]
fn the_driver_takes_over_a_finished_stream_without_the_waker_of_the_application() {
    let pair = EstablishedPair::new();
    borrow_client(&pair);
    let mut driver = pair.client.shared.take_driver();
    let streams = pair.client_session.session.clone();
    let Poll::Ready(Ok(mut stream)) = poll(pin!(streams.open_unidirectional())) else {
        panic!("the peer allows the stream");
    };
    stream.finish().unwrap();
    let mut committed = Box::pin(stream.all_data_committed());
    wait(0, committed.as_mut());
    reset();
    drop(committed);
    assert_eq!((WOKEN.get(), DROPPED.get()), ([0; 3], 1));
    reset();
    drop(stream);
    assert_eq!((WOKEN.get(), DROPPED.get()), ([0; 3], 0));
    assert!(poll(pin!(&mut driver)).is_pending());
}

/// The connection has nothing else to do then: only the streams that the part
/// gives up are left.
#[test]
fn a_stream_that_comes_after_its_session_wakes_a_write_outside_the_connection() {
    let pair = EstablishedPair::new();
    let shared = pair.server.shared.clone();
    let mut driver = shared.take_driver();
    let session = pair.server_session.session.id();
    pin!(pair.server_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    // One waker, so that the connection has no old one to let go of.
    let driving = Waker::from(Arc::new(Panicking(AtomicBool::new(true))));
    let cx = &mut Context::from_waker(&driving);
    for _ in 0..4 {
        assert!(Pin::new(&mut driver).poll(cx).is_pending());
    }
    pair.client.layer.limit_next_write(0);
    let mut stream = pair.client.layer.open_unidirectional();
    stream.write(&[0x40, 0x54]);
    stream.write(&var_int(session.get().get()));
    let mut write = pin!(stream.write_all_unpin(b"data".as_slice(), ()));
    super::probe_connection(&shared);
    wait(0, write.as_mut());
    reset();
    assert!(Pin::new(&mut driver).poll(cx).is_pending());
    assert_eq!(WOKEN.get(), [1, 0, 0]);
    assert!(poll(write.as_mut()).is_ready());
}

/// Ends the session of the client when it is woken.
struct EndsSession;

thread_local! {
    static SESSION: RefCell<Option<Pin<Box<crate::common::Running<Client>>>>> = const { RefCell::new(None) };
}

impl Wake for EndsSession {
    fn wake(self: Arc<Self>) {
        if let Some(mut session) = SESSION.take() {
            let mut session = session.as_mut();
            session
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED)
                .unwrap();
        }
    }
}

#[test]
fn a_stream_that_opens_while_the_session_ends_is_reset() {
    for bidirectional in [false, true] {
        let pair = EstablishedPair::new();
        let streams = pair.client_session.session.clone();
        SESSION.set(Some(Box::pin(pair.client_session)));
        // The layer wakes the peer that accepts from the call that opens.
        let waker = Waker::from(Arc::new(EndsSession));
        let cx = &mut Context::from_waker(&waker);
        let layer = &pair.server.layer;
        let (ended, header) = if bidirectional {
            let mut accepting = pin!(QuicLayer::accept_bidirectional(layer));
            assert!(accepting.as_mut().poll(cx).is_pending());
            let opened = poll(pin!(streams.open_bidirectional()));
            let ended = matches!(
                opened,
                Poll::Ready(Err(OpenError::Access {
                    source: StreamAccessError::Ended { .. }
                }))
            );
            let Poll::Ready(Ok(stream)) = poll(accepting) else {
                panic!("the stream opened");
            };
            assert_eq!(stream.send.stopped(), Some(WT_SESSION_GONE));
            (ended, stream.receive)
        } else {
            let mut accepting = pin!(QuicLayer::accept_unidirectional(layer));
            assert!(accepting.as_mut().poll(cx).is_pending());
            let opened = poll(pin!(streams.open_unidirectional()));
            let ended = matches!(
                opened,
                Poll::Ready(Err(OpenError::Access {
                    source: StreamAccessError::Ended { .. }
                }))
            );
            let Poll::Ready(Ok(stream)) = poll(accepting) else {
                panic!("the stream opened");
            };
            (ended, stream)
        };
        assert!(ended);
        assert_eq!(header.reset_code(), Some(WT_SESSION_GONE));
        // The peer can tell which session it was for.
        assert_eq!(header.read_available().len(), 3);
    }
}

#[test]
fn the_end_of_a_session_resets_the_streams_that_no_task_waits_on() {
    for ends in ["abort", "finish", "drop"] {
        let pair = EstablishedPair::new();
        let streams = pair.client_session.session.clone();
        let Poll::Ready(Ok(_stream)) = poll(pin!(streams.open_unidirectional())) else {
            panic!("the peer allows the stream");
        };
        let peer = pair.server.layer.accept_unidirectional().unwrap();
        let session = pair.client_session;
        match ends {
            "abort" => pin!(session)
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED)
                .unwrap(),
            "finish" => pin!(session).writer.finish().unwrap(),
            _ => drop(session),
        }
        assert_eq!(peer.reset_code(), Some(WT_SESSION_GONE), "{ends}");
    }
}

/// Panics the first time it is woken.
#[derive(Default)]
pub(super) struct Panicking(AtomicBool);

impl Wake for Panicking {
    fn wake(self: Arc<Self>) {
        assert!(self.0.swap(true, Ordering::Relaxed), "the task panics");
    }
}

#[test]
fn tasks_that_panic_leave_no_stream_of_the_session_open_and_no_task_waiting() {
    for panicking in [1, 2] {
        let pair = EstablishedPair::new();
        let streams = pair.client_session.session.clone();
        let mut opened = [(); 2].map(|()| {
            pair.client.layer.limit_next_write(3);
            let Poll::Ready(Ok(stream)) = poll(pin!(streams.open_unidirectional())) else {
                panic!("the peer allows the stream");
            };
            (stream, pair.server.layer.accept_unidirectional().unwrap())
        });
        let panics = || Waker::from(Arc::new(Panicking::default()));
        for (stream, _) in &mut opened[..panicking] {
            let mut write = pin!(Pin::new(stream).write_all(b"data".as_slice(), ()));
            let waker = panics();
            assert!(
                write
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        }
        // The connection wakes these, after the streams ended.
        let mut accepting = [(); 3].map(|()| Box::pin(streams.accept_unidirectional()));
        let [first, second, last] = &mut accepting;
        for accept in [first, second] {
            let waker = panics();
            let cx = &mut Context::from_waker(&waker);
            assert!(accept.as_mut().poll(cx).is_pending());
        }
        BORROW.set(None);
        wait(0, last.as_mut());
        reset();
        let mut session = pin!(pair.client_session);
        let ended = catch_unwind(AssertUnwindSafe(|| {
            session
                .as_mut()
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED)
        }));
        assert!(ended.is_err(), "the panic goes on to the caller");
        for (_, peer) in &opened {
            assert_eq!(peer.reset_code(), Some(WT_SESSION_GONE), "{panicking}");
        }
        assert_eq!(WOKEN.get(), [1, 0, 0], "{panicking}");
    }
}

#[test]
fn a_task_that_panics_at_the_end_of_a_stream_leaves_it_ended() {
    BORROW.set(None);
    for resets in [false, true] {
        let pair = EstablishedPair::new();
        let streams = pair.client_session.session.clone();
        let Poll::Ready(Ok(mut stream)) = poll(pin!(streams.open_unidirectional())) else {
            panic!("the peer allows the stream");
        };
        let mut peer = pair.server.layer.accept_unidirectional().unwrap();
        assert_eq!(peer.read_available(), [0x40, 0x54, 0]);
        let waker = Waker::from(Arc::new(Panicking::default()));
        let cx = &mut Context::from_waker(&waker);
        if resets {
            stream.finish().unwrap();
            // A cancelled confirmation no longer wakes on reset. The peer
            // still has an active wait for RESET_STREAM after observing FIN.
            assert!(pin!(stream.all_data_committed()).poll(cx).is_pending());
            assert!(
                hatate_connection::quic::ResetReceived::poll_reset_received(&mut peer, cx)
                    .is_pending()
            );
        } else {
            let read = pin!(peer.read_chunk_unpin(NonZeroUsize::MIN));
            assert!(read.poll(cx).is_pending());
        }
        let code = StreamErrorCode::new(5);
        let ended = catch_unwind(AssertUnwindSafe(|| {
            if resets {
                drop(stream.reset_at(code, VarInt::ZERO));
            } else {
                drop(stream.finish());
            }
        }));
        assert!(ended.is_err(), "the panic goes on to the caller");
        // It waits for the acknowledgement of the end that it asked for.
        assert!(poll(pin!(stream.all_data_committed())).is_pending());
        drop(stream);
        assert_eq!(peer.finished(), !resets);
        assert_eq!(peer.reset_code(), resets.then(|| code.http_code()));
        // The driver observes a FIN until the peer has acknowledged it.
        assert_eq!(peer.sending_handles(), usize::from(!resets));
    }
}

#[test]
fn a_blocked_response_lets_go_of_a_waker_outside_the_connection() {
    let (client, server) = default_pair();
    settle(&client, &server);
    let ends = [&client, &server];
    let peer = client.layer.open_bidirectional();
    peer.send.write(&wire_connect());
    let mut request = complete(&ends, server.handle.accept_request()).unwrap();
    let head = complete(
        &ends,
        request
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
    peer.receive.limit_new_response(1);
    let session = Session::declare(request).unwrap();
    super::probe_connection(&server.shared);
    let mut responding = pin!(session.write_response(response(200)));
    // The layer keeps the last waker, and has nothing else of the first.
    wait(0, responding.as_mut());
    reset();
    wait(1, responding.as_mut());
    assert_eq!(DROPPED.get(), 1);
    peer.receive.grant_write(100);
    assert!(matches!(
        poll(responding),
        Poll::Ready(Ok(hatate_connection_web_transport::Handshake::Established(
            _
        )))
    ));
}
