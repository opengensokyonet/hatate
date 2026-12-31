//! The same for the state of a session, which its driver, its reader and its
//! writer share: the wakers that its operations are done with, also those of
//! the connection, are woken and dropped when nothing borrows that state.
use std::{
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use hatate_connection::{
    Client, ConnectionCore, ConnectionHandle, Data, HeadersFrame, RequestStreamFrame, Server,
    SharedConnection,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{RunningSession, Session, SessionEnd, SessionEvent};
use hatate_wire::error_code::ErrorCode;
use nitori_call::DirectAccess;
use nitori_codec::EncodeInto as _;
use nitori_io::ReadChunkHostExt as _;
use nitori_sync::SharedState;

use super::{
    BORROW, DROPPED, Probe, WOKEN,
    common::{
        self, End, Request, Wt, capsule, complete, connect, default_pair, poll, response, settle,
    },
    quic::Panicking,
    reset, wait,
};

pub(super) const DRIVING: usize = 0;
pub(super) const READING: usize = 1;
const ACCEPTING: usize = 2;

thread_local! {
    /// Whether the state of a session is borrowed.
    pub(super) static BORROWED: Cell<bool> = const { Cell::new(false) };
    /// How the connection panics when an operation of a session uses it.
    static PANICS: Cell<Option<Panics>> = const { Cell::new(None) };
    /// How many uses of the connection come before the one that panics.
    static PASSES: Cell<usize> = const { Cell::new(0) };
    /// Whether the connection cannot be borrowed since it panicked.
    static POISONED: Cell<bool> = const { Cell::new(false) };
}

#[derive(Clone, Copy)]
enum Panics {
    /// Before the operation on the connection.
    Before,
    /// Inside it.
    Inside,
    /// Inside it, and at every later one, as a mutex whose poison the host
    /// does not take.
    Poisons,
}

/// Notes while the state of a session is borrowed.
pub(super) enum Noting {}

impl Noting {
    pub(super) fn share<T>(state: T) -> Noted<T> {
        Noted(Rc::new(RefCell::new(state)))
    }
}

pub(super) struct Noted<T>(Rc<RefCell<T>>);

impl<T> Clone for Noted<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> nitori_sync::MutState for Noted<T> {
    type State = T;
    fn with_mut<U>(&mut self, op: impl FnOnce(&mut T) -> U) -> U {
        self.with(op)
    }
}
impl<T> SharedState for Noted<T> {
    fn with<R>(&self, op: impl FnOnce(&mut T) -> R) -> R {
        struct Borrowed;
        impl Drop for Borrowed {
            fn drop(&mut self) {
                BORROWED.set(false);
            }
        }
        let mut state = self.0.borrow_mut();
        BORROWED.set(true);
        let _borrowed = Borrowed;
        op(&mut state)
    }
}

#[derive(Clone)]
pub(super) struct Connection(pub(super) common::Shared<Wt>);

impl nitori_sync::MutState for Connection {
    type State = ConnectionCore<Wt>;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl nitori_sync::SharedState for Connection {
    fn with<R>(&self, op: impl FnOnce(&mut ConnectionCore<Wt>) -> R) -> R {
        assert!(!POISONED.get(), "the connection is poisoned");
        let panics = match PASSES.get() {
            _ if !BORROWED.get() => None,
            0 => PANICS.take(),
            passes => {
                PASSES.set(passes - 1);
                None
            }
        };
        if let Some(Panics::Before) = panics {
            panic!("in an operation of the session");
        }
        nitori_sync::SharedState::with(&self.0, |driver| {
            let output = op(driver);
            if let Some(Panics::Inside | Panics::Poisons) = panics {
                POISONED.set(matches!(panics, Some(Panics::Poisons)));
                panic!("in an operation of the connection");
            }
            output
        })
    }
}

/// Has the first operation of a session that uses the connection panic, after
/// it had the connection keep its wakers.
fn panic_with(panics: Panics) {
    PANICS.set(Some(panics));
    PASSES.set(1);
}

struct Case {
    client: End<Wt>,
    server: End<Wt>,
    peer: RunningSession<
        common::Shared<Wt>,
        Client,
        hatate_connection_web_transport::LocalSession<common::Shared<Wt>, Client>,
    >,
    session: RunningSession<
        Connection,
        Server,
        Noted<hatate_connection_web_transport::SessionCore<Connection, Server>>,
    >,
}

/// The same with a peer that writes the bytes of the CONNECT stream itself.
struct RawCase {
    client: End<Wt>,
    server: End<Wt>,
    request: Request<Wt, Client>,
    session: RunningSession<
        Connection,
        Server,
        Noted<hatate_connection_web_transport::SessionCore<Connection, Server>>,
    >,
}

impl RawCase {
    fn new() -> Self {
        Self::with_limit(None)
    }

    /// The peer can write `limit` bytes on the CONNECT stream.
    fn with_limit(limit: Option<usize>) -> Self {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        settle(&client, &server);
        if let Some(limit) = limit {
            client.layer.limit_next_write(limit);
        }
        let mut request = complete(&ends, client.handle.open_request()).unwrap();
        complete(
            &ends,
            HeadersFrame(connect("/session"))
                .encode_into(request.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let handle = ConnectionHandle::new(Connection(server.shared.clone())).unwrap();
        let mut accepted = complete(&ends, handle.accept_request()).unwrap();
        let head = complete(
            &ends,
            accepted
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
        let session = Session::declare(accepted).unwrap();
        let session = crate::common::running_with(
            complete(&ends, session.write_response(response(200))).unwrap(),
            Noting::share,
        );
        Self {
            session,
            client,
            server,
            request,
        }
    }
}

impl Case {
    fn new() -> Self {
        let RawCase {
            client,
            server,
            request,
            session,
        } = RawCase::new();
        let peer = Session::declare(request).unwrap();
        let peer = crate::common::running(common::read_response(&client, &server, peer, 200));
        super::probe_connection(&server.shared);
        let case = Self {
            peer,
            session,
            client,
            server,
        };
        reset();
        case
    }
}

#[test]
fn an_abort_wakes_the_tasks_of_a_session_outside_its_state() {
    let Case { session, .. } = &mut Case::new();
    let streams = session.session.clone();
    let mut accepting = pin!(streams.accept_unidirectional());
    // A second task takes over the driver from the first.
    wait(DRIVING, pin!(&mut session.driver));
    wait(DRIVING, pin!(&mut session.driver));
    wait(ACCEPTING, accepting.as_mut());
    let mut reading = pin!(session.reader.next_event());
    wait(READING, reading.as_mut());
    reset();
    session
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    let [driving, reading, accepting] = WOKEN.get();
    assert_ne!(driving, 0);
    assert_eq!((reading, accepting), (1, 1));
}

#[test]
fn a_dropped_driver_wakes_the_tasks_of_a_session_outside_its_state() {
    let Case { session, .. } = Case::new();
    let mut accepting = pin!(session.session.accept_unidirectional());
    let mut reader = session.reader;
    let mut reading = pin!(reader.next_event());
    wait(ACCEPTING, accepting.as_mut());
    wait(READING, reading.as_mut());
    drop(session.driver);
    assert_eq!(WOKEN.get(), [0, 1, 1]);
}

#[test]
fn a_driver_that_is_dropped_does_not_wake_its_task() {
    let Case {
        client: _client,
        server: _server,
        peer: _peer,
        mut session,
    } = Case::new();
    wait(DRIVING, pin!(&mut session.driver));
    drop(session.driver);
    assert_eq!(WOKEN.get(), [0; 3]);
}

#[test]
fn a_capsule_that_is_dropped_does_not_wake_its_task() {
    let RawCase {
        client,
        server,
        mut request,
        mut session,
    } = RawCase::new();
    let wire = capsule(5, b"abc");
    let (first, _) = wire.split_at(wire.len() - 2);
    let ends = [&client, &server];
    complete(
        &ends,
        Data(DirectAccess(first)).encode_into(request.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert!(poll(pin!(&mut session.driver)).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut value))) =
        poll(pin!(session.reader.next_event()))
    else {
        panic!("the capsule arrived");
    };
    complete(&ends, value.payload.read_chunk_unpin(NonZeroUsize::MIN)).unwrap();
    reset();
    wait(
        READING,
        pin!(value.payload.read_chunk_unpin(NonZeroUsize::MIN)),
    );
    drop(value);
    assert_eq!((WOKEN.get(), DROPPED.get()), ([0; 3], 1));
}

#[test]
fn a_read_that_is_given_up_lets_go_of_its_waker_outside_the_state_of_the_session() {
    let RawCase {
        client,
        server,
        mut request,
        mut session,
    } = RawCase::with_limit(Some(200));
    let ends = [&client, &server];
    // The value ends in the middle of a DATA frame, whose rest the reader of
    // the value waits for in the layer.
    let wire = capsule(5, &[7; 300]);
    let mut writing = pin!(
        Data(DirectAccess(wire.as_slice()))
            .encode_into(request.send.part_mut::<hatate_connection::Http>())
    );
    assert!(poll(writing.as_mut()).is_pending());
    assert!(poll(pin!(&mut session.driver)).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut value))) =
        poll(pin!(session.reader.next_event()))
    else {
        panic!("the capsule arrived");
    };
    complete(&ends, value.payload.read_chunk_unpin(NonZeroUsize::MAX)).unwrap();
    BORROW.set(Some(Rc::new(|| {
        assert!(!BORROWED.get(), "the state of the session is borrowed");
    })));
    reset();
    for _ in 0..2 {
        wait(
            READING,
            pin!(value.payload.read_chunk_unpin(NonZeroUsize::MIN)),
        );
    }
    drop(value);
    assert_eq!(DROPPED.get(), 1, "the layer still has the second");
    assert!(poll(pin!(&mut session.driver)).is_pending());
    assert_eq!((WOKEN.get(), DROPPED.get()), ([0; 3], 2));
}

#[test]
fn an_event_wakes_the_reader_outside_the_state_of_the_session() {
    let Case {
        client,
        server,
        peer,
        session,
    } = &mut Case::new();
    let mut reading = pin!(session.reader.next_event());
    wait(DRIVING, pin!(&mut session.driver));
    wait(READING, reading.as_mut());
    complete(&[client, server], peer.writer.request_drain()).unwrap();
    reset();
    wait(DRIVING, pin!(&mut session.driver));
    assert_eq!(WOKEN.get()[READING], 1);
    assert!(matches!(
        poll(reading.as_mut()),
        Poll::Ready(Ok(SessionEvent::DrainRequested { .. }))
    ));
}

#[test]
fn a_wait_for_an_event_lets_go_of_its_waker_outside_the_state_of_the_session() {
    let Case { session, .. } = &mut Case::new();
    let mut reading = Box::pin(session.reader.next_event());
    wait(READING, reading.as_mut());
    wait(READING, reading.as_mut());
    assert_eq!(DROPPED.get(), 1);
    drop(reading);
    assert_eq!((WOKEN.get(), DROPPED.get()), ([0; 3], 2));
}

#[test]
fn tasks_that_panic_leave_no_direction_of_the_connect_stream_open_and_no_task_waiting() {
    let RawCase {
        client,
        server,
        request,
        session,
    } = RawCase::with_limit(Some(200));
    let ends = [&client, &server];
    let (mut send, mut receive) = (request.send, request.receive);
    let head = complete(
        &ends,
        receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
    // Two tasks of the peer wait on the stream in the layer, which wakes them
    // from the calls that end its two directions.
    let panics = || Waker::from(Arc::new(Panicking::default()));
    let mut writing = Box::pin(async {
        while Data(*b"more")
            .encode_into(send.part_mut::<hatate_connection::Http>())
            .await
            .is_ok()
        {}
    });
    let waker = panics();
    let cx = &mut Context::from_waker(&waker);
    assert!(writing.as_mut().poll(cx).is_pending());
    let mut reading = Box::pin(
        receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    let waker = panics();
    let cx = &mut Context::from_waker(&waker);
    assert!(reading.as_mut().poll(cx).is_pending());
    BORROW.set(None);
    let mut accepting = pin!(session.session.accept_unidirectional());
    wait(ACCEPTING, accepting.as_mut());
    reset();
    let ended = catch_unwind(AssertUnwindSafe(|| drop(session.driver)));
    assert!(ended.is_err(), "the panic goes on to the caller");
    assert_eq!(WOKEN.get()[ACCEPTING], 1);
    let read = complete(&ends, reading);
    assert!(read.is_err(), "the session reset its side");
    // Until the peer hears that it is to stop.
    complete(&ends, writing);
}

#[test]
fn what_follows_a_panic_wakes_the_reader_outside_the_state_of_the_session() {
    for by_driver in [false, true] {
        let Case { session, .. } = &mut Case::new();
        // A task that nothing wakes: the tree of the session wakes it itself
        // when an operation unwinds, inside the borrow.
        assert!(poll(pin!(&mut session.driver)).is_pending());
        let mut reading = pin!(session.reader.next_event());
        wait(READING, reading.as_mut());
        panic_with(Panics::Before);
        let writer = &mut session.writer;
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = writer.abort(ErrorCode::H3_REQUEST_CANCELLED);
        }));
        assert!(unwound.is_err());
        if by_driver {
            assert_eq!(
                poll(pin!(&mut session.driver)),
                Poll::Ready(SessionEnd::DriverDropped)
            );
        } else {
            let ended = writer.abort(ErrorCode::H3_REQUEST_CANCELLED).unwrap_err();
            assert_eq!(ended.end, SessionEnd::DriverDropped);
        }
        assert_eq!((WOKEN.get(), DROPPED.get()), ([0, 1, 0], 1));
    }
}

#[test]
fn a_panic_of_the_connection_unwinds_when_it_cannot_be_borrowed_again() {
    let Case { session, .. } = &mut Case::new();
    panic_with(Panics::Poisons);
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _ = session.writer.abort(ErrorCode::H3_REQUEST_CANCELLED);
    }));
    assert!(unwound.is_err());
    // For the destructors, which use the connection as well.
    POISONED.set(false);
}

#[test]
fn what_the_connection_keeps_when_it_panics_wakes_outside_the_state_of_the_session() {
    let mut panicked = 0;
    // The first use has the connection keep its wakers.
    for passes in 0.. {
        let Case { session, .. } = &mut Case::new();
        let streams = session.session.clone();
        let mut accepting = pin!(streams.accept_unidirectional());
        wait(ACCEPTING, accepting.as_mut());
        PANICS.set(Some(Panics::Inside));
        PASSES.set(passes);
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = session.writer.abort(ErrorCode::H3_REQUEST_CANCELLED);
        }));
        if PANICS.take().is_some() {
            // The operation does not use the connection as often.
            break;
        }
        assert!(unwound.is_err());
        panicked += 1;
        let _ = session.writer.abort(ErrorCode::H3_REQUEST_CANCELLED);
        assert_eq!(WOKEN.get()[ACCEPTING], 1);
    }
    assert_ne!(panicked, 0);
}

#[test]
fn a_reader_that_waits_does_not_use_a_poisoned_connection() {
    let Case { session, .. } = &mut Case::new();
    let mut reading = Box::pin(session.reader.next_event());
    // The probes would use it.
    BORROW.set(None);
    wait(READING, reading.as_mut());
    POISONED.set(true);
    wait(READING, reading.as_mut());
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _reading = reading;
        panic!("in the task of the reader");
    }));
    POISONED.set(false);
    assert!(unwound.is_err());
}

#[test]
fn a_read_that_waits_for_a_frame_does_not_use_a_poisoned_connection() {
    for dropped_in_the_task in [false, true] {
        let RawCase {
            client,
            server,
            request,
            session,
        } = &mut RawCase::new();
        // The probes would use it.
        BORROW.set(None);
        let first = capsule(5, b"abc");
        let (first, _) = first.split_at(first.len() - 2);
        let ends = [&*client, &*server];
        complete(
            &ends,
            Data(DirectAccess(first))
                .encode_into(request.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        assert!(poll(pin!(&mut session.driver)).is_pending());
        let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut value))) =
            poll(pin!(session.reader.next_event()))
        else {
            panic!("the capsule arrived");
        };
        complete(&ends, value.payload.read_chunk_unpin(NonZeroUsize::MIN)).unwrap();
        wait(
            READING,
            pin!(value.payload.read_chunk_unpin(NonZeroUsize::MIN)),
        );
        POISONED.set(true);
        wait(
            READING,
            pin!(value.payload.read_chunk_unpin(NonZeroUsize::MIN)),
        );
        if dropped_in_the_task {
            let unwound = catch_unwind(AssertUnwindSafe(|| drop(value)));
            assert!(
                unwound.is_ok(),
                "returning the cursor needs no connection borrow"
            );
        }
        POISONED.set(false);
    }
}

#[test]
fn the_driver_of_an_ended_session_does_not_use_a_poisoned_connection() {
    let Case { mut session, .. } = Case::new();
    session
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    let driver = session.driver;
    POISONED.set(true);
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _driver = driver;
        panic!("in the task of the driver");
    }));
    POISONED.set(false);
    assert!(unwound.is_err());
}

#[test]
fn after_an_unwind_the_connection_keeps_its_wakers_for_a_session_again() {
    for while_kept in [false, true] {
        let Case {
            client,
            server,
            peer,
            session,
        } = &mut Case::new();
        if while_kept {
            // The driver uses the connection to end the session.
            peer.writer.finish().unwrap();
            settle(client, server);
        }
        let streams = session.session.clone();
        let mut accepting = pin!(streams.accept_unidirectional());
        wait(ACCEPTING, accepting.as_mut());
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            if while_kept {
                panic_with(Panics::Inside);
                let _ = poll(pin!(&mut session.driver));
            } else {
                SharedConnection::with_connection(&server.shared, |_| panic!("in the application"));
            }
        }));
        assert!(unwound.is_err());
        POISONED.set(false);
        // An unwind through the resident now releases the stream waits
        // immediately. A panic outside it leaves the session usable.
        assert_eq!(WOKEN.get(), [0, 0, usize::from(while_kept)]);
        let _ = session.writer.abort(ErrorCode::H3_REQUEST_CANCELLED);
        assert_eq!(WOKEN.get()[ACCEPTING], 1);
    }
}

#[test]
fn a_driver_that_finds_the_end_does_not_wake_itself() {
    let Case {
        client,
        server,
        peer,
        session,
    } = &mut Case::new();
    wait(DRIVING, pin!(&mut session.driver));
    peer.writer.finish().unwrap();
    settle(client, server);
    reset();
    let waker = Waker::from(Arc::new(Probe(DRIVING)));
    let polled = pin!(&mut session.driver).poll(&mut Context::from_waker(&waker));
    assert_eq!(polled, Poll::Ready(SessionEnd::PeerClosed));
    assert_eq!(WOKEN.get(), [0; 3]);
}
