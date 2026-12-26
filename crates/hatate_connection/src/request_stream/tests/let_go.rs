//! What the components do when they are dropped, on their own and in an end:
//! how often they borrow the connection, and what is done outside the borrow.
use alloc::{sync::Arc, task::Wake};
use core::{
    cell::RefCell,
    panic::AssertUnwindSafe,
    pin::{Pin, pin},
    task::{Context, Waker},
};
use std::{
    panic::{catch_unwind, panic_any},
    thread_local,
};

use hatate_wire::error_code::ErrorCode;
use nitori_call::Receiver as _;
use nitori_codec::EncodeInto as _;
use nitori_driver::id::{False, True};
use nitori_io::{ReadChunkHostExt as _, Write as _};
use sakuya_var_int::VarInt;

use super::{
    scripted::ready,
    tracked::{Event, REASON, Tracked, events, panic_at},
    *,
};
use crate::{
    ConnectionComposition, ConnectionDriver, ConnectionHandle, ReleasedReceiveStream,
    RequestSendStream, Server, SharedConnection,
    composition::DriverComposition,
    frame::IntoHeaders,
    protocol::{Selected, SendRequest, StreamSide},
    quic::{AbortReading as _, FinishSending as _, ResetStream as _, ResetStreamAt as _, StreamId},
    request_stream::tests::received::get,
    request_stream::tests::written::response,
    state::KeptRequestEnds,
    stream_ends::{
        StreamEndCapabilities, StreamEndPart, finish_part,
        tests::{Choices, Counted, Log, connection, handle},
    },
    unwinding::Steps,
};

pub(super) type Receives<T> = HttpReceive<Counted<T>, Server>;
type Sends<T> = HttpSend<Counted<T>, Server>;

/// The two components of a request of a server, and what its peer has of the
/// stream.
pub(super) struct Case<T: ConnectionComposition> {
    pub(super) connection: Counted<T>,
    pub(super) record: RequestRecord,
    pub(super) receive: Receives<T>,
    send: Sends<T>,
    pub(super) peer: MemoryBidirectionalStream,
}

impl<T> Case<T>
where
    T: ConnectionComposition<Choices = Choices, Driver: DriverComposition<T>>,
{
    /// The peer sent the head of the request, and has no room to write more.
    pub(super) fn new() -> Self {
        events();
        let (connection, own, peer_layer) = connection::<T>();
        peer_layer.limit_next_write(0);
        let peer = peer_layer.open_bidirectional();
        peer.send.write(&get());
        let stream = own.accept_bidirectional().expect("the stream is opened");
        let id = stream.receive.stream_id();
        let record = RequestRecord::new();
        let (receive, send, kept) = KeptRequestEnds::<T>::share(stream.receive, stream.send);
        connection.with(|driver| driver.request_delivered(id, kept, &record));
        Self {
            receive: HttpReceive::unread(connection.clone(), id, receive, record.clone()),
            send: HttpSend::new(connection.clone(), send, record.clone()),
            connection,
            record,
            peer,
        }
    }

    fn beside(&self, log: &Log<&'static str>) -> Beside<Counted<T>> {
        Beside {
            connection: handle(&self.connection),
            stream: self.receive.id,
            held: true,
            log: log.clone(),
        }
    }
}

/// Another component of an end, which has something to tell.
struct Beside<S: SharedConnection> {
    connection: ConnectionHandle<S>,
    stream: StreamId,
    held: bool,
    log: Log<&'static str>,
}

impl<S: SharedConnection> Unpin for Beside<S> {}

impl<S: SharedConnection> StreamEndCapabilities for Beside<S> {
    type ProvidesReceiveItem = False;
    type ProvidesSendItem = False;
    type HasConnection = True;
}

impl<S: SharedConnection> StreamEndPart<S> for Beside<S> {
    type LocalDrop = Option<Log<&'static str>>;

    fn connection(&self) -> Option<&ConnectionHandle<S>> {
        Some(&self.connection)
    }
    fn stream_id(&self) -> Option<StreamId> {
        Some(self.stream)
    }
    fn is_exclusive(&self) -> bool {
        true
    }
    fn needs_driver(&mut self) -> bool {
        self.held
    }
    fn prepare_in_driver(
        &mut self,
        driver: Option<&mut ConnectionDriver<S::Composition>>,
        local: &mut Option<Log<&'static str>>,
    ) {
        if core::mem::replace(&mut self.held, false) {
            *local = Some(self.log.clone());
            if driver.is_some() {
                self.log.borrow_mut().push("told");
            }
        }
    }
    fn finish_outside_driver(local: Option<Log<&'static str>>, steps: &mut Steps) {
        steps.run(|| {
            if let Some(log) = local {
                log.borrow_mut().push("finished");
            }
        });
    }
}

pub(super) fn receive_end<T: ConnectionComposition, P>(
    http: Receives<T>,
    other: P,
) -> ReceiveEnd<Counted<T>, Server, List2<Receives<T>, P>>
where
    P: StreamEndPart<Counted<T>>,
{
    ReceiveEnd::from_parts(List2(http, other, List0))
}

fn send_end<T: ConnectionComposition, P>(
    http: Sends<T>,
    other: P,
) -> SendEnd<Counted<T>, Server, List2<Sends<T>, P>>
where
    P: StreamEndPart<Counted<T>>,
{
    SendEnd::from_parts(List2(http, other, List0))
}

/// What became of the stream before the ends are dropped.
#[derive(Clone, Copy, Debug)]
enum Before {
    Nothing,
    /// The message was read and written to its end.
    Complete,
    /// The application stopped the one side and reset the other.
    GivenUp,
    HandedOut,
}

impl Before {
    fn happens<T>(self, case: &mut Case<T>)
    where
        T: ConnectionComposition<Choices = Choices, Driver: DriverComposition<T>>,
        Headers: CollectHeaders<Counted<T>>,
        Selected<T>: SendRequest<<Headers as IntoHeaders>::Request>,
    {
        let mut reader = RequestStreamReader::new(&mut case.receive);
        let mut writer = RequestStreamWriter::new(&mut case.send);
        match self {
            Self::Nothing => {}
            Self::Complete => {
                case.peer.send.end();
                assert!(matches!(ready(next(&mut reader)), Ok(Seen::Headers(_))));
                assert!(matches!(ready(next(&mut reader)), Ok(Seen::End)));
                ready(HeadersFrame(response(200, &[])).encode_into(&mut writer)).unwrap();
                writer.finish().unwrap();
            }
            Self::GivenUp => {
                reader.stop_sending(ErrorCode::H3_EXCESSIVE_LOAD);
                writer.reset(ErrorCode::H3_REQUEST_REJECTED);
            }
            Self::HandedOut => {
                assert!(reader.into_stream().is_some());
                assert!(writer.into_send_stream().is_some());
            }
        }
    }
}

/// How often the connection is borrowed while `end` is dropped.
fn borrows<T: ConnectionComposition, E>(connection: &Counted<T>, end: E) -> usize {
    connection.borrows.take();
    drop(end);
    connection.borrows.take()
}

/// Dropping the receiving and the sending component borrows the connection as
/// often as `expected` says, on their own and in an end. An end with another
/// component that tells the connection something borrows it once.
fn assert_borrows<T>(before: Before, expected: [usize; 2])
where
    T: ConnectionComposition<Choices = Choices, Driver: DriverComposition<T>>,
    Headers: CollectHeaders<Counted<T>>,
    Selected<T>: SendRequest<<Headers as IntoHeaders>::Request>,
{
    let case = || {
        let mut case = Case::<T>::new();
        before.happens(&mut case);
        case
    };
    let alone = case();
    let count = [
        borrows(&alone.connection, alone.receive),
        borrows(&alone.connection, alone.send),
    ];
    assert_eq!(count, expected, "{before:?}");

    let ends = case();
    let count = [
        borrows(&ends.connection, receive_end(ends.receive, ())),
        borrows(&ends.connection, send_end(ends.send, ())),
    ];
    assert_eq!(count, expected, "{before:?}");

    let ends = case();
    let log = Log::default();
    let others = (ends.beside(&log), ends.beside(&log));
    let count = [
        borrows(&ends.connection, receive_end(ends.receive, others.0)),
        borrows(&ends.connection, send_end(ends.send, others.1)),
    ];
    assert_eq!(count, [1, 1], "{before:?}");
    assert_eq!(log.take(), ["told", "finished", "told", "finished"]);
}

/// Without a part that tracks requests, only the QPACK encoder is told, of a
/// stream that is read no more.
#[test]
fn an_end_borrows_the_connection_only_to_cancel_where_no_part_tracks_requests() {
    assert_borrows::<Choices>(Before::Nothing, [1, 0]);
    for before in [Before::Complete, Before::GivenUp, Before::HandedOut] {
        assert_borrows::<Choices>(before, [0, 0]);
    }
}

#[test]
fn an_end_borrows_the_connection_once_unless_its_stream_was_handed_out() {
    for before in [Before::Nothing, Before::Complete, Before::GivenUp] {
        assert_borrows::<Tracked>(before, [1, 1]);
    }
    assert_borrows::<Tracked>(Before::HandedOut, [0, 0]);
}

#[test]
fn an_abort_that_is_due_is_carried_out_in_the_same_borrow() {
    for ended in [false, true] {
        let case = Case::<Tracked>::new();
        for side in [StreamSide::Receive, StreamSide::Send] {
            case.record.abort_handle().abort(side, REASON);
        }
        if ended {
            case.connection.with(ConnectionDriver::abandon);
        }
        assert_eq!(borrows(&case.connection, receive_end(case.receive, ())), 1);
        assert_eq!(borrows(&case.connection, send_end(case.send, ())), 1);
        // The end of the connection comes before an abort.
        let codes = if ended {
            [ErrorCode::H3_NO_ERROR, ErrorCode::H3_REQUEST_CANCELLED]
        } else {
            [REASON.code(); 2]
        };
        assert_eq!(case.peer.send.stopped(), Some(codes[0]));
        assert_eq!(case.peer.receive.reset_code(), Some(codes[1]));
        assert_eq!(
            events(),
            [StreamSide::Receive, StreamSide::Send]
                .map(|side| [Event::SideClosed(side), Event::Released(side)])
                .concat()
        );
    }
}

thread_local! {
    static WATCHED: RefCell<Option<Counted<Tracked>>> = const { RefCell::new(None) };
    static WOKEN: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
}

/// Notes whether the watched connection is borrowed when it is woken.
struct Watch;

impl Wake for Watch {
    fn wake(self: Arc<Self>) {
        let borrowed = WATCHED.with_borrow(|watched| {
            let watched = watched.as_ref().expect("a connection is watched");
            watched.is_borrowed()
        });
        WOKEN.with_borrow_mut(|woken| woken.push(borrowed));
    }
}

/// Stopping and resetting the stream wakes tasks of the peer, which may
/// borrow the connection.
#[test]
fn the_stream_is_stopped_and_reset_while_nothing_borrows_the_connection() {
    for composed in [false, true] {
        let mut case = Case::<Tracked>::new();
        WATCHED.set(Some(case.connection.clone()));
        let waker = Waker::from(Arc::new(Watch));
        let mut cx = Context::from_waker(&waker);
        let write = MemorySendStream::poll_write(
            pin!(Pin::new(&mut case.peer.send).view()),
            &mut cx,
            &mut &b"x"[..],
            &(),
        );
        assert!(write.is_pending());
        {
            let mut read = pin!(case.peer.receive.read_chunk_unpin(most()));
            assert!(read.as_mut().poll(&mut cx).is_pending());
        }
        if composed {
            drop(receive_end(case.receive, ()));
            assert_eq!(WOKEN.take(), [false]);
            drop(send_end(case.send, ()));
        } else {
            drop(case.receive);
            assert_eq!(WOKEN.take(), [false]);
            drop(case.send);
        }
        assert_eq!(WOKEN.take(), [false]);
        WATCHED.take();
    }
}

/// A task that panics as it is woken.
struct Panics;

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        panic_any("woken");
    }
}

impl Case<Tracked> {
    /// The head of a response is written, and at the peer a task that panics
    /// as it is woken waits for the direction of `side`. The stream wakes it
    /// from the call that ends the direction.
    fn with_a_waiter_that_panics(side: StreamSide) -> Self {
        let mut case = Self::new();
        let mut writer = RequestStreamWriter::new(&mut case.send);
        ready(HeadersFrame(response(200, &[])).encode_into(&mut writer)).unwrap();
        case.peer.receive.read_available();
        let waker = Waker::from(Arc::new(Panics));
        let mut cx = Context::from_waker(&waker);
        match side {
            StreamSide::Receive => {
                let write = MemorySendStream::poll_write(
                    pin!(Pin::new(&mut case.peer.send).view()),
                    &mut cx,
                    &mut &b"x"[..],
                    &(),
                );
                assert!(write.is_pending());
            }
            StreamSide::Send => {
                let mut read = pin!(case.peer.receive.read_chunk_unpin(most()));
                assert!(read.as_mut().poll(&mut cx).is_pending());
            }
        }
        events();
        case
    }
}

/// Has `ends` end the `side` of a stream, which wakes a task that panics, and
/// checks that the part is told of it nevertheless.
fn assert_closed_with_panic(side: StreamSide, ends: impl FnOnce()) {
    let panic = catch_unwind(AssertUnwindSafe(ends)).unwrap_err();
    assert_eq!(panic.downcast_ref(), Some(&"woken"));
    assert_eq!(events(), [Event::SideClosed(side)]);
}

#[test]
fn a_side_closes_though_ending_its_stream_unwinds() {
    let receives: [fn(&mut Receives<Tracked>); 2] = [
        |receive| receive.stop(ErrorCode::H3_NO_ERROR),
        |receive| drop(receive.interrupted()),
    ];
    for ends in receives {
        let mut case = Case::with_a_waiter_that_panics(StreamSide::Receive);
        assert_closed_with_panic(StreamSide::Receive, || ends(&mut case.receive));
    }
    let sends: [fn(&mut Sends<Tracked>); 2] = [
        |send| send.reset(ErrorCode::H3_REQUEST_CANCELLED),
        |send| drop(send.finish()),
    ];
    for (ends, code) in sends
        .into_iter()
        .zip([Some(ErrorCode::H3_REQUEST_CANCELLED), None])
    {
        let mut case = Case::with_a_waiter_that_panics(StreamSide::Send);
        assert_closed_with_panic(StreamSide::Send, || ends(&mut case.send));
        // A message that ended is not reset any more.
        drop(case.send);
        assert_eq!(case.peer.receive.reset_code(), code);
        assert_eq!(events(), [Event::Released(StreamSide::Send)]);
    }
}

#[test]
fn a_side_closes_though_ending_a_stream_that_was_handed_out_unwinds() {
    let case = Case::with_a_waiter_that_panics(StreamSide::Receive);
    let Some(ReleasedReceiveStream::Unread(mut stream)) =
        RequestStreamReader::new(case.receive).into_stream()
    else {
        panic!("nothing was read of the stream");
    };
    events();
    assert_closed_with_panic(StreamSide::Receive, || {
        stream.abort_reading(ErrorCode::H3_NO_ERROR);
    });
    drop(stream);
    assert_eq!(events(), [Event::Released(StreamSide::Receive)]);

    let sends: [fn(&mut RequestSendStream<Counted<Tracked>>); 3] = [
        |stream| stream.reset(ErrorCode::H3_REQUEST_CANCELLED),
        |stream| stream.finish().unwrap(),
        |stream| {
            stream
                .reset_stream_at(ErrorCode::H3_REQUEST_CANCELLED, VarInt::ZERO)
                .unwrap();
        },
    ];
    for ends in sends {
        let case = Case::with_a_waiter_that_panics(StreamSide::Send);
        let mut stream = RequestStreamWriter::new(case.send)
            .into_send_stream()
            .unwrap();
        assert_closed_with_panic(StreamSide::Send, || ends(&mut stream));
        drop(stream);
        assert_eq!(events(), [Event::Released(StreamSide::Send)]);
    }
}

/// What the panic of dropping `end` says.
pub(super) fn panic_of<E>(end: E) -> &'static str {
    let panic = catch_unwind(AssertUnwindSafe(|| drop(end))).expect_err("the panic goes on");
    panic
        .downcast_ref::<&'static str>()
        .expect("a panic of the test")
}

#[test]
fn a_part_that_panics_as_it_is_told_keeps_neither_the_stream_nor_the_other_components() {
    for composed in [false, true] {
        let case = Case::<Tracked>::new();
        let log = Log::default();
        let others = (case.beside(&log), case.beside(&log));
        case.connection.borrows.take();
        panic_at(Event::SideClosed(StreamSide::Receive));
        let told = if composed {
            panic_of(receive_end(case.receive, others.0))
        } else {
            panic_of(case.receive)
        };
        assert_eq!(told, "told");
        assert_eq!(case.connection.borrows.take(), 1);
        assert_eq!(case.peer.send.stopped(), Some(ErrorCode::H3_NO_ERROR));

        panic_at(Event::SideClosed(StreamSide::Send));
        let told = if composed {
            panic_of(send_end(case.send, others.1))
        } else {
            panic_of(case.send)
        };
        assert_eq!(told, "told");
        assert_eq!(case.connection.borrows.take(), 1);
        assert_eq!(
            case.peer.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_CANCELLED)
        );
        if composed {
            assert_eq!(log.take(), ["told", "finished", "told", "finished"]);
        }
    }
}

/// Such as a mutex that is poisoned.
#[test]
fn a_connection_that_cannot_be_borrowed_does_not_keep_the_streams() {
    for composed in [false, true] {
        let case = Case::<Tracked>::new();
        let log = Log::default();
        let others = (case.beside(&log), case.beside(&log));
        case.connection.refuses.set(true);
        let told = if composed {
            [
                panic_of(receive_end(case.receive, others.0)),
                panic_of(send_end(case.send, others.1)),
            ]
        } else {
            [panic_of(case.receive), panic_of(case.send)]
        };
        assert_eq!(told, ["refused"; 2]);
        assert_eq!(case.peer.send.stopped(), Some(ErrorCode::H3_NO_ERROR));
        assert_eq!(
            case.peer.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_CANCELLED)
        );
        assert_eq!(events(), []);
        if composed {
            assert_eq!(log.take(), ["finished"; 2]);
        }
    }
}

#[test]
fn a_component_lets_go_once() {
    let mut case = Case::<Tracked>::new();
    case.connection.borrows.take();
    finish_part::<Counted<Tracked>, _>(&mut case.receive);
    finish_part::<Counted<Tracked>, _>(&mut case.send);
    assert_eq!(case.connection.borrows.take(), 2);
    assert_eq!(events().len(), 4);
    finish_part::<Counted<Tracked>, _>(&mut case.receive);
    finish_part::<Counted<Tracked>, _>(&mut case.send);
    drop((case.receive, case.send));
    assert_eq!(case.connection.borrows.take(), 0);
    assert_eq!(events(), []);
}
