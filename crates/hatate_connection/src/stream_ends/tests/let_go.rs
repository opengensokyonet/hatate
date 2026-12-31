//! How an end and its components let go of the stream.
use alloc::{sync::Arc, task::Wake, vec::Vec};
use core::{panic::AssertUnwindSafe, task::Waker};
use std::panic::{catch_unwind, panic_any};

use hatate_wire::error_code::ErrorCode;
use nitori_driver::nitori_hetero::{List, list::list};
use nitori_sync::IsExclusive as _;

use super::{Choices, Counted, Log, connection, handle};
use crate::{
    ConnectionHandle, ReceiveEnd, Removed, SendEnd, Server, SharedConnection as _,
    protocol::stream_ends::{StreamEndPart, StreamEndParts, finish_part},
    quic::{ResetStream as _, StopSending as _, StreamId, StreamIdentity as _},
    test_support::{MemoryLayer, MemoryReceiveStream, MemorySendStream},
    unwinding::Steps,
    wakes::ConnectionIdentity,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    /// The connection was told, which had ended or not.
    Told { name: &'static str, ended: bool },
    /// The stream was stopped, or reset if it is one that is sent on.
    Stopped(&'static str),
    /// The stream was dropped, while the connection was borrowed or not.
    Dropped { name: &'static str, borrowed: bool },
}
use Event::{Dropped, Stopped, Told};

const fn told(name: &'static str) -> Event {
    Told { name, ended: false }
}

const fn dropped(name: &'static str) -> Event {
    Dropped {
        name,
        borrowed: false,
    }
}

/// One side of a stream.
enum Side {
    Receive(MemoryReceiveStream),
    Send(MemorySendStream),
}

/// The stream that a component holds until it lets go.
struct Held {
    name: &'static str,
    stream: Side,
    code: ErrorCode,
    panics: bool,
    connection: Counted,
    log: Log<Event>,
}

impl Drop for Held {
    fn drop(&mut self) {
        let borrowed = self.connection.is_borrowed();
        self.log.borrow_mut().push(Dropped {
            name: self.name,
            borrowed,
        });
    }
}

/// Who else has a copy of a component.
enum Share {
    Sole,
    Copied(Arc<()>),
    Released,
}

impl Share {
    fn copy(&mut self) -> Self {
        if matches!(self, Self::Sole) {
            *self = Self::Copied(Arc::default());
        }
        match self {
            Self::Copied(copies) => Self::Copied(copies.clone()),
            Self::Sole | Self::Released => Self::Released,
        }
    }

    /// Gives this copy up, unless it is the last.
    fn settle(&mut self) {
        let last = match core::mem::replace(self, Self::Released) {
            Self::Sole => true,
            Self::Copied(copies) => Arc::into_inner(copies).is_some(),
            Self::Released => false,
        };
        if last {
            *self = Self::Sole;
        }
    }
}

/// What a component does when the connection is told.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Telling {
    /// It has nothing to tell.
    Nothing,
    Plain,
    Panics,
    /// It ends the connection, which wakes the tasks that wait for that.
    Ends,
}

/// A component that holds a stream, and notes what is done with it.
struct Holds {
    name: &'static str,
    connection: ConnectionHandle<Counted>,
    /// That of the connection, of a component that tells it.
    identity: Option<ConnectionIdentity>,
    stream: StreamId,
    held: Option<Held>,
    share: Share,
    telling: Telling,
    log: Log<Event>,
}

/// The capability of the component with the stream.
#[derive(nitori_driver::id::Numbered)]
struct Holding;
/// The code of a stream that is let go of, and that of one on a connection
/// that did not end.
const USUAL: ErrorCode = ErrorCode::H3_NO_ERROR;
const ALIVE: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;

impl StreamEndPart<Counted> for Holds {
    type Part = Holding;
    type LocalDrop = Option<Held>;

    fn connection(&self) -> &ConnectionHandle<Counted> {
        &self.connection
    }
    fn stream_id(&self) -> StreamId {
        self.stream
    }
    fn connection_identity(&self) -> Option<ConnectionIdentity> {
        self.identity
    }
    fn is_exclusive(&self) -> bool {
        matches!(self.share, Share::Sole)
    }
    fn needs_driver(&mut self, _: crate::stream_ends::Dropping<Self>) -> bool {
        self.share.settle();
        self.held.is_some() && matches!(self.share, Share::Sole) && self.telling != Telling::Nothing
    }
    fn prepare_in_driver(
        &mut self,
        _: crate::stream_ends::Dropping<Self>,
        driver: Option<&mut crate::ConnectionOp<'_, Choices>>,
        local: &mut Option<Held>,
    ) {
        let needed = self.needs_driver(crate::stream_ends::Dropping::new());
        self.share = Share::Released;
        *local = self.held.take();
        let (true, Some(driver), Some(held)) = (needed, driver, local) else {
            return;
        };
        let ended = driver.end_mut().is_some();
        self.log.borrow_mut().push(Told {
            name: self.name,
            ended,
        });
        if !ended {
            held.code = ALIVE;
        }
        match self.telling {
            Telling::Nothing | Telling::Plain => {}
            Telling::Panics => panic_any(self.name),
            Telling::Ends => driver.abandon(),
        }
    }
    fn finish_outside_driver(local: Option<Held>, steps: &mut Steps) {
        let Some(mut held) = local else {
            return;
        };
        steps.run(|| {
            match &mut held.stream {
                Side::Receive(stream) => stream.stop_sending(held.code),
                Side::Send(stream) => stream.reset(held.code),
            }
            held.log.borrow_mut().push(Stopped(held.name));
            if held.panics {
                panic_any(held.name);
            }
        });
        steps.run(|| drop(held));
    }
}

impl Drop for Holds {
    fn drop(&mut self) {
        finish_part(self, ());
    }
}

struct Case {
    connection: Counted,
    own: MemoryLayer,
    peer: MemoryLayer,
    log: Log<Event>,
}

type End<P> = ReceiveEnd<Counted, Server, P>;

impl Case {
    fn new() -> Self {
        let (connection, own, peer) = connection();
        Self {
            connection,
            own,
            peer,
            log: Log::default(),
        }
    }

    /// A component that receives on a new stream, and the end of the stream
    /// that the peer writes.
    fn holds(&self, name: &'static str, telling: Telling) -> (Holds, MemorySendStream) {
        let raw = self.peer.open_bidirectional();
        let stream = self.own.accept_bidirectional().unwrap().receive;
        let id = stream.stream_id();
        (
            self.holding(name, telling, id, Side::Receive(stream)),
            raw.send,
        )
    }

    /// A component that sends on a new stream, and the end of the stream that
    /// the peer reads.
    fn sends(&self, name: &'static str, telling: Telling) -> (Holds, MemoryReceiveStream) {
        let raw = self.peer.open_bidirectional();
        let stream = self.own.accept_bidirectional().unwrap().send;
        let id = stream.stream_id();
        (
            self.holding(name, telling, id, Side::Send(stream)),
            raw.receive,
        )
    }

    fn holding(&self, name: &'static str, telling: Telling, id: StreamId, stream: Side) -> Holds {
        Holds {
            name,
            connection: handle(&self.connection),
            identity: None,
            stream: id,
            held: Some(Held {
                name,
                stream,
                code: USUAL,
                panics: false,
                connection: self.connection.clone(),
                log: self.log.clone(),
            }),
            share: Share::Sole,
            telling,
            log: self.log.clone(),
        }
    }

    /// Has a task wait for the end of the connection that panics as it is
    /// woken.
    fn wait_with_a_waker_that_panics(&self) -> impl Sized + '_ {
        let waker = Waker::from(Arc::new(Panics));
        let mut wait = alloc::boxed::Box::pin(nitori_sync::Wait::new(&self.connection, |q| {
            &mut q.queues.opening
        }));
        assert!(
            wait.as_mut()
                .poll_if(&mut core::task::Context::from_waker(&waker), |_| true)
                .is_pending()
        );
        self.borrows();
        wait
    }

    fn done(&self) -> Vec<Event> {
        self.log.take()
    }

    fn borrows(&self) -> usize {
        self.connection.borrows.take()
    }
}

fn end<P: StreamEndParts<Counted>>(parts: P) -> End<P> {
    ReceiveEnd::from_parts(parts)
}

/// What the panic of `op` says.
fn panic_of(op: impl FnOnce()) -> &'static str {
    let panic = catch_unwind(AssertUnwindSafe(op)).expect_err("the panic goes on");
    panic
        .downcast_ref::<&'static str>()
        .expect("a panic of the test")
}

#[test]
fn an_end_borrows_the_connection_once_for_all_its_components() {
    let case = Case::new();
    let (first, first_peer) = case.holds("first", Telling::Plain);
    let (second, second_peer) = case.holds("second", Telling::Plain);
    drop(end(list![first, second]));
    assert_eq!(case.borrows(), 1);
    assert_eq!(
        case.done(),
        [
            told("first"),
            told("second"),
            Stopped("first"),
            dropped("first"),
            Stopped("second"),
            dropped("second"),
        ]
    );
    for peer in [first_peer, second_peer] {
        assert_eq!(peer.stopped(), Some(ALIVE));
    }
}

#[test]
fn an_end_with_nothing_to_tell_does_not_borrow_the_connection() {
    let case = Case::new();
    let (component, peer) = case.holds("only", Telling::Nothing);
    drop(end(list![component]));
    drop(end(list![]));
    assert_eq!(case.borrows(), 0);
    assert_eq!(case.done(), [Stopped("only"), dropped("only")]);
    assert_eq!(peer.stopped(), Some(USUAL));
}

/// One that has nothing to tell waits for none that has.
#[test]
fn one_component_that_tells_is_enough_to_borrow_the_connection() {
    for telling in [
        [Telling::Nothing, Telling::Plain],
        [Telling::Plain, Telling::Nothing],
    ] {
        let case = Case::new();
        let (first, _first_peer) = case.holds("first", telling[0]);
        let (second, _second_peer) = case.holds("second", telling[1]);
        drop(end(list![first, second]));
        assert_eq!(case.borrows(), 1);
        assert_eq!(case.done().len(), 5);
    }
}

#[test]
fn components_in_a_second_segment_let_go_as_well() {
    let case = Case::new();
    let (first, _first_peer) = case.holds("first", Telling::Panics);
    let (last, last_peer) = case.holds("last", Telling::Plain);
    let middle = || case.holds("middle", Telling::Plain).0;
    let end = end(list![
        first,
        middle(),
        middle(),
        middle(),
        middle(),
        middle(),
        middle(),
        last
    ]);
    assert_eq!(panic_of(|| drop(end)), "first");
    assert_eq!(case.borrows(), 1);
    let names = [
        "first", "middle", "middle", "middle", "middle", "middle", "middle", "last",
    ];
    let expected = names.into_iter().map(told).chain(
        names
            .into_iter()
            .flat_map(|name| [Stopped(name), dropped(name)]),
    );
    assert_eq!(case.done(), expected.collect::<Vec<_>>());
    assert_eq!(last_peer.stopped(), Some(ALIVE));
}

#[test]
fn a_component_taken_out_lets_go_on_its_own_and_the_end_does_not_repeat_it() {
    let case = Case::new();
    let (component, _peer) = case.holds("taken", Telling::Plain);
    let id = component.stream;
    let whole = end(list![component]);
    assert_eq!(whole.stream_id(), id);
    assert!(whole.is_exclusive());
    let Removed { value, rest } = whole.take::<Holding>();
    assert_eq!(case.done(), [], "it still holds the stream");
    drop(value);
    assert_eq!(case.borrows(), 1);
    assert_eq!(
        case.done(),
        [told("taken"), Stopped("taken"), dropped("taken")]
    );
    drop(rest);
    assert_eq!(case.borrows(), 0);
    assert_eq!(case.done(), []);
}

#[test]
fn the_rest_lets_go_before_the_component_that_was_taken_out() {
    let case = Case::new();
    let (first, _first_peer) = case.holds("first", Telling::Plain);
    let (second, _second_peer) = case.holds("second", Telling::Plain);
    let whole = end(list![second, first]);
    let Removed { value, rest } = whole.take::<Holding>();
    assert_eq!(value.name, "second");
    drop(rest);
    assert_eq!(case.borrows(), 1);
    assert_eq!(
        case.done(),
        [told("first"), Stopped("first"), dropped("first")]
    );
    drop(value);
    assert_eq!(case.borrows(), 1);
    assert_eq!(
        case.done(),
        [told("second"), Stopped("second"), dropped("second")]
    );
}

/// The panic leaves the stream of the first with the caller, outside the
/// borrow: the layer may wake a task there that borrows the connection.
#[test]
fn a_component_that_panics_as_it_tells_does_not_keep_the_others() {
    let case = Case::new();
    let (first, first_peer) = case.holds("first", Telling::Plain);
    let (second, second_peer) = case.holds("second", Telling::Panics);
    let (third, third_peer) = case.holds("third", Telling::Panics);
    let end = end(list![first, second, third]);
    assert_eq!(panic_of(|| drop(end)), "second", "the first panic goes on");
    assert_eq!(case.borrows(), 1);
    assert_eq!(
        case.done(),
        [
            told("first"),
            told("second"),
            told("third"),
            Stopped("first"),
            dropped("first"),
            Stopped("second"),
            dropped("second"),
            Stopped("third"),
            dropped("third"),
        ]
    );
    for peer in [first_peer, second_peer, third_peer] {
        assert_eq!(peer.stopped(), Some(ALIVE));
    }
    // The connection goes on.
    assert!(
        case.connection
            .with_connection(|driver| driver.end_mut().is_none())
    );
}

#[test]
fn a_component_that_panics_as_it_stops_does_not_keep_the_others() {
    let case = Case::new();
    let (mut first, _first_peer) = case.holds("first", Telling::Plain);
    let (mut second, _second_peer) = case.holds("second", Telling::Plain);
    let (third, third_peer) = case.holds("third", Telling::Plain);
    for component in [&mut first, &mut second] {
        component.held.as_mut().unwrap().panics = true;
    }
    let end = end(list![first, second, third]);
    assert_eq!(panic_of(|| drop(end)), "first");
    assert_eq!(case.borrows(), 1);
    let done = case.done();
    assert_eq!(done.len(), 9);
    assert_eq!(done[7..], [Stopped("third"), dropped("third")]);
    assert_eq!(third_peer.stopped(), Some(ALIVE));
}

struct Panics;

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        panic_any("waker");
    }
}

/// The borrow itself is over with a panic: a task that is woken then panics.
#[test]
fn a_waker_that_panics_after_the_borrow_does_not_keep_the_streams() {
    let case = Case::new();
    let _wait = case.wait_with_a_waker_that_panics();
    let (first, first_peer) = case.holds("first", Telling::Ends);
    let (second, second_peer) = case.holds("second", Telling::Nothing);
    let end = end(list![first, second]);
    assert_eq!(panic_of(|| drop(end)), "waker");
    assert_eq!(case.borrows(), 1);
    assert_eq!(
        case.done(),
        [
            told("first"),
            Stopped("first"),
            dropped("first"),
            Stopped("second"),
            dropped("second"),
        ]
    );
    assert_eq!(first_peer.stopped(), Some(ALIVE));
    assert_eq!(second_peer.stopped(), Some(USUAL));
}

#[test]
fn a_sending_end_resets_its_streams_when_a_waker_or_a_component_panics() {
    for (telling, panic) in [(Telling::Ends, "waker"), (Telling::Panics, "second")] {
        let case = Case::new();
        let _wait = (telling == Telling::Ends).then(|| case.wait_with_a_waker_that_panics());
        let (first, first_peer) = case.sends("first", Telling::Plain);
        let (second, second_peer) = case.sends("second", telling);
        let end = SendEnd::<Counted, Server, _>::from_parts(list![first, second]);
        assert_eq!(panic_of(|| drop(end)), panic);
        assert_eq!(case.borrows(), 1);
        assert_eq!(
            case.done(),
            [
                told("first"),
                told("second"),
                Stopped("first"),
                dropped("first"),
                Stopped("second"),
                dropped("second"),
            ]
        );
        for peer in [first_peer, second_peer] {
            assert_eq!(peer.reset_code(), Some(ALIVE));
        }
    }
}

/// Such as a mutex that is poisoned.
#[test]
fn a_connection_that_cannot_be_borrowed_does_not_keep_the_streams() {
    let case = Case::new();
    let (first, first_peer) = case.holds("first", Telling::Plain);
    let (second, _second_peer) = case.holds("second", Telling::Plain);
    case.connection.refuses.set(true);
    let whole = end(list![first]);
    assert_eq!(panic_of(|| drop(whole)), "refused");
    assert_eq!(panic_of(|| drop(second)), "refused");
    assert_eq!(
        case.done(),
        [
            Stopped("first"),
            dropped("first"),
            Stopped("second"),
            dropped("second"),
        ]
    );
    assert_eq!(first_peer.stopped(), Some(USUAL));
}

#[test]
fn a_connection_that_cannot_be_borrowed_does_not_keep_those_of_another_from_theirs() {
    let (case, other) = (Case::new(), Case::new());
    let (first, first_peer) = case.holds("first", Telling::Plain);
    let (mut own, own_peer) = case.holds("own", Telling::Plain);
    let (mut foreign, foreign_peer) = other.holds("foreign", Telling::Plain);
    own.identity = Some(case.connection.driver.borrow().identity());
    foreign.identity = Some(other.connection.driver.borrow().identity());
    case.connection.refuses.set(true);
    let whole = end(list![first, own, foreign]);
    assert_eq!(panic_of(|| drop(whole)), "refused");
    assert_eq!(
        case.done(),
        [
            Stopped("first"),
            dropped("first"),
            Stopped("own"),
            dropped("own"),
        ]
    );
    assert_eq!(
        other.done(),
        [told("foreign"), Stopped("foreign"), dropped("foreign")]
    );
    assert_eq!(other.borrows(), 1);
    for (peer, code) in [
        (first_peer, USUAL),
        (own_peer, USUAL),
        (foreign_peer, ALIVE),
    ] {
        assert_eq!(peer.stopped(), Some(code));
    }
}

#[test]
fn a_component_finds_that_the_connection_ended() {
    let case = Case::new();
    let (component, peer) = case.holds("late", Telling::Plain);
    case.connection.with_connection(|op| op.abandon());
    drop(end(list![component]));
    assert_eq!(
        case.done(),
        [
            Told {
                name: "late",
                ended: true
            },
            Stopped("late"),
            dropped("late"),
        ]
    );
    assert_eq!(peer.stopped(), Some(USUAL));
}

#[test]
fn an_end_dropped_while_a_panic_goes_on_does_not_add_its_own() {
    let case = Case::new();
    let (component, peer) = case.holds("only", Telling::Panics);
    let panic = panic_of(|| {
        let _end = end(list![component]);
        panic_any("before");
    });
    assert_eq!(panic, "before");
    assert_eq!(
        case.done(),
        [told("only"), Stopped("only"), dropped("only")]
    );
    assert_eq!(peer.stopped(), Some(ALIVE));
}

#[test]
fn asking_again_whether_a_component_tells_changes_nothing() {
    let case = Case::new();
    let (mut first, _first_peer) = case.holds("first", Telling::Plain);
    let (mut second, _second_peer) = case.holds("second", Telling::Plain);
    second.share = first.share.copy();
    let mut parts: List![Holds, Holds] = list![first, second];
    assert!(!parts.all_exclusive());

    // Of two copies one is the last, whoever asks first.
    for expected in [[false, true], [false, true]] {
        let needs = [
            parts.0.needs_driver(crate::stream_ends::Dropping::new()),
            parts.1.needs_driver(crate::stream_ends::Dropping::new()),
        ];
        assert_eq!(needs, expected);
        assert!(parts.needs_driver(crate::stream_ends::Dropping::new()));
    }
    drop(end(parts));
    assert_eq!(case.borrows(), 1);
    let tells = case
        .done()
        .into_iter()
        .filter(|event| matches!(event, Told { .. }));
    assert_eq!(tells.collect::<Vec<_>>(), [told("second")]);
}

#[test]
fn nothing_is_told_twice_after_the_components_let_go() {
    let case = Case::new();
    let (first, _peer) = case.holds("only", Telling::Plain);
    let mut parts: List![Holds] = list![first];
    super::super::parts::finish_parts::<Counted, _>(&mut parts);
    assert!(!parts.needs_driver(crate::stream_ends::Dropping::new()));
    assert_eq!(case.done().len(), 3);
    super::super::parts::finish_parts::<Counted, _>(&mut parts);
    drop(parts);
    assert_eq!(case.borrows(), 1);
    assert_eq!(case.done(), []);
}
