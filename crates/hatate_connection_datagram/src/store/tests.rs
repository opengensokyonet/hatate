use alloc::{sync::Arc, task::Wake, vec, vec::Vec};
use core::{
    num::NonZeroUsize,
    sync::atomic::{AtomicUsize, Ordering},
};

use hatate_connection::protocol::{
    RequestAbort,
    StreamSide::{Receive, Send},
};
use sakuya_var_int::VarInt;

use super::*;
use Stage::{Deferred, Forbidden, Initial, Managed, ManagedQueue, Opened as Open};

mod application;
mod hooks;
mod receiving;

type Store = DatagramStore<u8>;
type Polled = Poll<Result<Option<Value<Bytes, u8>>, NoDatagramSemanticsError>>;

/// The states of a record, by what they mean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The connection answers, and datagrams wait unclaimed.
    Initial,
    /// The connection answers, and the stream has a queue.
    Deferred,
    /// The application answers, and datagrams wait unclaimed.
    Managed,
    /// The application answers, and the stream has a queue.
    ManagedQueue,
    Opened,
    Forbidden,
}

const STAGES: [Stage; 6] = [Initial, Deferred, Managed, ManagedQueue, Open, Forbidden];

const PLAIN: RequestHead = RequestHead::WithoutProtocol;
const LISTED: RequestHead = RequestHead::ExtendedConnect { listed: true };
const UNLISTED: RequestHead = RequestHead::ExtendedConnect { listed: false };

/// Puts the stream 1, which was just delivered, into a stage.
type Bring = fn(&mut Store, Stage, &mut Effects);

/// By what the application does, and by the head of the request where that can.
const WAYS: [Bring; 2] = [bring_to, bring_to_by_head];

#[derive(Default)]
struct Task(AtomicUsize);

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Task {
    fn woken(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

fn task() -> (Arc<Task>, Waker) {
    let task = Arc::new(Task::default());
    (task.clone(), task.into())
}

fn bounds(datagrams: usize, bytes: usize) -> QueueBounds {
    QueueBounds {
        datagrams: NonZeroUsize::new(datagrams).unwrap(),
        bytes,
    }
}

/// The request stream with the Quarter Stream ID `quarter`.
fn stream(quarter: u32) -> StreamId {
    StreamId::new(VarInt::from_u32(4 * quarter))
}

fn item(payload: &'static [u8], metadata: u8) -> Value<Bytes, u8> {
    Value {
        value: Bytes::from_static(payload),
        metadata,
    }
}

fn effects() -> Effects {
    Effects {
        aborts: Vec::new(),
        wakes: Wakes::of_connection(),
    }
}

fn store() -> Store {
    DatagramStore::new(StoreBounds::default())
}

fn status(code: u16) -> StatusCode {
    StatusCode::new(code).unwrap()
}

/// A datagram for a stream that is still read, or that the application can
/// still be given.
fn receive(store: &mut Store, id: StreamId, item: Value<Bytes, u8>, effects: &mut Effects) {
    store.receive(id, item, || false, || true, |_| {}, effects);
}

fn poll(store: &mut Store, id: StreamId, effects: &mut Effects) -> Polled {
    store.poll_receive(id, &mut None, Waker::noop(), true, effects)
}

/// Puts the stream 1, which was just delivered, into `stage`.
fn bring_to(store: &mut Store, stage: Stage, effects: &mut Effects) {
    let id = stream(1);
    match stage {
        Initial => {}
        Deferred => store.move_to_stream_queue(id).unwrap(),
        Managed => store.disable_fallback(id).unwrap(),
        ManagedQueue => {
            store.disable_fallback(id).unwrap();
            store.move_to_stream_queue(id).unwrap();
        }
        Open => store.open(id).unwrap(),
        Forbidden => assert_eq!(store.forbid(id, effects), ForbidOutcome::Forbidden),
    }
    assert_eq!(stage_of(store, id), Some(stage));
}

/// Every stage with every way to it, which has a number.
fn stages_and_ways() -> impl Iterator<Item = (Stage, (usize, Bring))> {
    STAGES
        .into_iter()
        .flat_map(|stage| WAYS.into_iter().enumerate().map(move |way| (stage, way)))
}

/// As [`bring_to`], by the head of the request if that can decide `stage`.
fn bring_to_by_head(store: &mut Store, stage: Stage, effects: &mut Effects) {
    let id = stream(1);
    match stage {
        Managed => store.head_settled(id, LISTED, effects),
        ManagedQueue => {
            store.move_to_stream_queue(id).unwrap();
            store.head_settled(id, LISTED, effects);
        }
        Forbidden => store.head_settled(id, PLAIN, effects),
        Initial | Deferred | Open => bring_to(store, stage, effects),
    }
    assert_eq!(stage_of(store, id), Some(stage));
}

/// The stream 1 in `stage`, with the datagrams "a" and "bc" unless it is
/// forbidden, and one of the stream 2, which was not delivered.
fn in_stage(stage: Stage, effects: &mut Effects) -> Store {
    in_stage_by(bring_to, stage, effects)
}

/// As [`in_stage`], brought there by `bring`.
fn in_stage_by(bring: Bring, stage: Stage, effects: &mut Effects) -> Store {
    let mut store = store();
    store.deliver(stream(1), 0, RequestAbortHandle::for_test());
    bring(&mut store, stage, effects);
    if stage != Forbidden {
        receive(&mut store, stream(1), item(b"a", 1), effects);
        receive(&mut store, stream(2), item(b"other", 9), effects);
        receive(&mut store, stream(1), item(b"bc", 2), effects);
        assert_eq!(waiting(&store, stream(1)), [1, 2]);
    }
    store
}

fn stage_of<M>(store: &DatagramStore<M>, id: StreamId) -> Option<Stage> {
    store.streams.get(&id).map(|stored| match &stored.state {
        State::Automatic(known) => match (known.answers(), &known.place) {
            (Answers::Connection, Place::Connection) => Initial,
            (Answers::Connection, Place::Stream(_)) => Deferred,
            (Answers::Application, Place::Connection) => Managed,
            (Answers::Application, Place::Stream(_)) => ManagedQueue,
            (Answers::Nobody, _) => Forbidden,
        },
        State::SelfManaged {
            place: Place::Connection,
        } => Managed,
        State::SelfManaged {
            place: Place::Stream(_),
        } => ManagedQueue,
        State::Open { .. } => Open,
        State::Forbidden { .. } => Forbidden,
    })
}

fn sides(store: &Store, id: StreamId) -> (Side, Side) {
    let stored = &store.streams[&id];
    (stored.receive, stored.send)
}

/// The metadata of the datagrams of `id` that wait, wherever they do. They
/// wait in one place only.
fn waiting(store: &Store, id: StreamId) -> Vec<u8> {
    let unclaimed: Vec<u8> = store
        .unclaimed
        .iter()
        .filter(|entry| entry.stream == id)
        .map(|entry| entry.item.metadata)
        .collect();
    let queued = queue_of(store, id).map_or_else(Vec::new, |queue| {
        queue.iter().map(|item| item.metadata).collect()
    });
    assert!(unclaimed.is_empty() || queue_of(store, id).is_none());
    [unclaimed, queued].concat()
}

fn queue_of(store: &Store, id: StreamId) -> Option<&Queue<Value<Bytes, u8>>> {
    match &store.streams.get(&id)?.state {
        State::Automatic(Automatic {
            place: Place::Stream(queue),
            ..
        })
        | State::SelfManaged {
            place: Place::Stream(queue),
        }
        | State::Open { queue, .. } => Some(queue),
        State::Automatic(_) | State::SelfManaged { .. } | State::Forbidden { .. } => None,
    }
}

/// The reason left for an end of `id`, taken.
fn abort_left(store: &Store, id: StreamId, side: StreamSide) -> Option<RequestAbort> {
    match &store.streams[&id].state {
        State::Automatic(Automatic { abort, .. }) | State::Forbidden { abort } => {
            abort.test_take(side)
        }
        State::SelfManaged { .. } | State::Open { .. } => None,
    }
}
