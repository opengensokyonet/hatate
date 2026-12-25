//! Each operation of the application in each state, while the connection lives
//! and after it ended.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Move,
    Disable,
    Forbid,
    /// Both directions, with the datagrams that wait.
    Close,
    /// Both directions.
    CloseKeeping,
    Stop,
    Drain,
    Use,
}

use Operation::{Close, CloseKeeping, Disable, Drain, Forbid, Move, Stop, Use};

/// What an operation answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Done,
    WithoutSemantics,
    NotForbidden(ForbidOutcome),
}

use Answer::{Done, NotForbidden, WithoutSemantics};

impl Operation {
    fn run(self, store: &mut Store, id: StreamId, effects: &mut Effects) -> Answer {
        let result = match self {
            Move => store.move_to_stream_queue(id),
            Disable => store.disable_fallback(id),
            Forbid => {
                return match store.forbid(id, effects) {
                    ForbidOutcome::Forbidden => Done,
                    other => NotForbidden(other),
                };
            }
            Close => store.close(id, true, effects),
            CloseKeeping => store.close(id, false, effects),
            Stop => store.stop_receiving(id, false, effects),
            Drain => store.stop_receiving(id, true, effects),
            Use => store.open(id),
        };
        match result {
            Ok(()) => Done,
            Err(NoDatagramSemanticsError) => WithoutSemantics,
        }
    }

    const fn drains(self) -> bool {
        matches!(self, Close | Drain)
    }
}

const OPEN: (Side, Side) = (Side::Open, Side::Open);
const NO_RECEIVE: (Side, Side) = (Side::Stopped, Side::Open);
const NEITHER: (Side, Side) = (Side::Stopped, Side::Stopped);
const CLOSED: (Side, Side) = (Side::Closed, Side::Closed);

const MANAGED: Answer = NotForbidden(ForbidOutcome::AlreadyAppManaged);
const USED: Answer = NotForbidden(ForbidOutcome::AlreadyOpen);
const ENDED: Answer = NotForbidden(ForbidOutcome::ConnectionEnded);

#[test]
fn every_operation_in_every_state() {
    // In the order of `STAGES`; the last is `Forbidden`, where only `Forbid`
    // is answered otherwise.
    let table = [
        (
            Move,
            OPEN,
            [
                (Done, Deferred),
                (Done, Deferred),
                (Done, ManagedQueue),
                (Done, ManagedQueue),
                (Done, Open),
                (WithoutSemantics, Forbidden),
            ],
        ),
        (
            Disable,
            OPEN,
            [
                (Done, Managed),
                (Done, ManagedQueue),
                (Done, Managed),
                (Done, ManagedQueue),
                (Done, Open),
                (WithoutSemantics, Forbidden),
            ],
        ),
        (
            Forbid,
            OPEN,
            [
                // A datagram came, so these abort: checked below.
                (Done, Forbidden),
                (Done, Forbidden),
                (MANAGED, Managed),
                (MANAGED, ManagedQueue),
                (USED, Open),
                (Done, Forbidden),
            ],
        ),
        (Close, NEITHER, opens()),
        (CloseKeeping, NEITHER, opens()),
        (Stop, NO_RECEIVE, opens()),
        (Drain, NO_RECEIVE, opens()),
        (Use, OPEN, opens()),
    ];
    for (operation, sides_after, row) in table {
        for (stage, (way, bring)) in stages_and_ways() {
            let (answer, after) = row[stage as usize];
            let case = (operation, stage, way);
            let mut effects = effects();
            let mut store = in_stage_by(bring, stage, &mut effects);
            let answered = operation.run(&mut store, stream(1), &mut effects);
            assert_eq!(answered, answer, "{case:?}");
            assert_eq!(stage_of(&store, stream(1)), Some(after), "{case:?}");
            let aborted = after == Forbidden && stage != Forbidden;
            let expected = match () {
                () if aborted => CLOSED,
                () if after == Forbidden => OPEN,
                () => sides_after,
            };
            assert_eq!(sides(&store, stream(1)), expected, "{case:?}");
            assert_eq!(effects.aborts.len(), if aborted { 2 } else { 0 });
            let left: &[u8] = if operation.drains() || after == Forbidden {
                &[]
            } else {
                &[1, 2]
            };
            assert_eq!(waiting(&store, stream(1)), left, "{case:?}");
            // Another request keeps what is its own.
            let other: &[u8] = if stage == Forbidden { &[] } else { &[9] };
            assert_eq!(waiting(&store, stream(2)), other, "{case:?}");

            // The same once more changes nothing.
            let again = operation.run(&mut store, stream(1), &mut effects);
            assert_eq!(again, answer, "{case:?}");
            assert_eq!(stage_of(&store, stream(1)), Some(after), "{case:?}");
            assert_eq!(sides(&store, stream(1)), expected, "{case:?}");
            assert_eq!(waiting(&store, stream(1)), left, "{case:?}");
        }
    }
}

const fn opens() -> [(Answer, Stage); 6] {
    [
        (Done, Open),
        (Done, Open),
        (Done, Open),
        (Done, Open),
        (Done, Open),
        (WithoutSemantics, Forbidden),
    ]
}

#[test]
fn every_operation_in_every_state_after_the_connection_ended() {
    for operation in [Move, Disable, Forbid, Close, CloseKeeping, Stop, Drain, Use] {
        for (stage, (way, bring)) in stages_and_ways() {
            let case = (operation, stage, way);
            let mut effects = effects();
            let mut ended = in_stage_by(bring, stage, &mut effects).end(&mut effects);
            assert_eq!(stage_of(&ended, stream(1)), Some(stage), "{case:?}");
            let answered = operation.run(&mut ended, stream(1), &mut effects);
            let (answer, after) = match (operation, stage) {
                (Forbid, Forbidden) => (Done, Forbidden),
                (Forbid, _) => (ENDED, stage),
                (_, Forbidden) => (WithoutSemantics, Forbidden),
                (Move, Initial | Deferred) => (Done, Deferred),
                (Move, Managed | ManagedQueue) | (Disable, Deferred | ManagedQueue) => {
                    (Done, ManagedQueue)
                }
                (Disable, Initial | Managed) => (Done, Managed),
                _ => (Done, Open),
            };
            assert_eq!(answered, answer, "{case:?}");
            assert_eq!(stage_of(&ended, stream(1)), Some(after), "{case:?}");
            // Directions that are closed are not merely stopped again.
            assert_eq!(sides(&ended, stream(1)), CLOSED, "{case:?}");
            assert!(effects.aborts.is_empty(), "{case:?}");
            let left: &[u8] = if operation.drains() || stage == Forbidden {
                &[]
            } else {
                &[1, 2]
            };
            assert_eq!(waiting(&ended, stream(1)), left, "{case:?}");
        }
    }
}

#[test]
fn a_stream_without_a_record_has_nothing_and_refuses_nothing() {
    for (mut store, forbidden) in [
        (store(), Done),
        // What is left when the connection could not be kept.
        (Store::default(), ENDED),
    ] {
        let mut effects = effects();
        for operation in [Move, Disable, Close, CloseKeeping, Stop, Drain, Use] {
            let answered = operation.run(&mut store, stream(1), &mut effects);
            assert_eq!(answered, Done, "{operation:?}");
        }
        assert_eq!(Forbid.run(&mut store, stream(1), &mut effects), forbidden);
        assert_eq!(
            poll(&mut store, stream(1), &mut effects),
            Poll::Ready(Ok(None))
        );
        assert_eq!(store.check_semantics(stream(1)), Ok(()));
        assert!(!store.is_open(stream(1)));
        assert!(!store.send_side_open(stream(1)));
        assert_eq!(store.lost_before_accept(stream(1)), 0);
        store.let_go(stream(1), Receive, &mut effects);
        store.side_closed(stream(1), Send, &mut effects);
        store.head_given_up(stream(1));
        store.final_response(stream(1), status(404), &mut effects);
        store.head_settled(stream(1), RequestHead::WithoutProtocol, &mut effects);
        store.wake_receivers(stream(1), &mut effects);
        assert!(store.is_empty());
        assert!(effects.aborts.is_empty());
    }
}

#[test]
fn a_receive_uses_the_datagrams_and_gives_them_in_order_with_their_metadata() {
    for ended in [false, true] {
        for (stage, (_, bring)) in stages_and_ways() {
            let mut effects = effects();
            let mut store = in_stage_by(bring, stage, &mut effects);
            if ended {
                store = store.end(&mut effects);
            }
            if stage == Forbidden {
                let polled = poll(&mut store, stream(1), &mut effects);
                assert_eq!(polled, Poll::Ready(Err(NoDatagramSemanticsError)));
                assert_eq!(stage_of(&store, stream(1)), Some(Forbidden));
                continue;
            }
            for next in [item(b"a", 1), item(b"bc", 2)] {
                let polled = poll(&mut store, stream(1), &mut effects);
                assert_eq!(polled, Poll::Ready(Ok(Some(next))));
                assert_eq!(stage_of(&store, stream(1)), Some(Open));
            }
            let polled = poll(&mut store, stream(1), &mut effects);
            if ended {
                assert_eq!(polled, Poll::Ready(Ok(None)));
            } else {
                assert!(polled.is_pending());
            }
        }
    }
}

#[test]
fn only_a_request_with_an_open_direction_may_send() {
    for (stage, (_, bring)) in stages_and_ways() {
        let mut effects = effects();
        let mut store = in_stage_by(bring, stage, &mut effects);
        assert_eq!(store.send_side_open(stream(1)), stage != Forbidden);
        assert_eq!(store.is_open(stream(1)), stage == Open);
        assert_eq!(store.check_semantics(stream(1)).is_ok(), stage != Forbidden);
        assert!(!store.end(&mut effects).send_side_open(stream(1)));
    }
    // To stop receiving leaves the other direction as it is.
    let mut effects = effects();
    let mut store = in_stage(Initial, &mut effects);
    store.stop_receiving(stream(1), true, &mut effects).unwrap();
    assert!(store.send_side_open(stream(1)));
    store.close(stream(1), false, &mut effects).unwrap();
    assert!(!store.send_side_open(stream(1)));

    let mut store = in_stage(Initial, &mut effects);
    store.side_closed(stream(1), Send, &mut effects);
    assert!(!store.send_side_open(stream(1)));
}

#[test]
fn the_queue_of_the_stream_bounds_what_it_takes_over() {
    for stage in [Deferred, Open] {
        let mut effects = effects();
        let mut store = Store::new(StoreBounds {
            stream_queue: bounds(2, 3),
            unclaimed: bounds(9, 99),
        });
        store.deliver(stream(1), 0, RequestAbortHandle::for_test());
        for (payload, metadata) in [(&b"ab"[..], 1), (b"cd", 2), (b"e", 3), (b"", 4)] {
            receive(&mut store, stream(1), item(payload, metadata), &mut effects);
        }
        bring_to(&mut store, stage, &mut effects);
        assert_eq!(waiting(&store, stream(1)), [1, 3], "{stage:?}");
        // One that comes to a full queue is dropped.
        receive(&mut store, stream(1), item(b"", 5), &mut effects);
        assert_eq!(waiting(&store, stream(1)), [1, 3], "{stage:?}");
        assert!(store.unclaimed.is_empty());
    }
}

#[test]
fn metadata_stays_with_its_datagram_to_the_end() {
    let mut effects = effects();
    let mut store = store();
    store.deliver(stream(1), 0, RequestAbortHandle::for_test());
    let payloads: [&[u8]; 3] = [b"unclaimed", b"queued", b"late"];
    receive(&mut store, stream(1), item(payloads[0], 10), &mut effects);
    receive(&mut store, stream(2), item(b"another", 77), &mut effects);
    store.move_to_stream_queue(stream(1)).unwrap();
    receive(&mut store, stream(1), item(payloads[1], 20), &mut effects);
    store.open(stream(1)).unwrap();
    receive(&mut store, stream(1), item(payloads[2], 30), &mut effects);
    let mut ended = store.end(&mut effects);
    for (payload, metadata) in payloads.into_iter().zip([10, 20, 30]) {
        assert_eq!(
            poll(&mut ended, stream(1), &mut effects),
            Poll::Ready(Ok(Some(item(payload, metadata))))
        );
    }
}
