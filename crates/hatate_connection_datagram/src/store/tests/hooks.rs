//! What the connection tells: heads, responses, closed directions, its end.
use super::*;

fn both_aborted(effects: &Effects) -> bool {
    effects.aborts == [(stream(1), Receive), (stream(1), Send)]
}

#[test]
fn a_head_decides_only_while_the_connection_answers() {
    for (head, after) in [
        (PLAIN, [Forbidden, Forbidden]),
        (LISTED, [Managed, ManagedQueue]),
        (UNLISTED, [Initial, Deferred]),
    ] {
        for stage in STAGES {
            let mut effects = effects();
            let mut store = in_stage(stage, &mut effects);
            store.head_settled(stream(1), head, &mut effects);
            let expected = match stage {
                Initial => after[0],
                Deferred => after[1],
                other => other,
            };
            let case = (head, stage);
            assert_eq!(stage_of(&store, stream(1)), Some(expected), "{case:?}");
            let aborted = expected == Forbidden && stage != Forbidden;
            assert_eq!(both_aborted(&effects), aborted, "{case:?}");
            if expected != Forbidden {
                assert_eq!(waiting(&store, stream(1)), [1, 2], "{case:?}");
            }
        }
    }
}

/// The stream 1, without datagrams, and with a queue if `queue`.
fn delivered(queue: bool) -> Store {
    let mut store = store();
    store.deliver(stream(1), 0, RequestAbortHandle::for_test());
    if queue {
        store.move_to_stream_queue(stream(1)).unwrap();
    }
    store
}

#[test]
fn a_later_head_takes_the_place_of_an_earlier_one() {
    // Such as a GET and then an extended CONNECT that is listed, and the other
    // way round.
    for earlier in [PLAIN, LISTED, UNLISTED] {
        for (head, after, outcome) in [
            (PLAIN, [Forbidden, Forbidden], ForbidOutcome::Forbidden),
            (
                LISTED,
                [Managed, ManagedQueue],
                ForbidOutcome::AlreadyAppManaged,
            ),
            (UNLISTED, [Initial, Deferred], ForbidOutcome::Forbidden),
        ] {
            for queue in [false, true] {
                let case = (earlier, head, queue);
                let mut effects = effects();
                let mut store = delivered(queue);
                store.head_settled(stream(1), earlier, &mut effects);
                store.head_settled(stream(1), head, &mut effects);
                let expected = after[usize::from(queue)];
                assert_eq!(stage_of(&store, stream(1)), Some(expected), "{case:?}");
                assert!(effects.aborts.is_empty(), "{case:?}");

                // A datagram is taken or aborts as after the later one alone.
                receive(&mut store, stream(1), item(b"x", 1), &mut effects);
                let forbidden = expected == Forbidden;
                assert_eq!(both_aborted(&effects), forbidden, "{case:?}");
                let left: &[u8] = if forbidden { &[] } else { &[1] };
                assert_eq!(waiting(&store, stream(1)), left, "{case:?}");
                assert_eq!(store.forbid(stream(1), &mut effects), outcome, "{case:?}");
            }
        }
    }
}

#[test]
fn a_later_head_aborts_for_a_datagram_that_came_under_an_earlier_one() {
    for earlier in [LISTED, UNLISTED] {
        for stage in [Initial, Deferred] {
            let mut effects = effects();
            let mut store = in_stage(stage, &mut effects);
            store.head_settled(stream(1), earlier, &mut effects);
            assert_eq!(waiting(&store, stream(1)), [1, 2]);
            store.head_settled(stream(1), PLAIN, &mut effects);
            assert!(both_aborted(&effects), "{earlier:?} {stage:?}");
            assert_eq!(waiting(&store, stream(1)), vec![0_u8; 0]);
            assert_eq!(waiting(&store, stream(2)), [9]);
        }
    }
}

#[test]
fn a_later_final_response_takes_the_place_of_an_earlier_one() {
    let mut effects = effects();
    let mut store = delivered(false);
    store.head_settled(stream(1), UNLISTED, &mut effects);
    for (code, expected) in [(403, Forbidden), (200, Initial), (501, Forbidden)] {
        store.final_response(stream(1), status(code), &mut effects);
        assert_eq!(stage_of(&store, stream(1)), Some(expected), "{code}");
        assert!(effects.aborts.is_empty());
    }
    // A head that lists the protocol comes before any response.
    store.head_settled(stream(1), LISTED, &mut effects);
    assert_eq!(stage_of(&store, stream(1)), Some(Managed));
}

#[test]
fn nothing_later_changes_a_request_that_a_datagram_aborted() {
    type Forbid = fn(&mut Store, &mut Effects);
    let forbids: [Forbid; 2] = [
        |store, effects| store.head_settled(stream(1), PLAIN, effects),
        |store, effects| {
            store.head_settled(stream(1), UNLISTED, effects);
            store.final_response(stream(1), status(403), effects);
        },
    ];
    for forbid in forbids {
        for early in [false, true] {
            let mut effects = effects();
            let mut store = delivered(false);
            if early {
                receive(&mut store, stream(1), item(b"x", 1), &mut effects);
            }
            forbid(&mut store, &mut effects);
            if !early {
                receive(&mut store, stream(1), item(b"x", 1), &mut effects);
            }
            assert!(both_aborted(&effects));
            store.head_settled(stream(1), LISTED, &mut effects);
            store.final_response(stream(1), status(200), &mut effects);
            store.head_settled(stream(1), UNLISTED, &mut effects);
            assert_eq!(stage_of(&store, stream(1)), Some(Forbidden));
            assert_eq!(sides(&store, stream(1)), (Side::Closed, Side::Closed));
            assert!(both_aborted(&effects));
        }
    }
}

#[test]
fn nothing_later_changes_what_the_application_decided_or_used() {
    type Decide = fn(&mut Store, &mut Effects);
    let decisions: [(RequestHead, Decide, Stage); 5] = [
        (
            LISTED,
            |store, _| store.disable_fallback(stream(1)).unwrap(),
            Managed,
        ),
        (
            LISTED,
            |store, _| store.move_to_stream_queue(stream(1)).unwrap(),
            ManagedQueue,
        ),
        (LISTED, |store, _| store.open(stream(1)).unwrap(), Open),
        (
            PLAIN,
            |store, effects| {
                let outcome = store.forbid(stream(1), effects);
                assert_eq!(outcome, ForbidOutcome::Forbidden);
            },
            Forbidden,
        ),
        (
            UNLISTED,
            |store, _| store.disable_fallback(stream(1)).unwrap(),
            Managed,
        ),
    ];
    for (index, (head, decide, stage)) in decisions.into_iter().enumerate() {
        for later in [PLAIN, LISTED, UNLISTED] {
            let mut effects = effects();
            let mut store = delivered(false);
            store.head_settled(stream(1), head, &mut effects);
            decide(&mut store, &mut effects);
            store.head_settled(stream(1), later, &mut effects);
            store.final_response(stream(1), status(403), &mut effects);
            let case = (index, later);
            assert_eq!(stage_of(&store, stream(1)), Some(stage), "{case:?}");
        }
    }
}

#[test]
fn an_operation_that_is_refused_decides_nothing() {
    let mut effects = effects();
    let mut store = delivered(false);
    store.head_settled(stream(1), PLAIN, &mut effects);
    for refused in [
        store.move_to_stream_queue(stream(1)),
        store.disable_fallback(stream(1)),
        store.open(stream(1)),
        store.close(stream(1), true, &mut effects),
    ] {
        assert_eq!(refused, Err(NoDatagramSemanticsError));
    }
    store.head_settled(stream(1), LISTED, &mut effects);
    assert_eq!(stage_of(&store, stream(1)), Some(Managed));
    assert_eq!(
        store.forbid(stream(1), &mut effects),
        ForbidOutcome::AlreadyAppManaged
    );
    store.head_settled(stream(1), UNLISTED, &mut effects);
    assert_eq!(stage_of(&store, stream(1)), Some(Initial));
}

#[test]
fn a_refusal_forbids_an_unlisted_request_nothing_was_done_about() {
    for code in [200, 204, 299, 300, 403, 501] {
        for response_first in [false, true] {
            for stage in STAGES {
                let mut effects = effects();
                let mut store = in_stage(stage, &mut effects);
                if response_first {
                    store.final_response(stream(1), status(code), &mut effects);
                    // Without the head nothing can be told yet.
                    assert_eq!(stage_of(&store, stream(1)), Some(stage));
                    store.head_settled(stream(1), UNLISTED, &mut effects);
                } else {
                    store.head_settled(stream(1), UNLISTED, &mut effects);
                    store.final_response(stream(1), status(code), &mut effects);
                }
                let case = (code, response_first, stage);
                let forbidden = code >= 300 && stage == Initial;
                let expected = if forbidden { Forbidden } else { stage };
                assert_eq!(stage_of(&store, stream(1)), Some(expected), "{case:?}");
                assert_eq!(both_aborted(&effects), forbidden, "{case:?}");
            }
        }
    }
}

#[test]
fn a_refusal_before_the_head_does_not_forbid_a_listed_request() {
    let mut effects = effects();
    let mut store = in_stage(Initial, &mut effects);
    store.final_response(stream(1), status(403), &mut effects);
    store.head_settled(stream(1), LISTED, &mut effects);
    assert_eq!(stage_of(&store, stream(1)), Some(Managed));
    assert!(effects.aborts.is_empty());
}

#[test]
fn the_last_final_response_before_the_head_counts() {
    let mut effects = effects();
    let mut store = in_stage(Initial, &mut effects);
    store.final_response(stream(1), status(403), &mut effects);
    store.final_response(stream(1), status(200), &mut effects);
    store.head_settled(stream(1), UNLISTED, &mut effects);
    assert_eq!(stage_of(&store, stream(1)), Some(Initial));
}

#[test]
fn a_refusal_before_the_head_is_forgotten_once_the_stream_has_a_queue() {
    let mut effects = effects();
    let mut store = in_stage(Initial, &mut effects);
    store.final_response(stream(1), status(403), &mut effects);
    store.move_to_stream_queue(stream(1)).unwrap();
    store.head_settled(stream(1), UNLISTED, &mut effects);
    assert_eq!(stage_of(&store, stream(1)), Some(Deferred));
    assert_eq!(waiting(&store, stream(1)), [1, 2]);
}

#[test]
fn a_head_that_is_given_up_leaves_the_datagrams_to_the_application() {
    for stage in STAGES {
        let mut effects = effects();
        let mut store = in_stage(stage, &mut effects);
        store.head_given_up(stream(1));
        let expected = match stage {
            Initial => Managed,
            Deferred => ManagedQueue,
            other => other,
        };
        assert_eq!(stage_of(&store, stream(1)), Some(expected), "{stage:?}");
        assert!(effects.aborts.is_empty());
    }
}

#[test]
fn a_head_that_was_told_and_is_given_up_does_not_count() {
    for head in [PLAIN, LISTED, UNLISTED] {
        for queue in [false, true] {
            let case = (head, queue);
            let mut effects = effects();
            let mut store = delivered(queue);
            store.head_settled(stream(1), head, &mut effects);
            store.head_given_up(stream(1));
            let expected = if queue { ManagedQueue } else { Managed };
            assert_eq!(stage_of(&store, stream(1)), Some(expected), "{case:?}");
            // A datagram is kept, whatever is told later.
            receive(&mut store, stream(1), item(b"x", 1), &mut effects);
            store.final_response(stream(1), status(403), &mut effects);
            assert_eq!(waiting(&store, stream(1)), [1], "{case:?}");
            assert!(effects.aborts.is_empty(), "{case:?}");
        }
    }
}

#[test]
fn a_head_that_is_given_up_after_a_datagram_aborted_the_request_changes_nothing() {
    let mut effects = effects();
    let mut store = in_stage(Initial, &mut effects);
    store.head_settled(stream(1), PLAIN, &mut effects);
    assert!(both_aborted(&effects));
    store.head_given_up(stream(1));
    assert_eq!(stage_of(&store, stream(1)), Some(Forbidden));
    assert_eq!(
        store.forbid(stream(1), &mut effects),
        ForbidOutcome::Forbidden
    );
    assert!(both_aborted(&effects));
}

#[test]
fn a_datagram_that_came_early_aborts_the_directions_that_are_not_closed() {
    let reason = Some(RequestAbort::DatagramWithoutSemantics);
    for (closed, left) in [
        (&[][..], &[Receive, Send][..]),
        (&[Receive], &[Send]),
        (&[Send], &[Receive]),
        (&[Receive, Send], &[]),
    ] {
        let mut effects = effects();
        let mut store = in_stage(Initial, &mut effects);
        for side in closed {
            store.side_closed(stream(1), *side, &mut effects);
        }
        assert_eq!(
            store.forbid(stream(1), &mut effects),
            ForbidOutcome::Forbidden
        );
        let aborts: Vec<_> = left.iter().map(|side| (stream(1), *side)).collect();
        assert_eq!(effects.aborts, aborts);
        for side in [Receive, Send] {
            let expected = if left.contains(&side) { reason } else { None };
            assert_eq!(abort_left(&store, stream(1), side), expected);
        }
    }
}

#[test]
fn a_datagram_lost_before_the_delivery_counts_as_received() {
    for (lost, unclaimed) in [(0, false), (3, false), (0, true), (2, true)] {
        let mut effects = effects();
        let mut store = store();
        if unclaimed {
            receive(&mut store, stream(1), item(b"early", 1), &mut effects);
        }
        store.deliver(stream(1), lost, RequestAbortHandle::for_test());
        assert_eq!(store.lost_before_accept(stream(1)), lost);
        store.head_settled(stream(1), PLAIN, &mut effects);
        assert_eq!(both_aborted(&effects), lost > 0 || unclaimed);
        assert_eq!(store.lost_before_accept(stream(1)), lost);
        assert!(store.unclaimed.is_empty());
    }
}

#[test]
fn a_record_lasts_until_both_directions_are_closed_and_let_go() {
    #[derive(Clone, Copy)]
    enum Step {
        Closed(StreamSide),
        LetGo(StreamSide),
    }
    use Step::{Closed, LetGo};
    let steps = [Closed(Receive), Closed(Send), LetGo(Receive), LetGo(Send)];
    for stage in STAGES {
        for last in 0..steps.len() {
            let mut effects = effects();
            let mut store = in_stage(stage, &mut effects);
            let mut order = steps;
            order[last..].rotate_left(1);
            for (done, step) in order.into_iter().enumerate() {
                assert!(store.streams.contains_key(&stream(1)), "{stage:?} {done}");
                match step {
                    Closed(side) => store.side_closed(stream(1), side, &mut effects),
                    LetGo(side) => store.let_go(stream(1), side, &mut effects),
                }
            }
            assert_eq!(stage_of(&store, stream(1)), None, "{stage:?}");
            assert_eq!(waiting(&store, stream(1)), vec![0_u8; 0]);
        }
    }
}

#[test]
fn an_abort_of_a_stream_that_was_let_go_forgets_it() {
    let mut effects = effects();
    let mut store = in_stage(Initial, &mut effects);
    store.let_go(stream(1), Receive, &mut effects);
    store.let_go(stream(1), Send, &mut effects);
    assert_eq!(stage_of(&store, stream(1)), Some(Initial));
    // Its datagrams are gone, and that they came is not.
    assert_eq!(waiting(&store, stream(1)), vec![0_u8; 0]);
    store.head_settled(stream(1), PLAIN, &mut effects);
    assert!(both_aborted(&effects));
    assert_eq!(stage_of(&store, stream(1)), None);
}

#[test]
fn letting_go_of_sending_keeps_the_datagrams() {
    let mut effects = effects();
    let mut store = in_stage(Deferred, &mut effects);
    store.let_go(stream(1), Send, &mut effects);
    assert_eq!(waiting(&store, stream(1)), [1, 2]);
}

#[test]
fn the_end_keeps_what_the_application_can_still_ask_for() {
    let mut effects = effects();
    let mut store = store();
    for quarter in 1..=5 {
        store.deliver(stream(quarter), 0, RequestAbortHandle::for_test());
    }
    for (quarter, metadata) in [(1, 1), (2, 2), (3, 3), (4, 4), (5, 5), (6, 6)] {
        receive(
            &mut store,
            stream(quarter),
            item(b"x", metadata),
            &mut effects,
        );
    }
    // 1 stays as it was, 2 has a queue, 3 lets its receivers go, and 4 lets go
    // of all but is not closed. 6 was not delivered.
    store.move_to_stream_queue(stream(2)).unwrap();
    store.let_go(stream(3), Receive, &mut effects);
    store.let_go(stream(4), Receive, &mut effects);
    store.let_go(stream(4), Send, &mut effects);
    store.let_go(stream(5), Send, &mut effects);
    let mut ended = store.end(&mut effects);
    assert!(store.is_empty());
    let kept: Vec<_> = ended.streams.keys().copied().collect();
    assert_eq!(kept, [1, 2, 3, 5].map(stream));
    let unclaimed: Vec<_> = ended.unclaimed.iter().map(|entry| entry.stream).collect();
    assert_eq!(unclaimed, [1, 5].map(stream));
    assert_eq!(waiting(&ended, stream(2)), [2]);

    // Nothing is left once the last is let go.
    for quarter in [1, 2, 3, 5] {
        ended.let_go(stream(quarter), Receive, &mut effects);
        ended.let_go(stream(quarter), Send, &mut effects);
    }
    assert!(ended.is_empty());
}
