//! Datagrams that come, and the receivers that wait for them.
use super::*;

type Change = fn(&mut Store, &mut Effects);

#[test]
fn a_datagram_goes_where_those_of_its_stream_wait() {
    for (stage, (_, bring)) in stages_and_ways() {
        let mut effects = effects();
        let mut store = in_stage_by(bring, stage, &mut effects);
        receive(&mut store, stream(1), item(b"new", 3), &mut effects);
        if stage == Forbidden {
            assert_eq!(sides(&store, stream(1)), (Side::Closed, Side::Closed));
            assert_eq!(effects.aborts, [(stream(1), Receive), (stream(1), Send)]);
            // The next comes to a closed direction.
            receive(&mut store, stream(1), item(b"next", 4), &mut effects);
            assert_eq!(effects.aborts.len(), 2);
            assert!(store.unclaimed.is_empty());
        } else {
            assert_eq!(stage_of(&store, stream(1)), Some(stage));
            assert_eq!(waiting(&store, stream(1)), [1, 2, 3], "{stage:?}");
            assert!(effects.aborts.is_empty());
        }
    }
}

#[test]
fn a_closed_direction_takes_none() {
    for stage in STAGES {
        for close in [
            |store: &mut Store, effects: &mut Effects| {
                store.side_closed(stream(1), Receive, effects);
            },
            |store: &mut Store, effects: &mut Effects| {
                _ = store.stop_receiving(stream(1), false, effects);
                store.side_closed(stream(1), Receive, effects);
            },
        ] {
            let mut effects = effects();
            let mut store = in_stage(stage, &mut effects);
            close(&mut store, &mut effects);
            let before = waiting(&store, stream(1));
            receive(&mut store, stream(1), item(b"late", 3), &mut effects);
            assert_eq!(waiting(&store, stream(1)), before);
            assert!(effects.aborts.is_empty(), "{stage:?}");
        }
    }
}

#[test]
fn a_direction_that_only_stopped_takes_none() {
    let stops: [(Change, &[u8]); 3] = [
        (
            |store, effects| store.stop_receiving(stream(1), false, effects).unwrap(),
            &[1, 2],
        ),
        (
            |store, effects| store.stop_receiving(stream(1), true, effects).unwrap(),
            &[],
        ),
        (
            |store, effects| store.close(stream(1), true, effects).unwrap(),
            &[],
        ),
    ];
    // One that is forbidden cannot be stopped.
    for stage in STAGES.into_iter().filter(|stage| *stage != Forbidden) {
        for (index, (stop, left)) in stops.into_iter().enumerate() {
            let mut effects = effects();
            let mut store = in_stage(stage, &mut effects);
            stop(&mut store, &mut effects);
            assert_eq!(store.streams[&stream(1)].receive, Side::Stopped);
            receive(&mut store, stream(1), item(b"late", 3), &mut effects);
            assert_eq!(waiting(&store, stream(1)), left, "{stage:?} {index}");
            assert_eq!(store.streams[&stream(1)].receive, Side::Stopped);
            assert!(effects.aborts.is_empty(), "{stage:?} {index}");
        }
    }
}

#[test]
fn a_stream_read_to_its_end_takes_none_and_is_not_aborted() {
    for stage in STAGES {
        let mut effects = effects();
        let mut store = in_stage(stage, &mut effects);
        let before = waiting(&store, stream(1));
        store.receive(
            stream(1),
            item(b"late", 3),
            || true,
            || true,
            |_| {},
            &mut effects,
        );
        assert_eq!(sides(&store, stream(1)), (Side::Closed, Side::Open));
        assert_eq!(waiting(&store, stream(1)), before);
        assert!(effects.aborts.is_empty(), "{stage:?}");
    }
}

#[test]
fn a_late_datagram_is_not_what_forbids_later() {
    let mut effects = effects();
    let mut store = store();
    store.deliver(stream(1), 0, RequestAbortHandle::for_test());
    store.side_closed(stream(1), Receive, &mut effects);
    receive(&mut store, stream(1), item(b"late", 1), &mut effects);
    store.forbid(stream(1), &mut effects);
    assert!(effects.aborts.is_empty());
}

#[test]
fn without_a_receiver_a_datagram_is_noted_and_not_kept() {
    for stage in STAGES {
        let mut effects = effects();
        let mut store = store();
        store.deliver(stream(1), 0, RequestAbortHandle::for_test());
        bring_to(&mut store, stage, &mut effects);
        store.let_go(stream(1), Receive, &mut effects);
        receive(&mut store, stream(1), item(b"x", 1), &mut effects);
        assert_eq!(waiting(&store, stream(1)), vec![0_u8; 0], "{stage:?}");
        store.forbid(stream(1), &mut effects);
        let aborted = matches!(stage, Initial | Deferred | Forbidden);
        assert_eq!(effects.aborts.len(), if aborted { 2 } else { 0 });
    }
}

#[test]
fn only_losses_of_streams_that_were_not_delivered_are_told() {
    let mut effects = effects();
    let mut store = Store::new(StoreBounds {
        stream_queue: QueueBounds::default(),
        unclaimed: bounds(2, 4),
    });
    store.deliver(stream(1), 0, RequestAbortHandle::for_test());
    let mut lost = Vec::new();
    for (quarter, payload) in [
        (1, &b"a"[..]),
        (2, b"b"),
        // Pushes out the one of 1.
        (3, b"c"),
        // Pushes out both.
        (1, b"dddd"),
        (3, &[0; crate::DATAGRAM_OVERHEAD + 5]),
        (1, &[0; crate::DATAGRAM_OVERHEAD + 5]),
    ] {
        store.receive(
            stream(quarter),
            item(payload, 0),
            || false,
            || true,
            |id| lost.push(id),
            &mut effects,
        );
    }
    assert_eq!(lost, [2, 3, 3].map(stream));
    assert_eq!(waiting(&store, stream(1)), [0]);
    assert_eq!(store.unclaimed.bytes(), crate::DATAGRAM_OVERHEAD + 4);
}

#[test]
fn a_stream_that_cannot_reach_the_application_keeps_nothing() {
    let mut effects = effects();
    let mut store = store();
    store.receive(
        stream(1),
        item(b"x", 1),
        || false,
        || false,
        |_| panic!("nothing was dropped to make room"),
        &mut effects,
    );
    assert!(store.is_empty());
    receive(&mut store, stream(2), item(b"x", 1), &mut effects);
    receive(&mut store, stream(3), item(b"x", 2), &mut effects);
    store.refuse(stream(2));
    assert_eq!(waiting(&store, stream(2)), vec![0_u8; 0]);
    assert_eq!(waiting(&store, stream(3)), [2]);
}

/// A stream whose receivers wait, with nothing that came.
fn opened() -> Store {
    let mut store = store();
    store.deliver(stream(1), 0, RequestAbortHandle::for_test());
    store
}

#[test]
fn everything_that_can_change_the_answer_wakes_every_receiver() {
    let changes: [Change; 9] = [
        |store, effects| receive(store, stream(1), item(b"x", 1), effects),
        |store, effects| store.side_closed(stream(1), Receive, effects),
        |store, effects| {
            store.receive(stream(1), item(b"", 1), || true, || true, |_| {}, effects);
        },
        |store, effects| store.stop_receiving(stream(1), false, effects).unwrap(),
        |store, effects| store.stop_receiving(stream(1), true, effects).unwrap(),
        |store, effects| store.close(stream(1), true, effects).unwrap(),
        |store, effects| store.wake_receivers(stream(1), effects),
        |store, effects| store.wake_all_receivers(effects),
        |store, effects| drop(store.end(effects)),
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let mut effects = effects();
        let mut store = opened();
        let (first, first_waker) = task();
        let (second, second_waker) = task();
        for waker in [&first_waker, &second_waker] {
            let polled = store.poll_receive(stream(1), &mut None, waker, true, &mut effects);
            assert!(polled.is_pending());
        }
        change(&mut store, &mut effects);
        // Not while the connection can be borrowed.
        assert_eq!((first.woken(), second.woken()), (0, 0), "{index}");
        drop(effects);
        assert_eq!((first.woken(), second.woken()), (1, 1), "{index}");
    }
}

#[test]
fn what_changes_nothing_for_a_receiver_wakes_none() {
    let mut effects = effects();
    let mut store = opened();
    let (task, waker) = task();
    let polled = store.poll_receive(stream(1), &mut None, &waker, true, &mut effects);
    assert!(polled.is_pending());
    store.side_closed(stream(1), Send, &mut effects);
    store.move_to_stream_queue(stream(1)).unwrap();
    receive(&mut store, stream(2), item(b"x", 1), &mut effects);
    store.let_go(stream(1), Send, &mut effects);
    drop(effects);
    assert_eq!(task.woken(), 0);
}

#[test]
fn a_receiver_that_gave_up_takes_no_wake_from_another() {
    let mut effects = effects();
    let mut store = opened();
    let (gone, gone_waker) = task();
    let (other, other_waker) = task();
    let mut key = None;
    for waker in [&gone_waker, &gone_waker] {
        let polled = store.poll_receive(stream(1), &mut key, waker, true, &mut effects);
        assert!(polled.is_pending());
    }
    let polled = store.poll_receive(stream(1), &mut None, &other_waker, true, &mut effects);
    assert!(polled.is_pending());
    // It is dropped instead of polled again.
    store.withdraw(stream(1), key.unwrap(), &mut effects);
    receive(&mut store, stream(1), item(b"x", 1), &mut effects);
    drop(effects);
    assert_eq!((gone.woken(), other.woken()), (0, 1));
    assert_eq!(Arc::strong_count(&gone), 2);
}

#[test]
fn a_receiver_that_is_answered_has_no_registration_left() {
    let mut effects = effects();
    let mut store = opened();
    let (task, waker) = task();
    let mut key = None;
    let polled = store.poll_receive(stream(1), &mut key, &waker, false, &mut effects);
    assert!(polled.is_pending());
    assert!(key.is_some());
    // The datagram is there, and the same receiver takes it before its task
    // is woken; then the direction closes.
    receive(&mut store, stream(1), item(b"x", 1), &mut effects);
    let polled = store.poll_receive(stream(1), &mut key, &waker, false, &mut effects);
    assert!(polled.is_pending());
    let polled = store.poll_receive(stream(1), &mut key, &waker, true, &mut effects);
    assert_eq!(polled, Poll::Ready(Ok(Some(item(b"x", 1)))));
    assert_eq!(key, None);
    store
        .stop_receiving(stream(1), false, &mut effects)
        .unwrap();
    drop(effects);
    // Once for the datagram alone.
    assert_eq!(task.woken(), 1);
    assert_eq!(Arc::strong_count(&task), 2);
}

#[test]
fn a_handshake_holds_back_the_datagrams_and_not_the_end() {
    let mut effects = effects();
    let mut store = in_stage(Initial, &mut effects);
    let held = |store: &mut Store, effects: &mut Effects| {
        store.poll_receive(stream(1), &mut None, Waker::noop(), false, effects)
    };
    assert!(held(&mut store, &mut effects).is_pending());
    assert_eq!(waiting(&store, stream(1)), [1, 2]);
    // Stopped with datagrams that may still be given.
    store
        .stop_receiving(stream(1), false, &mut effects)
        .unwrap();
    assert!(held(&mut store, &mut effects).is_pending());
    let mut ended = in_stage(Initial, &mut effects).end(&mut effects);
    // An ended connection completes no handshake.
    let polled = held(&mut ended, &mut effects);
    assert_eq!(polled, Poll::Ready(Ok(Some(item(b"a", 1)))));
    // Nothing left to give.
    store.close(stream(1), true, &mut effects).unwrap();
    assert_eq!(held(&mut store, &mut effects), Poll::Ready(Ok(None)));
}

#[test]
fn wakers_of_a_forgotten_stream_are_dropped_later() {
    let mut effects = effects();
    let mut store = opened();
    let (task, waker) = task();
    store.side_closed(stream(1), Send, &mut effects);
    store.let_go(stream(1), Send, &mut effects);
    store.let_go(stream(1), Receive, &mut effects);
    let polled = store.poll_receive(stream(1), &mut None, &waker, true, &mut effects);
    assert!(polled.is_pending());
    store.side_closed(stream(1), Receive, &mut effects);
    assert!(store.is_empty());
    assert_eq!(Arc::strong_count(&task), 3);
    drop(effects);
    assert_eq!(Arc::strong_count(&task), 2);
}
