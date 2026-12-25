//! What receivers that wait are given as the connection ends, and as a request
//! turns out to have no datagram semantics.
use alloc::{sync::Arc, task::Wake};
use core::sync::atomic::{AtomicUsize, Ordering};

use hatate_connection::protocol::StreamSide::{Receive, Send};

use super::*;

#[derive(Default)]
struct Woken(AtomicUsize);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Woken {
    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

fn given(payload: &'static [u8]) -> Next {
    Poll::Ready(Ok(Some(received(payload))))
}

#[test]
fn teardown_keeps_the_queues_and_wakes_after_extraction() {
    let mut datagrams = default_kept();
    datagrams.effects.wakes = Wakes::of_connection();
    let woken = Arc::new(Woken::default());
    let waker = Waker::from(woken.clone());
    let [waiting, used, moved, unused] = [0, 1, 2, 3].map(stream);
    for id in [waiting, used, moved, unused] {
        datagrams.deliver(id);
    }
    assert!(datagrams.poll_receive(waiting, &waker).is_pending());
    datagrams.open(used).unwrap();
    datagrams
        .with_store(|store, _| store.move_to_stream_queue(moved))
        .unwrap();
    receive(&mut datagrams, 1, b"used");
    receive(&mut datagrams, 2, b"moved");
    receive(&mut datagrams, 3, b"unused");
    // The ends of one are gone, and a copy of its receiver is not.
    datagrams.side_closed(used, Receive);
    datagrams.released(used, Send);

    let mut remains = datagrams.take_remains();
    assert_eq!(woken.count(), 0);
    drop(datagrams);
    assert_eq!(woken.count(), 1);
    for (id, expected) in [(used, &b"used"[..]), (moved, b"moved"), (unused, b"unused")] {
        assert_eq!(remains.poll_receive(id, Waker::noop()), given(expected));
    }
    for id in [waiting, used, moved, unused] {
        assert_eq!(
            remains.poll_receive(id, Waker::noop()),
            Poll::Ready(Ok(None))
        );
        remains.let_go(id, Receive);
        remains.let_go(id, Send);
    }
    assert!(remains.is_empty());
}

#[test]
fn a_moved_queue_is_dropped_at_teardown_without_a_receiver() {
    let mut datagrams = default_kept();
    let id = stream(0);
    datagrams.deliver(id);
    datagrams
        .with_store(|store, _| store.move_to_stream_queue(id))
        .unwrap();
    receive(&mut datagrams, 0, b"early");
    datagrams.let_go(id, Receive);
    let mut remains = datagrams.take_remains();
    assert_eq!(remains.queued(id), Some((0, 0)));
}

#[test]
fn undecided_receivers_have_nothing_after_denial_while_the_request_stays_open() {
    let mut datagrams = default_kept();
    let id = stream(0);
    datagrams.deliver(id);
    assert!(datagrams.forbid(id));
    assert_eq!(
        datagrams.poll_receive(id, Waker::noop()),
        Poll::Ready(Err(NoDatagramSemanticsError))
    );
    assert!(!datagrams.store().send_side_open(id));
    assert!(!datagrams.take_abort(id, Receive));
    assert!(!datagrams.take_abort(id, Send));
    receive(&mut datagrams, 0, b"arrived after it was forbidden");
    assert!(datagrams.take_abort(id, Receive));
    assert!(datagrams.take_abort(id, Send));
    receive(&mut datagrams, 0, b"already aborted");
    assert!(!datagrams.take_abort(id, Receive));
    assert!(!datagrams.take_abort(id, Send));
}
