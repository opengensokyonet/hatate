use alloc::{sync::Arc, task::Wake};
use core::{
    sync::atomic::{AtomicUsize, Ordering},
    task::{Poll, Waker},
};
use nitori_sync::IsExclusive;

use hatate_connection::{
    protocol::StreamSide::{Receive, Send},
    quic::StreamId,
};

use super::{Datagrams, default_kept, receive, received, stream};
use crate::ownership::{Acquisition, Share};

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Wakes {
    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

fn waiting() -> (Datagrams, Share) {
    let mut datagrams = default_kept();
    let id = stream(0);
    datagrams.delivered(id);
    datagrams.declare(id).unwrap();
    datagrams.defer(id);
    let receiver = datagrams.receiver_share(id);
    (datagrams, receiver)
}

#[test]
fn only_the_complete_response_releases_a_waiting_queue() {
    let (mut datagrams, receiver) = waiting();
    let id = stream(0);
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    assert!(datagrams.poll_receive(id, &waker).is_pending());
    receive(&mut datagrams, 0, b"a");
    datagrams.declare(id).unwrap();
    assert!(!datagrams.deny_datagrams(id));
    assert!(datagrams.send_side_open(id));
    assert!(datagrams.awaits_response(id));
    assert!(datagrams.poll_receive(id, &waker).is_pending());
    receive(&mut datagrams, 0, b"b");
    assert_eq!(wakes.count(), 0);

    datagrams.deliver(id);
    assert_eq!(wakes.count(), 1);
    datagrams.defer(id);
    assert!(!datagrams.awaits_response(id));
    datagrams.end(id);
    assert!(!datagrams.send_side_open(id));
    receive(&mut datagrams, 0, b"late");
    datagrams.released(id, Receive);
    datagrams.released(id, Send);
    for payload in [b"a", b"b"] {
        assert_eq!(
            datagrams.poll_receive(id, &waker),
            Poll::Ready(Some(received(&payload[..])))
        );
    }
    assert_eq!(datagrams.queued(id), Some((0, 0)));
    assert_eq!(datagrams.poll_receive(id, &waker), Poll::Ready(None));
    drop(receiver);
    datagrams.forget_if_done(id);
    assert_eq!(datagrams.queued(id), None);
}

#[test]
fn a_received_response_only_releases_its_own_queue() {
    let (mut datagrams, _receiver) = waiting();
    let id = stream(1);
    receive(&mut datagrams, 1, b"early");
    datagrams.delivered(id);
    datagrams.declare(id).unwrap();
    datagrams.defer(id);
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    assert!(datagrams.poll_receive(id, &waker).is_pending());
    assert!(!datagrams.deny_datagrams(id));
    assert_eq!(wakes.count(), 0);
    assert!(datagrams.poll_receive(id, &waker).is_pending());
    datagrams.deliver(id);
    assert_eq!(wakes.count(), 1);
    assert!(datagrams.awaits_response(stream(0)));
    assert_eq!(
        datagrams.poll_receive(id, &waker),
        Poll::Ready(Some(received(&b"early"[..])))
    );
    assert!(datagrams.poll_receive(id, &waker).is_pending());
}

#[test]
fn rejection_cannot_be_overruled_by_a_second_declaration() {
    for discard_first in [false, true] {
        let (mut datagrams, _receiver) = waiting();
        let id = stream(0);
        receive(&mut datagrams, 0, b"early");
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        assert!(datagrams.poll_receive(id, &waker).is_pending());
        if discard_first {
            datagrams.discard(id);
            assert!(!datagrams.deny_datagrams(id));
        } else {
            assert!(!datagrams.deny_datagrams(id));
            datagrams.discard(id);
        }
        assert_eq!(wakes.count(), 1);
        assert!(!datagrams.send_side_open(id));
        assert_eq!(datagrams.poll_receive(id, &waker), Poll::Ready(None));
    }
}

#[test]
fn closing_a_waiting_receiver_discards_its_queue_and_wakes_it() {
    let closures: [fn(&mut Datagrams, StreamId); 3] = [
        Datagrams::end,
        |d, id| d.side_closed(id, Receive),
        |d, id| d.released(id, Receive),
    ];
    for close in closures {
        let (mut datagrams, _receiver) = waiting();
        let id = stream(0);
        receive(&mut datagrams, 0, b"early");
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        assert!(datagrams.poll_receive(id, &waker).is_pending());
        close(&mut datagrams, id);
        assert_eq!(wakes.count(), 1);
        assert!(!datagrams.awaits_response(id));
        assert_eq!(datagrams.queued(id), Some((0, 0)));
        assert_eq!(datagrams.poll_receive(id, &waker), Poll::Ready(None));
    }
}

#[test]
fn teardown_keeps_only_deliverable_queues_and_wakes_after_extraction() {
    let (mut datagrams, first) = waiting();
    datagrams.wakes = super::Wakes::of_connection();
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    receive(&mut datagrams, 0, b"early");
    assert!(datagrams.poll_receive(stream(0), &waker).is_pending());
    let [ordinary, accepted, late] = [1, 2, 3].map(|quarter| {
        let id = stream(quarter);
        datagrams.delivered(id);
        datagrams.declare(id).unwrap();
        datagrams.receiver_share(id)
    });
    receive(&mut datagrams, 1, b"ordinary");
    receive(&mut datagrams, 2, b"accepted");
    receive(&mut datagrams, 3, b"late declaration");
    datagrams.defer(stream(2));
    assert!(!datagrams.deny_datagrams(stream(2)));
    assert!(
        datagrams
            .poll_receive(stream(2), Waker::noop())
            .is_pending()
    );
    datagrams.deliver(stream(2));
    let extra = accepted.clone();
    datagrams.released(stream(2), Receive);
    datagrams.released(stream(2), Send);

    let mut remains = datagrams.take_remains();
    assert_eq!(wakes.count(), 0);
    drop(datagrams);
    assert_eq!(wakes.count(), 1);
    assert_eq!(remains.poll_receive(stream(0)), Poll::Ready(None));
    assert_eq!(
        remains.poll_receive(stream(1)),
        Poll::Ready(Some(received(&b"ordinary"[..])))
    );
    drop(extra);
    remains.defer(stream(2));
    assert_eq!(
        remains.poll_receive(stream(2)),
        Poll::Ready(Some(received(&b"accepted"[..])))
    );
    remains.defer(stream(3));
    assert_eq!(remains.poll_receive(stream(3)), Poll::Ready(None));
    for id in [stream(0), stream(1), stream(3)] {
        remains.released(id, Receive);
        remains.released(id, Send);
    }
    for (id, receiver) in [stream(0), stream(1), stream(2), stream(3)]
        .into_iter()
        .zip([first, ordinary, accepted, late])
    {
        drop(receiver);
        remains.forget_if_done(id);
    }
    assert!(remains.is_empty());
}

#[test]
fn a_reunited_receiver_keeps_its_shared_queue_across_teardown() {
    let (mut datagrams, copy) = waiting();
    let id = stream(0);
    let original = Share::acquire(datagrams.attached(id), Receive, Acquisition::Split);
    // Return the split share to the HTTP reader while the earlier copy stays out.
    datagrams.attached(id).unwrap().reunite(Receive, &original);
    drop(original);
    receive(&mut datagrams, 0, b"queued");
    assert!(!datagrams.deny_datagrams(id));
    assert!(datagrams.poll_receive(id, Waker::noop()).is_pending());
    datagrams.deliver(id);
    datagrams.end(id);

    let mut remains = datagrams.take_remains();
    drop(datagrams);
    assert!(!remains.attached(id).unwrap().is_exclusive(Receive));
    remains.released(id, Receive);
    remains.released(id, Send);
    assert!(copy.is_exclusive());
    assert_eq!(
        remains.poll_receive(id),
        Poll::Ready(Some(received(&b"queued"[..])))
    );
    drop(copy);
    remains.forget_if_done(id);
    assert!(remains.is_empty());
}

#[test]
fn once_delivery_is_authorized_it_cannot_be_deferred_again() {
    let mut datagrams = default_kept();
    let id = stream(0);
    datagrams.delivered(id);
    datagrams.declare(id).unwrap();
    datagrams.defer(id);
    assert!(datagrams.awaits_response(id));
    datagrams.deliver(id);
    assert!(!datagrams.awaits_response(id));
    assert!(!datagrams.deny_datagrams(id));
    datagrams.declare(id).unwrap();
    datagrams.defer(id);
    receive(&mut datagrams, 0, b"ordinary");
    assert_eq!(
        datagrams.poll_receive(id, Waker::noop()),
        Poll::Ready(Some(received(&b"ordinary"[..])))
    );
}

#[test]
fn undecided_receivers_stop_on_denial_while_the_request_stays_open() {
    let mut datagrams = default_kept();
    let id = stream(0);
    datagrams.delivered(id);
    let _receiver = datagrams.receiver_share(id);
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    assert!(datagrams.poll_receive(id, &waker).is_pending());
    assert!(datagrams.deny_datagrams(id));
    assert_eq!(wakes.count(), 1);
    assert_eq!(datagrams.poll_receive(id, &waker), Poll::Ready(None));
    assert!(!datagrams.send_side_open(id));
    assert!(!datagrams.take_abort(id, Receive));
    assert!(!datagrams.take_abort(id, Send));
    receive(&mut datagrams, 0, b"arrived after declaration");
    assert!(datagrams.take_abort(id, Receive));
    assert!(datagrams.take_abort(id, Send));
    assert_eq!(wakes.count(), 1);
    receive(&mut datagrams, 0, b"already aborted");
    assert!(!datagrams.take_abort(id, Receive));
    assert!(!datagrams.take_abort(id, Send));
}
