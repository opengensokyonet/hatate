extern crate std;

use core::cell::Cell;
use std::thread_local;

use super::*;

thread_local! {
    static BORROWED: Cell<bool> = const { Cell::new(false) };
    static WOKEN: Cell<usize> = const { Cell::new(0) };
    static DROPPED: Cell<usize> = const { Cell::new(0) };
}

/// Needs the connection when it is woken and when it is dropped.
struct Task;

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        assert!(!BORROWED.get());
        WOKEN.set(WOKEN.get() + 1);
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        assert!(!BORROWED.get());
        DROPPED.set(DROPPED.get() + 1);
    }
}

/// Polls with the waker of a new task, which is all that keeps it.
fn poll(relay: &mut Relay, poll: impl FnOnce(&mut Context<'_>) -> Poll<()>) {
    let waker = Waker::from(Arc::new(Task));
    let _ = relay.poll(&Context::from_waker(&waker), |cx| {
        BORROWED.set(true);
        let polled = poll(cx);
        BORROWED.set(false);
        polled
    });
}

#[test]
fn a_task_is_woken_and_dropped_after_the_poll() {
    let mut relay = Relay::default();
    let mut layer = None;
    poll(&mut relay, |cx| {
        layer = Some(cx.waker().clone());
        Poll::Pending
    });
    assert_eq!((WOKEN.get(), DROPPED.get()), (0, 0));
    layer.as_ref().unwrap().wake_by_ref();
    assert_eq!(WOKEN.get(), 1);
    // The layer replaces the waker it has, and wakes the new one at once.
    poll(&mut relay, |cx| {
        layer = Some(cx.waker().clone());
        cx.waker().wake_by_ref();
        Poll::Pending
    });
    assert_eq!((WOKEN.get(), DROPPED.get()), (2, 1));
    // A poll that completes wakes nobody.
    poll(&mut relay, |cx| {
        cx.waker().wake_by_ref();
        layer = None;
        Poll::Ready(())
    });
    assert_eq!((WOKEN.get(), DROPPED.get()), (2, 2));
}

#[test]
fn a_poll_that_wakes_the_task_of_the_one_before_leaves_it_alone() {
    let mut relay = Relay::default();
    let mut layer: Option<Waker> = None;
    poll(&mut relay, |cx| {
        layer = Some(cx.waker().clone());
        Poll::Pending
    });
    poll(&mut relay, |cx| {
        // The layer wakes whom it has, and then keeps the new one.
        layer.replace(cx.waker().clone()).unwrap().wake();
        Poll::Pending
    });
    layer.unwrap().wake();
    assert_eq!((WOKEN.get(), DROPPED.get()), (1, 1));
}

#[test]
fn a_cancelled_operation_releases_the_task_even_if_the_layer_keeps_its_copy() {
    let mut relay = Relay::default();
    let mut kept = None;
    poll(&mut relay, |cx| {
        kept = Some(cx.waker().clone());
        Poll::Pending
    });
    drop(relay);
    assert_eq!(DROPPED.get(), 1);
    kept.unwrap().wake();
    assert_eq!(WOKEN.get(), 0);
}
