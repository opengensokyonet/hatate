use alloc::{sync::Arc, task::Wake};
use core::sync::atomic::{AtomicUsize, Ordering};

use super::*;

#[derive(Default)]
struct Task(AtomicUsize);

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn task() -> (Arc<Task>, Waker) {
    let task = Arc::new(Task::default());
    (task.clone(), task.into())
}

fn woken(task: &Task) -> usize {
    task.0.load(Ordering::Relaxed)
}

/// How many wakers of `task` there are, besides the one the test has.
fn wakers(task: &Arc<Task>) -> usize {
    Arc::strong_count(task) - 2
}

#[test]
fn a_receiver_has_one_registration_that_follows_its_task() {
    let mut waiters = Waiters::new();
    let mut wakes = Wakes::of_connection();
    let (first, first_waker) = task();
    let (second, second_waker) = task();
    let mut key = None;
    for _ in 0..3 {
        waiters.register(&mut key, &first_waker, &mut wakes);
    }
    assert_eq!((waiters.len(), wakers(&first)), (1, 1));
    let before = key;
    waiters.register(&mut key, &second_waker, &mut wakes);
    assert_eq!(key, before);
    // The waker of the task it left is dropped with the others, later.
    assert_eq!((waiters.len(), wakers(&first), wakers(&second)), (1, 1, 1));
    waiters.wake_all(&mut wakes);
    assert_eq!((woken(&first), woken(&second)), (0, 0));
    drop(wakes);
    assert_eq!((woken(&first), woken(&second)), (0, 1));
    assert_eq!((wakers(&first), wakers(&second)), (0, 0));
}

#[test]
fn a_number_that_is_kept_after_its_registration_went_names_nothing() {
    let mut waiters = Waiters::new();
    let mut wakes = Wakes::of_connection();
    let (first, first_waker) = task();
    let (second, second_waker) = task();
    let mut stale = None;
    waiters.register(&mut stale, &first_waker, &mut wakes);
    waiters.wake_all(&mut wakes);
    let mut key = None;
    waiters.register(&mut key, &second_waker, &mut wakes);
    assert_ne!(stale, key);
    waiters.withdraw(stale.unwrap(), &mut wakes);
    assert_eq!(waiters.len(), 1);
    // Registering again gives it a new one.
    let old = stale;
    waiters.register(&mut stale, &first_waker, &mut wakes);
    assert_ne!(stale, old);
    assert_eq!(waiters.len(), 2);
    waiters.withdraw(stale.unwrap(), &mut wakes);
    assert_eq!(waiters.len(), 1);
    waiters.wake_all(&mut wakes);
    drop(wakes);
    assert_eq!((woken(&first), woken(&second)), (1, 1));
}

#[test]
fn wakers_that_are_not_woken_are_dropped_through_the_wakes() {
    let mut waiters = Waiters::new();
    let mut wakes = Wakes::of_connection();
    let (first, first_waker) = task();
    let (second, second_waker) = task();
    let (mut one, mut two) = (None, None);
    waiters.register(&mut one, &first_waker, &mut wakes);
    waiters.register(&mut two, &second_waker, &mut wakes);
    waiters.withdraw(one.unwrap(), &mut wakes);
    waiters.discard_all(&mut wakes);
    assert_eq!(waiters.len(), 0);
    assert_eq!((wakers(&first), wakers(&second)), (1, 1));
    drop(wakes);
    assert_eq!((wakers(&first), wakers(&second)), (0, 0));
    assert_eq!((woken(&first), woken(&second)), (0, 0));
}

#[test]
fn exhaustion_preserves_the_last_registration_and_never_recycles_keys() {
    use core::panic::AssertUnwindSafe;
    use std::panic::catch_unwind;

    let mut waiters = Waiters::new();
    waiters.next = NonZeroU64::new(u64::MAX - 1);
    let mut wakes = Wakes::of_connection();
    let (mut first, mut last) = (None, None);
    waiters.register(&mut first, Waker::noop(), &mut wakes);
    waiters.register(&mut last, Waker::noop(), &mut wakes);
    assert_ne!(first, last);
    assert_eq!(last, Some(WaiterKey(NonZeroU64::MAX)));

    let mut fresh = None;
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            waiters.register(&mut fresh, Waker::noop(), &mut wakes);
        }))
        .is_err()
    );
    assert_eq!(fresh, None);
    waiters.register(&mut last, Waker::noop(), &mut wakes);
    waiters.withdraw(first.unwrap(), &mut wakes);
    assert_eq!(waiters.wakers.len(), 1);
    assert_eq!(Some(waiters.wakers[0].0), last);

    waiters.wake_all(&mut wakes);
    let stale = last;
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            waiters.register(&mut last, Waker::noop(), &mut wakes);
        }))
        .is_err()
    );
    assert_eq!(last, stale);
    assert!(waiters.wakers.is_empty());
}
