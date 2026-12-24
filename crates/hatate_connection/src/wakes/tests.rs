//! A waker runs the code of whoever made it, which may panic when it is woken
//! and when it is dropped.
use alloc::{sync::Arc, task::Wake, vec::Vec};
use core::{
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicUsize, Ordering},
    task::Waker,
};
use std::panic::{catch_unwind, panic_any};

use super::Wakes;

/// Panics with its number when it is woken, or else when it is dropped.
struct Panics {
    number: usize,
    when_woken: bool,
    reached: Arc<AtomicUsize>,
}

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        if self.when_woken {
            self.reached.fetch_add(1, Ordering::Relaxed);
            panic_any(self.number);
        }
    }
}

impl Drop for Panics {
    fn drop(&mut self) {
        if !self.when_woken {
            self.reached.fetch_add(1, Ordering::Relaxed);
            panic_any(self.number);
        }
    }
}

/// Three tasks that panic, and how many of them did.
fn three(when_woken: bool) -> (Vec<Waker>, Arc<AtomicUsize>) {
    let reached = Arc::<AtomicUsize>::default();
    let wakers = (0..3)
        .map(|number| {
            Waker::from(Arc::new(Panics {
                number,
                when_woken,
                reached: reached.clone(),
            }))
        })
        .collect();
    (wakers, reached)
}

fn kept(woken: Vec<Waker>, dropped: Vec<Waker>) -> Wakes {
    let mut wakes = Wakes::of_connection();
    wakes.wake_all(woken);
    for waker in dropped {
        wakes.discard(waker);
    }
    wakes
}

#[test]
fn a_component_keeps_no_room_for_the_wakers_that_were_collected() {
    let mut component = Wakes::of_connection();
    for collected in [0, 1] {
        for _ in 0..100 {
            component.wake(Waker::noop().clone());
            component.discard(Waker::noop().clone());
        }
        let mut wakes = Wakes::of_connection();
        for _ in 0..collected {
            wakes.wake(Waker::noop().clone());
            wakes.discard(Waker::noop().clone());
        }
        wakes.collect(&mut component);
        assert_eq!(wakes.woken.len(), 100 + collected);
        assert_eq!(wakes.dropped.len(), 100 + collected);
        assert_eq!(component.woken.capacity(), 0);
        assert_eq!(component.dropped.capacity(), 0);
    }
}

#[test]
fn every_task_is_woken_although_each_panics() {
    let (woken, reached) = three(true);
    let wakes = kept(woken, Vec::new());
    let panic = catch_unwind(AssertUnwindSafe(|| drop(wakes))).unwrap_err();
    assert_eq!(reached.load(Ordering::Relaxed), 3);
    assert_eq!(panic.downcast_ref(), Some(&0_usize), "the first goes on");
}

#[test]
fn every_waker_is_dropped_although_each_panics() {
    let (woken, wake_reached) = three(true);
    let (dropped, drop_reached) = three(false);
    let wakes = kept(woken, dropped);
    let panic = catch_unwind(AssertUnwindSafe(|| drop(wakes))).unwrap_err();
    assert_eq!(wake_reached.load(Ordering::Relaxed), 3);
    assert_eq!(drop_reached.load(Ordering::Relaxed), 3);
    assert_eq!(panic.downcast_ref(), Some(&0_usize));
}

#[test]
fn a_panic_that_goes_on_already_is_not_joined_by_another() {
    let (woken, reached) = three(true);
    let wakes = kept(woken, Vec::new());
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _wakes = wakes;
        panic_any("before");
    }))
    .unwrap_err();
    assert_eq!(reached.load(Ordering::Relaxed), 3);
    assert_eq!(panic.downcast_ref(), Some(&"before"));
}
