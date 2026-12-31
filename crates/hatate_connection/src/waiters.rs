//! Each application wait for a request, peer settings, GOAWAY or shutdown
//! owns a registration in [`Waiters`]. Dropping [`Wait`] withdraws it.
use alloc::vec::Vec;
use core::{
    num::NonZeroU64,
    task::{Poll, Waker},
};

use crate::{
    ConnectionDriver, SharedConnection, composition::WaitsFor, shared::Operate as _, wakes::Wakes,
};

/// The slot stays fixed while the waker can move. A key left over after
/// broadcast must never match a new occupant of the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WaiterKey {
    slot: usize,
    generation: NonZeroU64,
}

enum Slot {
    Occupied { index: usize },
    Free { next: Option<usize> },
}

/// The wakers of the waits for one thing, at most one of each wait.
///
/// A wait is known by its number and not by its waker: whether two wakers wake
/// the same task cannot always be told ([`Waker::will_wake`]), and a task that
/// is polled for other reasons polls its waits again each time.
///
/// All are woken together, in no particular order, and register again if
/// they still have to wait. No wake grants a stream or reserves credit.
pub(crate) struct Waiters {
    next: Option<NonZeroU64>,
    slots: Vec<Slot>,
    free: Option<usize>,
    /// Dense so broadcasts visit only live registrations.
    wakers: Vec<(WaiterKey, Waker)>,
}

impl Waiters {
    pub(crate) const fn new() -> Self {
        Self {
            next: Some(NonZeroU64::MIN),
            slots: Vec::new(),
            free: None,
            wakers: Vec::new(),
        }
    }

    /// Has `waker` woken for the wait that keeps `key`, in place of what it
    /// registered before if that is still here.
    pub(crate) fn register(
        &mut self,
        key: &mut Option<WaiterKey>,
        waker: &Waker,
        wakes: &mut Wakes,
    ) {
        if let Some(index) = key.and_then(|key| self.index(key)) {
            wakes.replace(&mut self.wakers[index].1, waker);
            return;
        }
        self.insert(key, waker.clone());
    }

    /// Move in a waker cloned before borrowing the connection.
    pub(crate) fn register_owned(
        &mut self,
        key: &mut Option<WaiterKey>,
        waker: Waker,
        wakes: &mut Wakes,
    ) {
        if let Some(index) = key.and_then(|key| self.index(key)) {
            wakes.discard(core::mem::replace(&mut self.wakers[index].1, waker));
            return;
        }
        self.insert(key, waker);
    }

    fn insert(&mut self, key: &mut Option<WaiterKey>, waker: Waker) {
        // Woken handles may still hold old keys, even after a broadcast.
        let Some(generation) = self.next else {
            panic!("waiter keys exhausted");
        };
        let occupied = Slot::Occupied {
            index: self.wakers.len(),
        };
        let slot = if let Some(slot) = self.free {
            let Slot::Free { next } = self.slots[slot] else {
                unreachable!("only vacant slots are on the free list");
            };
            self.free = next;
            self.slots[slot] = occupied;
            slot
        } else {
            let slot = self.slots.len();
            self.slots.push(occupied);
            slot
        };
        let new = WaiterKey { slot, generation };
        self.wakers.push((new, waker));
        self.next = generation.checked_add(1);
        *key = Some(new);
    }

    /// The wait that kept `key` is over.
    pub(crate) fn withdraw(&mut self, key: WaiterKey, wakes: &mut Wakes) {
        let Some(index) = self.index(key) else {
            return;
        };
        let (_, waker) = self.wakers.swap_remove(index);
        if let Some((moved, _)) = self.wakers.get(index) {
            self.slots[moved.slot] = Slot::Occupied { index };
        }
        self.slots[key.slot] = Slot::Free { next: self.free };
        self.free = Some(key.slot);
        wakes.discard(waker);
    }

    pub(crate) fn wake_all(&mut self, wakes: &mut Wakes) {
        self.slots.clear();
        self.free = None;
        wakes.wake_all(self.wakers.drain(..).map(|(_, waker)| waker));
    }

    fn index(&self, key: WaiterKey) -> Option<usize> {
        let &Slot::Occupied { index } = self.slots.get(key.slot)? else {
            return None;
        };
        (self.wakers[index].0 == key).then_some(index)
    }
}

/// One wait of a task of the application on the connection `S`. It borrows
/// the connection as it is dropped only if the connection may still keep its
/// waker.
pub(crate) struct Wait<'a, S: SharedConnection> {
    shared: &'a S,
    what: WaitsFor,
    key: Option<WaiterKey>,
}

impl<'a, S: SharedConnection> Wait<'a, S> {
    /// A wait for `what`, which nothing is kept of yet.
    pub(crate) const fn new(shared: &'a S, what: WaitsFor) -> Self {
        Self {
            shared,
            what,
            key: None,
        }
    }

    /// Whether this wait has subscribed, even if a broadcast has since fired.
    pub(crate) fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// Runs `poll` on the connection, with what the wait registered there. It
    /// leaves no key when it is ready.
    pub(crate) fn poll<R>(
        &mut self,
        poll: impl FnOnce(&mut ConnectionDriver<S::Composition>, &mut Option<WaiterKey>) -> Poll<R>,
    ) -> Poll<R> {
        let key = &mut self.key;
        self.shared.operate(|driver| poll(driver, key))
    }
}

impl<S: SharedConnection> Drop for Wait<'_, S> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.shared
                .operate(|driver| driver.waits_no_more(self.what, key));
        }
    }
}

#[test]
fn fifo_withdrawals_reuse_slots_without_losing_live_wakers() {
    use alloc::{sync::Arc, task::Wake};
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    let mut waiters = Waiters::new();
    let mut wakes = Wakes::of_connection();
    let tasks: [Arc<Count>; 64] = core::array::from_fn(|_| Arc::default());
    let keys = tasks.each_ref().map(|task| {
        let mut key = None;
        waiters.register_owned(&mut key, Waker::from(task.clone()), &mut wakes);
        key.unwrap()
    });
    let (cancelled, live) = keys.split_at(keys.len() / 2);
    for &key in cancelled {
        let tail = waiters.wakers.last().unwrap().0;
        let index = waiters.index(key).unwrap();
        waiters.withdraw(key, &mut wakes);
        assert_eq!(waiters.index(tail), Some(index));
    }
    for &key in live {
        assert!(waiters.index(key).is_some());
    }

    // Refill every hole. Stale withdrawals must leave the new occupants alone.
    let replacement = Arc::<Count>::default();
    for &stale in cancelled.iter().rev() {
        let mut key = None;
        waiters.register_owned(&mut key, Waker::from(replacement.clone()), &mut wakes);
        assert_eq!(key.unwrap().slot, stale.slot);
        waiters.withdraw(stale, &mut wakes);
    }
    assert_eq!(waiters.slots.len(), keys.len());
    waiters.wake_all(&mut wakes);
    let mut fresh = None;
    waiters.register_owned(&mut fresh, Waker::from(replacement.clone()), &mut wakes);
    waiters.withdraw(keys[0], &mut wakes);
    waiters.wake_all(&mut wakes);
    drop(wakes);

    for (index, task) in tasks.iter().enumerate() {
        assert_eq!(task.0.load(Relaxed), usize::from(index >= cancelled.len()));
    }
    assert_eq!(replacement.0.load(Relaxed), cancelled.len() + 1);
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
    assert_eq!(last.unwrap().generation, NonZeroU64::MAX);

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
