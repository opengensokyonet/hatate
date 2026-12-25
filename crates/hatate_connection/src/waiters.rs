//! The tasks of the application that wait on a handle, for a request, for the
//! peer's settings or for the end of the connection: the connection keeps one
//! waker for each wait ([`Waiters`]), and the wait takes it back when it is
//! dropped ([`Wait`]).
use alloc::vec::Vec;
use core::{
    num::NonZeroU64,
    task::{Poll, Waker},
};

use crate::{
    ConnectionDriver, SharedConnection, composition::WaitsFor, shared::Operate as _, wakes::Wakes,
};

/// Names what one wait registered with [`Waiters`]. No number is given twice,
/// so one that is kept after its registration went names nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WaiterKey(NonZeroU64);

/// The wakers of the waits for one thing, at most one of each wait.
///
/// A wait is known by its number and not by its waker: whether two wakers wake
/// the same task cannot always be told ([`Waker::will_wake`]), and a task that
/// is polled for other reasons polls its waits again each time.
///
/// All are woken together, and register again if they still have to wait.
pub(crate) struct Waiters {
    next: NonZeroU64,
    /// By number, as they registered.
    wakers: Vec<(WaiterKey, Waker)>,
}

impl Waiters {
    pub(crate) const fn new() -> Self {
        Self {
            next: NonZeroU64::MIN,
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
        let new = WaiterKey(self.next);
        self.wakers.push((new, waker.clone()));
        // One number for each registration cannot use up 64 bits.
        self.next = self.next.saturating_add(1);
        *key = Some(new);
    }

    /// The wait that kept `key` is over.
    pub(crate) fn withdraw(&mut self, key: WaiterKey, wakes: &mut Wakes) {
        if let Some(index) = self.index(key) {
            wakes.discard(self.wakers.remove(index).1);
        }
    }

    pub(crate) fn wake_all(&mut self, wakes: &mut Wakes) {
        wakes.wake_all(self.wakers.drain(..).map(|(_, waker)| waker));
    }

    fn index(&self, key: WaiterKey) -> Option<usize> {
        self.wakers
            .binary_search_by_key(&key, |(kept, _)| *kept)
            .ok()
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
