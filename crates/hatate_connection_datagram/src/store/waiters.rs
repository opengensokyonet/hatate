//! The tasks that wait for a datagram of one stream.
use alloc::vec::Vec;
use core::{num::NonZeroU64, task::Waker};

use hatate_connection::driver_declarations::Wakes;

/// Names what one receiver registered with [`Waiters`]. No number is given
/// twice, so one that is kept after its registration went names nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WaiterKey(NonZeroU64);

/// The wakers of the receivers that wait, at most one of each receiver.
///
/// All are woken together, and register again if they still have to wait: one
/// whose task gave up waiting takes no wake from another. Wakers leave only
/// through [`Wakes`], which wakes or drops them when nothing borrows the
/// connection.
pub(super) struct Waiters {
    next: Option<NonZeroU64>,
    wakers: Vec<(WaiterKey, Waker)>,
}

impl Waiters {
    pub(super) const fn new() -> Self {
        Self {
            next: Some(NonZeroU64::MIN),
            wakers: Vec::new(),
        }
    }

    /// Has `waker` woken for the receiver that keeps `key`, in place of what
    /// it registered before if that is still here.
    pub(super) fn register(
        &mut self,
        key: &mut Option<WaiterKey>,
        waker: &Waker,
        wakes: &mut Wakes,
    ) {
        let registered = key.and_then(|key| self.wakers.iter_mut().find(|(kept, _)| *kept == key));
        if let Some((_, kept)) = registered {
            wakes.replace(kept, waker);
            return;
        }
        // Woken handles may still hold old keys, even after a broadcast.
        let Some(number) = self.next else {
            panic!("waiter keys exhausted");
        };
        let new = WaiterKey(number);
        self.wakers.push((new, waker.clone()));
        self.next = number.checked_add(1);
        *key = Some(new);
    }

    /// The receiver that kept `key` waits no more.
    pub(super) fn withdraw(&mut self, key: WaiterKey, wakes: &mut Wakes) {
        if let Some(index) = self.wakers.iter().position(|(kept, _)| *kept == key) {
            wakes.discard(self.wakers.swap_remove(index).1);
        }
    }

    pub(super) fn wake_all(&mut self, wakes: &mut Wakes) {
        wakes.wake_all(self.wakers.drain(..).map(|(_, waker)| waker));
    }

    /// Drops the wakers without waking their tasks.
    pub(super) fn discard_all(&mut self, wakes: &mut Wakes) {
        for (_, waker) in self.wakers.drain(..) {
            wakes.discard(waker);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.wakers.len()
    }
}

#[cfg(test)]
mod tests;
