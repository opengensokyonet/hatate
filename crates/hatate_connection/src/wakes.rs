//! What an operation on a connection leaves to do once the connection is not
//! borrowed: tasks to wake, and wakers to drop.
use alloc::{sync::Arc, vec::Vec};
use core::{
    num::NonZeroUsize,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::Waker,
};

use crate::unwinding::Steps;

#[cfg(test)]
mod tests;

/// The wakers that one component of a connection is done with: of tasks to
/// wake, and of tasks that wait no more.
///
/// Waking a task may run it there and then, and dropping a waker may drop its
/// task. Either way the handles in the task borrow the connection, which is
/// borrowed while a component changes. So a component puts the wakers here,
/// and the operation that borrowed the connection takes them, and wakes and
/// drops them after it gave the borrow back.
///
/// What is left here when it is dropped is woken then, each task also when
/// another one panics. One that belongs to no
/// connection ([`Default`]) wakes and drops at once. Not stable.
#[derive(Debug, Default)]
pub struct Wakes {
    connection: Option<Arc<Marks>>,
    batch: nitori_sync::wakes::Wakes,
    woken: Vec<Waker>,
    dropped: Vec<Waker>,
}

/// What the components of one connection share. Only `unwinds` is read while
/// the connection is not borrowed; the borrows order the other accesses.
#[derive(Debug, Default)]
struct Marks {
    /// A component has wakers, or something else to do later, for the
    /// operation to take.
    any: AtomicBool,
    /// The calls of the driver run.
    driving: AtomicBool,
    /// How many operations on the connection unwound.
    unwinds: AtomicUsize,
}

/// Tells the connections that live at the same time apart. It stays with the
/// driver of a connection, also when that moves and after the connection ended.
/// Not stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionIdentity(NonZeroUsize);

impl Wakes {
    /// For the first component of a connection, or for other state that an
    /// operation borrows and whose wakers it takes with
    /// [`collect`](Self::collect). Not stable.
    #[doc(hidden)]
    pub fn of_connection() -> Self {
        Self::marking(Some(Arc::default()))
    }

    const fn marking(connection: Option<Arc<Marks>>) -> Self {
        Self {
            connection,
            batch: nitori_sync::wakes::Wakes::new(),
            woken: Vec::new(),
            dropped: Vec::new(),
        }
    }

    /// The connection, unless this belongs to none.
    pub(crate) fn identity(&self) -> Option<ConnectionIdentity> {
        // What the components share has an address of its own.
        self.connection
            .as_ref()
            .map(|marks| ConnectionIdentity(NonNull::from(&**marks).addr()))
    }

    /// For another component of the same connection.
    #[doc(hidden)]
    pub fn sibling(&self) -> Self {
        Self::marking(self.connection.clone())
    }

    /// Wakes the task of `waker`.
    pub fn wake(&mut self, waker: Waker) {
        match &self.connection {
            Some(marks) => {
                marks.any.store(true, Ordering::Relaxed);
                self.woken.push(waker);
            }
            None => waker.wake(),
        }
    }

    /// Wakes the tasks of `wakers`.
    pub fn wake_all(&mut self, wakers: impl IntoIterator<Item = Waker>) {
        for waker in wakers {
            self.wake(waker);
        }
    }

    /// Wakes a call of the driver, which can also wake the task that drives
    /// the connection, but no other task. While the driver runs, the call is
    /// woken at once, to get its turn before the driver is done. At any other
    /// time it is woken when nothing borrows the connection.
    pub(crate) fn wake_call(&mut self, waker: Waker) {
        match &self.connection {
            Some(marks) if !marks.driving.load(Ordering::Relaxed) => self.wake(waker),
            _ => waker.wake(),
        }
    }

    /// Drops `waker`, whose task waits no more.
    pub fn discard(&mut self, waker: Waker) {
        if let Some(marks) = &self.connection {
            marks.any.store(true, Ordering::Relaxed);
            self.dropped.push(waker);
        }
    }

    /// Replaces `kept` by `waker`, unless both wake the same task.
    pub fn replace(&mut self, kept: &mut Waker, waker: &Waker) {
        if !kept.will_wake(waker) {
            self.discard(core::mem::replace(kept, waker.clone()));
        }
    }

    /// Takes over the wakers of `other`, of another component of the same
    /// connection.
    pub fn collect(&mut self, other: &mut Self) {
        self.batch.collect(&mut other.batch);
        move_all(&mut other.woken, &mut self.woken);
        move_all(&mut other.dropped, &mut self.dropped);
    }

    /// Notes that the component has something else for the operation to do
    /// when nothing borrows the connection
    /// ([`collect_later`](crate::protocol::TrackRequestStreams::collect_later)).
    #[doc(hidden)]
    pub fn note_later(&self) {
        if let Some(marks) = &self.connection {
            marks.any.store(true, Ordering::Relaxed);
        }
    }

    /// Whether a component of the connection may have wakers, or something
    /// else to do later, since this was asked last.
    pub(crate) fn take_any(&self) -> bool {
        self.connection.as_ref().is_some_and(|marks| {
            marks.any.load(Ordering::Relaxed) && marks.any.swap(false, Ordering::Relaxed)
        })
    }

    /// Notes that an operation on the connection unwound.
    pub(crate) fn note_unwind(&self) {
        if let Some(marks) = &self.connection {
            marks.unwinds.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// How many operations on the connection unwound so far. Also for one
    /// that does not borrow the connection.
    pub(crate) fn unwinds(&self) -> usize {
        self.connection
            .as_ref()
            .map_or(0, |marks| marks.unwinds.load(Ordering::Relaxed))
    }

    /// Notes whether the calls of the driver run.
    pub(crate) fn set_driving(&self, driving: bool) {
        if let Some(marks) = &self.connection {
            marks.driving.store(driving, Ordering::Relaxed);
        }
    }
}

/// Moves the wakers, and leaves no room for them behind: many tasks can have
/// been woken at once.
fn move_all(from: &mut Vec<Waker>, to: &mut Vec<Waker>) {
    let mut from = core::mem::take(from);
    if to.is_empty() {
        *to = from;
    } else {
        to.append(&mut from);
    }
}

impl Drop for Wakes {
    fn drop(&mut self) {
        let mut steps = Steps::new();
        steps.run(|| self.batch.flush());
        for waker in self.woken.drain(..) {
            steps.run(|| waker.wake());
        }
        for waker in self.dropped.drain(..) {
            steps.run(|| drop(waker));
        }
        steps.finish();
    }
}

impl Wakes {
    pub(crate) fn batch(&mut self) -> &mut nitori_sync::wakes::Wakes {
        &mut self.batch
    }
}
