//! The tasks that wait on a session, each in its own place.
use core::task::Waker;
use hatate_connection::driver_declarations::Wakes;

#[derive(Clone, Copy)]
pub(in super::super) enum Task {
    /// The one that drives the session.
    Resident,
    /// The reader, for an event or for the end of the session.
    Reading,
    /// The reader inside a capsule, for the next DATA frame, which the
    /// resident reads.
    AdvanceData,
    Writing,
}

/// The wakers of the tasks. Those it is done with stay in `wakes` until the
/// operation takes them, to wake and drop them when nothing borrows the
/// session. What still waits when this is dropped is woken: the session is
/// gone after a panic.
pub(in super::super) struct Waits {
    tasks: [Option<Waker>; 4],
    /// The waker that a read of the application left in the QUIC layer, also
    /// when the application gave up the read. The layer drops it when the
    /// driver waits there next, which is while the session is borrowed: this
    /// one is not the last then.
    in_layer: Option<Waker>,
    wakes: Wakes,
}

impl Waits {
    pub(super) fn new() -> Self {
        Self {
            tasks: [const { None }; 4],
            in_layer: None,
            wakes: Wakes::of_connection(),
        }
    }

    pub(super) const fn wakes_mut(&mut self) -> &mut Wakes {
        &mut self.wakes
    }

    pub(in super::super) const fn waits(&self, task: Task) -> bool {
        self.tasks[task as usize].is_some()
    }

    pub(in super::super) fn wait(&mut self, task: Task, waker: &Waker) {
        match &mut self.tasks[task as usize] {
            Some(kept) => self.wakes.replace(kept, waker),
            none => *none = Some(waker.clone()),
        }
    }

    pub(in super::super) fn wait_owned(&mut self, task: Task, waker: Waker) {
        if let Some(old) = self.tasks[task as usize].replace(waker) {
            self.wakes.discard(old)
        }
    }

    pub(in super::super) fn wake(&mut self, task: Task) {
        if let Some(waker) = self.tasks[task as usize].take() {
            self.wakes.wake(waker);
        }
    }

    /// `task` waits no more.
    pub(in super::super) fn forget(&mut self, task: Task) {
        if let Some(waker) = self.tasks[task as usize].take() {
            self.wakes.discard(waker);
        }
    }

    /// A read of the application waits in the QUIC layer with `waker`.
    pub(in super::super) fn left_in_layer(&mut self, waker: Waker) {
        if let Some(old) = self.in_layer.replace(waker) {
            self.wakes.discard(old)
        }
    }

    /// The driver waits in the QUIC layer, which has its waker instead.
    pub(in super::super) fn replaced_in_layer(&mut self) {
        if let Some(waker) = self.in_layer.take() {
            self.wakes.discard(waker);
        }
    }
}

impl Drop for Waits {
    fn drop(&mut self) {
        self.replaced_in_layer();
        self.wakes
            .wake_all(self.tasks.iter_mut().filter_map(Option::take));
    }
}
