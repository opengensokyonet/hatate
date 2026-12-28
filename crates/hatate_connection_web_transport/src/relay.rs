//! Keep application wakers out of connection and stream borrows.
use alloc::{
    sync::{Arc, Weak},
    task::Wake,
};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll, Waker},
};

/// The operation owns the task. A transport can keep an old registration
/// after cancellation, but it can neither retain nor wake the task with it.
#[derive(Default)]
pub(crate) struct Relay(Option<Registration>);

struct Registration {
    task: Arc<TaskWake>,
    waker: Waker,
}

struct TaskWake {
    outer: Waker,
    polling: AtomicBool,
    woken: AtomicBool,
}

struct Relayed(Weak<TaskWake>);

impl Wake for Relayed {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let Some(task) = self.0.upgrade() else { return };
        // Store before checking, in reverse order to the end of the poll.
        task.woken.store(true, Ordering::SeqCst);
        if !task.polling.load(Ordering::SeqCst) {
            task.outer.wake_by_ref();
        }
    }
}

impl Relay {
    /// Replace the registration before entering the borrow. A synchronous
    /// wake becomes a notification after the poll, also on re-registration.
    pub(crate) fn poll<T>(
        &mut self,
        cx: &Context<'_>,
        poll: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        if self
            .0
            .as_ref()
            .is_some_and(|old| !old.task.outer.will_wake(cx.waker()))
        {
            self.0 = None;
        }
        let entry = self.0.get_or_insert_with(|| {
            let task = Arc::new(TaskWake {
                outer: cx.waker().clone(),
                polling: AtomicBool::new(false),
                woken: AtomicBool::new(false),
            });
            let waker = Waker::from(Arc::new(Relayed(Arc::downgrade(&task))));
            Registration { task, waker }
        });
        let task = &entry.task;
        task.woken.swap(false, Ordering::SeqCst);
        task.polling.store(true, Ordering::SeqCst);
        let polled = poll(&mut Context::from_waker(&entry.waker));
        task.polling.store(false, Ordering::SeqCst);
        if polled.is_pending() && task.woken.load(Ordering::SeqCst) {
            task.outer.wake_by_ref();
        }
        polled
    }
}
#[cfg(test)]
mod tests;
