//! Queues outlive the protocol tree so cancellation can always detach.
use crate::{SharedConnection, quic::StreamId};
use alloc::collections::BTreeMap;
use nitori_sync::{MutState, SharedState, TurnQueue, WaitQueue, wakes::Wakes};

#[derive(Default)]
pub(crate) struct Queues {
    pub(crate) accept: TurnQueue,
    pub(crate) request: WaitQueue,
    pub(crate) available: bool,
    pub(crate) opening: WaitQueue,
    pub(crate) settings: WaitQueue,
    pub(crate) writes: BTreeMap<StreamId, WaitQueue>,
    closed: WaitQueue,
    ended: bool,
}
impl Queues {
    pub(crate) fn close(&mut self, wakes: &mut Wakes) {
        self.ended = true;
        self.closed.close(wakes);
        self.accept.close(wakes);
        self.request.close(wakes);
        self.opening.close(wakes);
        self.settings.close(wakes);
        for (_, mut queue) in core::mem::take(&mut self.writes) {
            queue.close(wakes)
        }
    }
}

pub(crate) struct WriteAccess<S>(pub(crate) S, pub(crate) StreamId);
impl<S: SharedConnection> MutState for WriteAccess<S> {
    type State = WaitQueue;
    fn with_mut<R>(&mut self, f: impl FnOnce(&mut WaitQueue) -> R) -> R {
        self.with(f)
    }
}
impl<S: SharedConnection> SharedState for WriteAccess<S> {
    fn with<R>(&self, f: impl FnOnce(&mut WaitQueue) -> R) -> R {
        SharedState::with(&self.0, |core| {
            let q = &mut core.queues;
            if q.ended {
                return f(&mut q.closed);
            }
            let queue = q.writes.entry(self.1).or_default();
            let out = f(queue);
            if queue.is_empty() {
                q.writes.remove(&self.1);
            }
            out
        })
    }
}
