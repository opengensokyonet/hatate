//! The copies of one end of a pipe, and which of them wait.
use alloc::{sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicU64, Ordering},
    task::Waker,
};

use super::super::locked::wake_each;

/// The copies of an end that wait, each with the task that polled it last.
pub(super) type Waiting = Vec<(u64, Waker)>;

pub(super) fn slot<'a>(waiting: &'a mut Waiting, copy: &mut Copied) -> &'a mut Waker {
    copy.registered = true;
    let index = waiting
        .iter()
        .position(|(id, _)| *id == copy.id)
        .unwrap_or_else(|| {
            waiting.push((copy.id, Waker::noop().clone()));
            waiting.len() - 1
        });
    &mut waiting[index].1
}

pub(super) fn wake_all(waiting: Waiting) {
    wake_each(waiting.into_iter().map(|(_, waker)| waker));
}

/// One copy of an end. The copies of the same end share `owners`; the peer
/// shares the pipe but has a token of its own.
pub(super) struct Copied {
    owners: Arc<()>,
    id: u64,
    registered: bool,
}

impl Copied {
    pub(super) fn new(owners: Arc<()>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            owners,
            registered: false,
            id: NEXT
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .unwrap_or_else(|_| panic!("pipe handle IDs exhausted")),
        }
    }

    pub(super) fn registered(&self) -> bool {
        self.registered
    }

    pub(super) fn withdraw(&self, waiting: &mut Waiting) -> Option<Waker> {
        let index = waiting.iter().position(|(id, _)| *id == self.id)?;
        Some(waiting.remove(index).1)
    }

    pub(super) fn is_only(&self) -> bool {
        Arc::strong_count(&self.owners) == 1
    }
}

impl Clone for Copied {
    fn clone(&self) -> Self {
        Self::new(self.owners.clone())
    }
}
