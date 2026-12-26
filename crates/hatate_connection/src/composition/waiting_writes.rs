//! The writes of request streams that wait, for the application or for the
//! stream. The end of the connection wakes them, and that of the sending side
//! when a protocol part tracks request streams. The stream knows nothing of
//! those that wait for the application, and may keep the waker of the write that
//! polled it last only. So a write may be woken twice, by the layer and by the
//! connection.
//!
//! A write that is over wakes those of other tasks on its stream: it may have
//! taken their place at the stream, which then has nobody to wake once there is
//! room.
//!
//! A write takes its waker back as it completes or is dropped. One whose
//! future is forgotten ([`mem::forget`](core::mem::forget)) does neither: its
//! waker stays until the sending side closes when a protocol part tracks
//! request streams, and until the connection ends when none does.
use alloc::collections::{BTreeMap, btree_map::Entry};
use core::task::Waker;

use super::ConnectionDriver;
use crate::{ConnectionComposition, error::ConnectionEnd, quic::StreamId};

/// One of those writes. A stream may have several: one that has nothing on the
/// stream yet lets another begin, when each has the component only while it is
/// polled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WaitingWriteKey {
    stream: StreamId,
    /// Tells it from the other writes of the connection.
    number: u64,
}

/// The wakers of those writes.
#[derive(Default)]
pub(super) struct WaitingWrites {
    wakers: BTreeMap<WaitingWriteKey, Waker>,
    /// The number of the next write.
    next: u64,
}

impl WaitingWrites {
    /// Takes all of them: the connection ended.
    pub(super) fn take(&mut self) -> impl Iterator<Item = Waker> + use<> {
        core::mem::take(&mut self.wakers).into_values()
    }

    /// Takes those of `stream` that `takes` says.
    fn take_of(
        &mut self,
        stream: StreamId,
        takes: impl Fn(&Waker) -> bool,
    ) -> impl Iterator<Item = Waker> {
        let key = |number| WaitingWriteKey { stream, number };
        self.wakers
            .extract_if(key(0)..=key(u64::MAX), move |_, waker| takes(waker))
            .map(|(_, waker)| waker)
    }
}

impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// A write of the request stream `stream` waits. The last `waker` it left is
    /// woken in the cases that the module lists. The write is `kept` if it waited
    /// before. Gives what it is kept as.
    ///
    /// # Errors
    ///
    /// The connection ended, as this says, and nothing is kept.
    pub(crate) fn write_waits(
        &mut self,
        stream: StreamId,
        kept: Option<WaitingWriteKey>,
        waker: &Waker,
    ) -> Result<WaitingWriteKey, ConnectionEnd> {
        if let Some(end) = self.end_mut() {
            return Err(end.clone());
        }
        let key = kept.unwrap_or_else(|| {
            let number = self.writes.next;
            self.writes.next += 1;
            WaitingWriteKey { stream, number }
        });
        match self.writes.wakers.entry(key) {
            Entry::Occupied(mut kept) => self.released.wakes.replace(kept.get_mut(), waker),
            Entry::Vacant(place) => {
                place.insert(waker.clone());
            }
        }
        Ok(key)
    }

    /// The write `key` completed or was dropped: its waker is dropped, if
    /// there still is one, and the other writes of its stream are woken.
    ///
    /// Those with the same waker are passed over: a task that tries a write each
    /// time it runs would run again at once. If the stream has the waker of this
    /// write, it wakes them as well. If it has that of another write, that one
    /// wakes them once it is over, also when it was woken before and its waker is
    /// no longer here. Two tasks that both try writes so still wake each other.
    pub(crate) fn write_waits_no_more(&mut self, key: WaitingWriteKey) {
        let waker = self.writes.wakers.remove(&key);
        let own_task = |other: &Waker| waker.as_ref().is_some_and(|own| other.will_wake(own));
        let others = self.writes.take_of(key.stream, |other| !own_task(other));
        self.released.wakes.wake_all(others);
        if let Some(waker) = waker {
            self.released.wakes.discard(waker);
        }
    }

    /// The writes of `stream` that wait are woken, once nothing borrows the
    /// connection: its sending side closed, or is aborted once the borrow is
    /// over.
    pub(super) fn wake_waiting_writes(&mut self, stream: StreamId) {
        let writes = self.writes.take_of(stream, |_| true);
        self.released.wakes.wake_all(writes);
    }
}
