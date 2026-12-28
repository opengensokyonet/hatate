//! Per-operation registrations for writes awaiting length, bytes or QUIC.
//! Only an abort, side closure or connection termination broadcasts.
use alloc::collections::{BTreeMap, btree_map::Entry};
use core::{ops::RangeInclusive, task::Waker};

use super::ConnectionDriver;
use crate::{ConnectionComposition, error::ConnectionEnd, quic::StreamId};

/// Several writes can wait for payload lengths on the same stream.
/// Only the writer that has claimed the stream may start encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WaitingWriteKey {
    stream: StreamId,
    /// Tells it from the other writes of the connection.
    number: u64,
}

impl WaitingWriteKey {
    const fn all_of(stream: StreamId) -> RangeInclusive<Self> {
        Self { stream, number: 0 }..=Self {
            stream,
            number: u64::MAX,
        }
    }
}

/// Those writes, with their wakers.
#[derive(Default)]
pub(super) struct WaitingWrites {
    waiting: BTreeMap<WaitingWriteKey, Waker>,
    /// The number of the next write, or of the next wait.
    next: u64,
}

impl WaitingWrites {
    /// Takes all of them: the connection ended.
    pub(super) fn take(&mut self) -> impl Iterator<Item = Waker> + use<> {
        core::mem::take(&mut self.waiting).into_values()
    }

    const fn number(&mut self) -> u64 {
        let number = self.next;
        self.next = number
            .checked_add(1)
            .expect("write registration space exhausted");
        number
    }
}
impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// A write of the request stream `stream` waits. The last `waker`
    /// it left is woken in the cases that the module lists. The write is `kept` if
    /// it waited before. Gives what it is kept as.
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
        let key = kept.unwrap_or_else(|| WaitingWriteKey {
            stream,
            number: self.writes.number(),
        });

        match self.writes.waiting.entry(key) {
            Entry::Occupied(kept) => {
                let kept = kept.into_mut();
                self.released.wakes.replace(kept, waker);
            }
            Entry::Vacant(place) => {
                place.insert(waker.clone());
            }
        }
        Ok(key)
    }
    pub(crate) fn write_waits_no_more(&mut self, key: WaitingWriteKey) {
        if let Some(waker) = self.writes.waiting.remove(&key) {
            self.released.wakes.discard(waker)
        }
    }
    pub(super) fn wake_waiting_writes(&mut self, stream: StreamId) {
        self.released.wakes.wake_all(
            self.writes
                .waiting
                .extract_if(WaitingWriteKey::all_of(stream), |_, _| true)
                .map(|(_, w)| w),
        )
    }
}
