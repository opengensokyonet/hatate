//! The writes of request streams that wait, maybe for the application and not
//! for the stream. An abort of the sending side and the end of the connection
//! wake them: the stream wakes only those that wait for it. A write is kept
//! also when the encoding does not say which it waits for, so one that waits
//! for the stream may be woken twice, by the layer and by the connection.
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

    /// Takes those of `stream`.
    fn take_of(&mut self, stream: StreamId) -> impl Iterator<Item = Waker> {
        let key = |number| WaitingWriteKey { stream, number };
        self.wakers
            .extract_if(key(0)..=key(u64::MAX), |_, _| true)
            .map(|(_, waker)| waker)
    }
}

impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// A write of the request stream `stream` waits, maybe for the application
    /// and not for the stream: an abort of the sending side and the end of the
    /// connection wake the last `waker` it left. It is `kept` if it waited
    /// before, and gives what it is kept as.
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
    /// there still is one.
    pub(crate) fn write_waits_no_more(&mut self, key: WaitingWriteKey) {
        if let Some(waker) = self.writes.wakers.remove(&key) {
            self.released.wakes.discard(waker);
        }
    }

    /// The sending side of `stream` closed: the wakers of its writes are
    /// dropped. The stream woke those that wait for it as it was reset. One that
    /// waits for the application, when the application itself closed the stream
    /// under it, is not woken, and is interrupted once its payload comes.
    pub(super) fn discard_waiting_writes(&mut self, stream: StreamId) {
        for waker in self.writes.take_of(stream) {
            self.released.wakes.discard(waker);
        }
    }

    /// The sending side of `stream` is aborted: its writes that wait are
    /// woken, once nothing borrows the connection and the stream is reset.
    pub(super) fn wake_aborted_writes(&mut self, stream: StreamId) {
        for waker in self.writes.take_of(stream) {
            self.released.wakes.wake(waker);
        }
    }
}
