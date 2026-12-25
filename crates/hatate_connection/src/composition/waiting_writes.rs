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

/// The wakers of those writes, by their streams: a stream has one write at a
/// time.
#[derive(Default)]
pub(super) struct WaitingWrites(BTreeMap<StreamId, Waker>);

impl WaitingWrites {
    /// Takes all of them: the connection ended.
    pub(super) fn take(&mut self) -> impl Iterator<Item = Waker> + use<> {
        core::mem::take(&mut self.0).into_values()
    }
}

impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// The write of the request stream `stream` waits, maybe for the
    /// application and not for the stream: an abort of the sending side and
    /// the end of the connection wake the last `waker` it left. Keeps nothing
    /// and says how the connection ended if it did.
    pub(crate) fn write_waits(&mut self, stream: StreamId, waker: &Waker) -> Option<ConnectionEnd> {
        if let Some(end) = self.end_mut() {
            return Some(end.clone());
        }
        match self.writes.0.entry(stream) {
            Entry::Occupied(mut kept) => self.released.wakes.replace(kept.get_mut(), waker),
            Entry::Vacant(place) => {
                place.insert(waker.clone());
            }
        }
        None
    }

    /// The write of `stream` completed or was dropped, or its sending side
    /// closed: its waker is dropped, if there is one.
    pub(crate) fn write_waits_no_more(&mut self, stream: StreamId) {
        if let Some(waker) = self.writes.0.remove(&stream) {
            self.released.wakes.discard(waker);
        }
    }

    /// The sending side of `stream` is aborted: its write is woken, if one
    /// waits, once nothing borrows the connection and the stream is reset.
    pub(super) fn wake_aborted_write(&mut self, stream: StreamId) {
        if let Some(waker) = self.writes.0.remove(&stream) {
            self.released.wakes.wake(waker);
        }
    }
}
