//! The writes of request streams that wait, for the application or for the
//! stream. The end of the connection wakes them, and that of the sending side
//! when a protocol part tracks request streams. The stream knows nothing of
//! those that wait for the application, and may keep the waker of the write that
//! polled it last only. So a write may be woken twice, by the layer and by the
//! connection.
//!
//! The write that polled the stream last has the place there. Once it is over,
//! those of other tasks on its stream are woken: the stream has nobody else to
//! wake once there is room.
//!
//! A write takes its waker back as it completes or is dropped. One whose
//! future is forgotten ([`mem::forget`](core::mem::forget)) does neither: its
//! waker stays until the sending side closes when a protocol part tracks
//! request streams, and until the connection ends when none does. If it polled
//! the stream last, it keeps the place there: those that waited before it are
//! woken once another write took the place and is over.
use alloc::collections::{BTreeMap, btree_map::Entry};
use core::{ops::RangeInclusive, task::Waker};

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

impl WaitingWriteKey {
    const fn all_of(stream: StreamId) -> RangeInclusive<Self> {
        Self { stream, number: 0 }..=Self {
            stream,
            number: u64::MAX,
        }
    }
}

/// What a write waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteWaitsFor {
    /// The length of its payload. It has not polled the stream.
    Length,
    /// The stream, or the payload of the frame that the stream is inside.
    Stream,
}

struct Waiting {
    waker: Waker,
    /// When it polled the stream last, if it did: later is higher.
    polled: Option<u64>,
}

/// Those writes, with their wakers.
#[derive(Default)]
pub(super) struct WaitingWrites {
    waiting: BTreeMap<WaitingWriteKey, Waiting>,
    /// The number of the next write, or of the next poll of a stream.
    next: u64,
}

impl WaitingWrites {
    /// Takes all of them: the connection ended.
    pub(super) fn take(&mut self) -> impl Iterator<Item = Waker> + use<> {
        core::mem::take(&mut self.waiting)
            .into_values()
            .map(|write| write.waker)
    }

    const fn number(&mut self) -> u64 {
        let number = self.next;
        self.next += 1;
        number
    }

    /// Whether none of those of `stream` polled it after `polled`, when another
    /// write did.
    fn polled_last(&self, stream: StreamId, polled: Option<u64>) -> bool {
        polled.is_some()
            && self
                .waiting
                .range(WaitingWriteKey::all_of(stream))
                .all(|(_, other)| other.polled < polled)
    }

    /// Takes those of `stream` that `takes` says.
    fn take_of(
        &mut self,
        stream: StreamId,
        takes: impl Fn(&Waker) -> bool,
    ) -> impl Iterator<Item = Waker> {
        self.waiting
            .extract_if(WaitingWriteKey::all_of(stream), move |_, write| {
                takes(&write.waker)
            })
            .map(|(_, write)| write.waker)
    }
}

impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// A write of the request stream `stream` waits for `what`. The last `waker`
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
        what: WriteWaitsFor,
        waker: &Waker,
    ) -> Result<WaitingWriteKey, ConnectionEnd> {
        if let Some(end) = self.end_mut() {
            return Err(end.clone());
        }
        let key = kept.unwrap_or_else(|| WaitingWriteKey {
            stream,
            number: self.writes.number(),
        });
        let polled = match what {
            WriteWaitsFor::Length => None,
            WriteWaitsFor::Stream => Some(self.writes.number()),
        };
        match self.writes.waiting.entry(key) {
            Entry::Occupied(kept) => {
                let kept = kept.into_mut();
                self.released.wakes.replace(&mut kept.waker, waker);
                kept.polled = polled;
            }
            Entry::Vacant(place) => {
                place.insert(Waiting {
                    waker: waker.clone(),
                    polled,
                });
            }
        }
        Ok(key)
    }

    /// The write `key` completed or was dropped: its waker is dropped, if there
    /// still is one, and if it has the place at the stream the others are woken.
    /// Otherwise the write that has the place wakes them once it is over, or it is
    /// over and did so.
    ///
    /// Those with the same waker are passed over: the stream has that waker, and a
    /// task that tries a write each time it runs would run again at once. Two
    /// tasks that both do so still wake each other, and one task with two wakers
    /// counts as two.
    pub(crate) fn write_waits_no_more(&mut self, key: WaitingWriteKey) {
        // The one that has the place keeps its waker here: only its own end takes
        // those of the others, or an end that wakes them all.
        let Some(Waiting { waker, polled }) = self.writes.waiting.remove(&key) else {
            return;
        };
        if self.writes.polled_last(key.stream, polled) {
            let others = self
                .writes
                .take_of(key.stream, |other| !other.will_wake(&waker));
            self.released.wakes.wake_all(others);
        }
        self.released.wakes.discard(waker);
    }

    /// The writes of `stream` that wait are woken, once nothing borrows the
    /// connection: its sending side closed, or is aborted once the borrow is
    /// over.
    pub(super) fn wake_waiting_writes(&mut self, stream: StreamId) {
        let writes = self.writes.take_of(stream, |_| true);
        self.released.wakes.wake_all(writes);
    }
}
