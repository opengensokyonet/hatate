//! Datagrams in the order they came, within the bounds of a queue.
use alloc::collections::VecDeque;

use bytes::Bytes;
use hatate_connection::quic::StreamId;
use nitori_io::Value;

use crate::QueueBounds;

pub(crate) const DATAGRAM_OVERHEAD: usize = size_of::<Queued<Unclaimed<[u64; 2]>>>();

/// FIFO entries with the sum of their charges.
pub(super) struct Queue<E> {
    entries: VecDeque<Queued<E>>,
    bytes: usize,
}

struct Queued<E> {
    entry: E,
    /// Payload plus fixed overhead, retained across transfers.
    charge: usize,
}

/// A datagram that waits in what all requests of the connection share.
pub(super) struct Unclaimed<M> {
    pub(super) stream: StreamId,
    pub(super) item: Value<Bytes, M>,
}

impl<E> Queue<E> {
    pub(super) const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn fits(&self, bounds: QueueBounds, charge: usize) -> bool {
        self.bytes
            .checked_add(charge)
            .is_some_and(|bytes| bytes <= bounds.bytes)
    }

    /// Called only after checking the complete charge against the budget.
    fn push(&mut self, entry: E, charge: usize) {
        self.entries.push_back(Queued { entry, charge });
        self.bytes += charge;
    }

    pub(super) fn push_if_fits(&mut self, bounds: QueueBounds, entry: E, len: usize) -> bool {
        if let Some(charge) = len.checked_add(DATAGRAM_OVERHEAD)
            && self.fits(bounds, charge)
        {
            self.push(entry, charge);
            return true;
        }
        false
    }

    /// Reject an oversized entry before evicting any older ones.
    pub(super) fn push_dropping_oldest(
        &mut self,
        bounds: QueueBounds,
        entry: E,
        len: usize,
        mut lost: impl FnMut(E),
    ) {
        let Some(charge) = len
            .checked_add(DATAGRAM_OVERHEAD)
            .filter(|&n| n <= bounds.bytes)
        else {
            lost(entry);
            return;
        };
        // Even an empty payload has a positive charge. Once empty, the
        // queue necessarily fits the entry.
        while !self.fits(bounds, charge) {
            lost(self.pop_front().expect("an empty queue fits the entry"));
        }
        self.push(entry, charge);
    }

    pub(super) fn pop_front(&mut self) -> Option<E> {
        let Queued { entry, charge } = self.entries.pop_front()?;
        self.bytes -= charge;
        self.release_if_empty();
        Some(entry)
    }

    fn release_if_empty(&mut self) {
        if self.is_empty() {
            self.clear();
        }
    }

    /// Drops the datagrams, and the room they took.
    pub(super) fn clear(&mut self) {
        *self = Self::new();
    }

    #[cfg(test)]
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = &E> {
        self.entries.iter().map(|queued| &queued.entry)
    }
}

impl<M> Queue<Unclaimed<M>> {
    pub(super) fn has(&self, stream: StreamId) -> bool {
        self.entries
            .iter()
            .any(|queued| queued.entry.stream == stream)
    }

    /// Takes the datagrams of `stream` out, in order, into a queue of their
    /// own within `bounds`. Those that do not fit are dropped.
    pub(super) fn claim(
        &mut self,
        stream: StreamId,
        bounds: QueueBounds,
    ) -> Queue<Value<Bytes, M>> {
        let mut claimed = Queue::new();
        self.extract(stream, |item, charge| {
            if claimed.fits(bounds, charge) {
                claimed.push(item, charge);
            }
        });
        claimed
    }

    /// Drops the datagrams of `stream`.
    pub(super) fn discard(&mut self, stream: StreamId) {
        self.extract(stream, |_, _| {});
    }

    /// Keeps only the datagrams of the streams that `keep` names.
    pub(super) fn retain_streams(&mut self, keep: impl Fn(StreamId) -> bool) {
        self.entries.retain(|queued| {
            let kept = keep(queued.entry.stream);
            if !kept {
                self.bytes -= queued.charge;
            }
            kept
        });
        self.release_if_empty();
    }

    /// Goes through the entries once, and leaves the others in their order.
    fn extract(&mut self, stream: StreamId, take: impl FnMut(Value<Bytes, M>, usize)) {
        if !self.has(stream) {
            return;
        }
        self.extract_if(|id| id == stream, take);
    }

    pub(super) fn extract_if(
        &mut self,
        matches: impl Fn(StreamId) -> bool,
        mut take: impl FnMut(Value<Bytes, M>, usize),
    ) {
        for queued in core::mem::take(&mut self.entries) {
            if matches(queued.entry.stream) {
                self.bytes -= queued.charge;
                take(queued.entry.item, queued.charge);
            } else {
                self.entries.push_back(queued);
            }
        }
    }
}

#[cfg(test)]
mod tests;
