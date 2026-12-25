//! Datagrams in the order they came, within the bounds of a queue.
use alloc::collections::VecDeque;

use bytes::Bytes;
use hatate_connection::quic::StreamId;
use nitori_io::Value;

use crate::QueueBounds;

/// Datagrams in the order they came, with the bytes of their payloads.
///
/// Both bounds hold at once: the bytes of the payloads are counted, and what an
/// entry takes besides them, which is the same for each and has the metadata of
/// the datagram inline, is bounded by the count of the entries.
pub(super) struct Queue<E> {
    entries: VecDeque<Queued<E>>,
    bytes: usize,
}

struct Queued<E> {
    entry: E,
    /// The bytes of its payload.
    len: usize,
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

    /// Whether a payload of `len` bytes fits within `bounds` as well.
    fn fits(&self, bounds: QueueBounds, len: usize) -> bool {
        self.entries.len() < bounds.datagrams.get()
            && self
                .bytes
                .checked_add(len)
                .is_some_and(|bytes| bytes <= bounds.bytes)
    }

    fn push(&mut self, entry: E, len: usize) {
        self.bytes += len;
        self.entries.push_back(Queued { entry, len });
    }

    /// Adds `entry` with `len` bytes of payload if it fits within `bounds`,
    /// and drops it otherwise: whether it was added.
    pub(super) fn push_if_fits(&mut self, bounds: QueueBounds, entry: E, len: usize) -> bool {
        let fits = self.fits(bounds, len);
        if fits {
            self.push(entry, len);
        }
        fits
    }

    /// Adds `entry` with `len` bytes of payload, and gives `lost` the oldest
    /// until it fits within `bounds`; one that does not fit even alone is
    /// given to `lost` itself.
    pub(super) fn push_dropping_oldest(
        &mut self,
        bounds: QueueBounds,
        entry: E,
        len: usize,
        mut lost: impl FnMut(E),
    ) {
        if len > bounds.bytes {
            lost(entry);
            return;
        }
        // An empty queue fits the entry, so this ends before it runs out.
        while !self.fits(bounds, len)
            && let Some(oldest) = self.pop_front()
        {
            lost(oldest);
        }
        self.push(entry, len);
    }

    pub(super) fn pop_front(&mut self) -> Option<E> {
        let Queued { entry, len } = self.entries.pop_front()?;
        self.bytes -= len;
        Some(entry)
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
        self.extract(stream, |item, len| {
            claimed.push_if_fits(bounds, item, len);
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
                self.bytes -= queued.len;
            }
            kept
        });
        self.release_if_empty();
    }

    /// Goes through the entries once, and leaves the others in their order.
    fn extract(&mut self, stream: StreamId, mut take: impl FnMut(Value<Bytes, M>, usize)) {
        if !self.has(stream) {
            return;
        }
        for queued in core::mem::take(&mut self.entries) {
            if queued.entry.stream == stream {
                self.bytes -= queued.len;
                take(queued.entry.item, queued.len);
            } else {
                self.entries.push_back(queued);
            }
        }
    }

    fn release_if_empty(&mut self) {
        if self.is_empty() {
            self.clear();
        }
    }
}

#[cfg(test)]
mod tests;
