//! What remains available to receivers and held request ends when
//! the driver has returned or lost ownership of the connection.
use super::{
    Attached, DatagramAuthority, DatagramLayer, Ends, ExternalAuthority, KeptStream,
    NoDatagramSemanticsError, Queue, QueueBounds, StreamDatagrams, StreamDatagramsRemains,
    StreamId, StreamSide,
};
use alloc::collections::BTreeMap;
use core::task::Poll;
use hatate_connection::RemainsOfPart;

impl<Y: DatagramLayer> Default for StreamDatagramsRemains<Y> {
    fn default() -> Self {
        Self {
            streams: BTreeMap::new(),
            unclaimed: Queue::new(),
            stream_queue: QueueBounds::default(),
        }
    }
}

impl<Y: DatagramLayer> ExternalAuthority for StreamDatagramsRemains<Y> {
    type Authority = DatagramAuthority;
}

impl<Y: DatagramLayer> RemainsOfPart for StreamDatagramsRemains<Y> {
    type Part = crate::Part;
}

impl<Y: DatagramLayer> StreamDatagramsRemains<Y> {
    pub(crate) fn is_exclusive(&self, stream: StreamId, side: StreamSide) -> bool {
        self.streams
            .get(&stream)
            .is_some_and(|entry| entry.attached.is_exclusive(side))
    }

    pub(crate) fn attached(&mut self, stream: StreamId) -> Option<&mut Attached> {
        self.streams.get_mut(&stream).map(|kept| &mut kept.attached)
    }

    pub(crate) fn available(&self, stream: StreamId) -> Result<(), NoDatagramSemanticsError> {
        self.streams
            .get(&stream)
            .map_or(Ok(()), |kept| kept.semantics.available())
    }

    /// Checks whether the stream was already judged without datagram semantics
    /// before the connection ended, and marks undecided streams as declared.
    pub(crate) fn declare(&mut self, stream: StreamId) -> Result<(), NoDatagramSemanticsError> {
        let Some(kept) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        let first = !kept.semantics.has_semantics();
        kept.semantics.declare()?;
        if first {
            self.unclaimed
                .transfer(stream, &mut kept.queue, self.stream_queue);
            self.forget_if_done(stream);
        }
        Ok(())
    }

    pub(crate) fn reader_converted(&mut self, stream: StreamId) {
        if let Some(entry) = self.streams.get_mut(&stream) {
            entry.attached.reader_converted();
            self.forget_if_done(stream);
        }
    }

    pub(crate) fn forget_if_done(&mut self, stream: StreamId) {
        let alloc::collections::btree_map::Entry::Occupied(mut entry) = self.streams.entry(stream)
        else {
            return;
        };
        let record = entry.get_mut();
        // Aborting a request without datagram semantics needs to know
        // that data arrived, but never needs its unrecoverable bytes.
        if !record.attached.can_receive() {
            record.queue = Queue::new();
            if record.semantics.may_have_unclaimed() {
                self.unclaimed.extract(stream, |_, _| {});
            }
        }
        if record.attached.released() {
            entry.remove();
        }
    }

    /// Records that the application released the reader or writer of `stream`,
    /// reclaiming the retained entry once no end or receiver remains.
    pub(crate) fn released(&mut self, stream: StreamId, side: StreamSide) {
        if let Some(kept) = self.streams.get_mut(&stream) {
            kept.attached.release(side);
            self.forget_if_done(stream);
        }
    }

    /// Clears a retained queue on rejection or an explicit drain. Not stable.
    #[doc(hidden)]
    pub fn discard(&mut self, stream: StreamId) {
        if let Some(kept) = self.streams.get_mut(&stream) {
            kept.queue.clear();
            self.forget_if_done(stream);
        }
    }

    /// Whether no per-stream records remain retained outside the tree. Not
    /// stable.
    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty() && self.unclaimed.is_empty()
    }

    /// Drains the next queued datagram retained for `stream`, returning `None`
    /// once its queue is empty.
    pub(crate) fn poll_receive(&mut self, stream: StreamId) -> Poll<Option<Y::ReceivedDatagram>> {
        let Some(kept) = self.streams.get_mut(&stream) else {
            return Poll::Ready(None);
        };
        if let Some(payload) = kept.queue.pop_front() {
            self.forget_if_done(stream);
            return Poll::Ready(Some(payload));
        }
        Poll::Ready(None)
    }
}

impl<Y: DatagramLayer> StreamDatagrams<Y> {
    /// Extracts streams with active receivers, held stream ends, or judged
    /// semantics into [`StreamDatagramsRemains`] just before the connection
    /// tree is taken away, and wakes the tasks that wait for a datagram or
    /// read a stream.
    pub(crate) fn take_remains(&mut self) -> StreamDatagramsRemains<Y> {
        let mut streams = BTreeMap::new();
        for (stream, mut tracked) in core::mem::take(&mut self.streams) {
            tracked.wake_receivers(&mut self.wakes);
            let Ends { reader, writer } = core::mem::take(&mut tracked.ends);
            self.wakes.wake_all(reader);
            // The connection wakes a write that waits for its payload, and
            // the layer one that waits for the stream.
            if let Some(writer) = writer {
                self.wakes.discard(writer);
            }
            let keep_queue = !tracked.semantics.waiting()
                && tracked.attached.can_receive()
                && !tracked.queue.is_empty();
            if !tracked.attached.released() {
                streams.insert(
                    stream,
                    KeptStream {
                        attached: tracked.attached,
                        semantics: tracked.semantics.ended(),
                        queue: if keep_queue {
                            tracked.queue
                        } else {
                            Queue::new()
                        },
                    },
                );
            }
        }
        let mut unclaimed = core::mem::replace(&mut self.unclaimed, Queue::new());
        unclaimed.retain_streams(|id| {
            streams.get(&id).is_some_and(|kept| {
                kept.attached.can_receive() && kept.semantics.may_have_unclaimed()
            })
        });
        StreamDatagramsRemains {
            streams,
            unclaimed: if unclaimed.is_empty() {
                Queue::new()
            } else {
                unclaimed
            },
            stream_queue: self.bounds.stream_queue,
        }
    }
}
