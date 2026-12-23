//! What the connection keeps of the HTTP datagrams of its request streams:
//! for each stream the application took over, the datagrams that came for
//! it, what became of its two sides, and whether the application still
//! holds its reader and writer; and the datagrams for streams that
//! have not reached the application.
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};
use core::task::{Poll, Waker};

use bytes::Buf;
use hatate_connection::{
    driver_declarations::Wakes,
    protocol::{RequestAbort, RequestAbortHandle, StreamSide},
    quic::{DatagramLayer, StreamId},
};
use hatate_wire_datagram::{ReadDatagramError, read_datagram};
use nitori_driver::{driver::ExternalAuthority, id::Numbered};

use crate::{DatagramDriverArgs, NoDatagramSemanticsError, QueueBounds, ownership::Attached};

mod retained;
mod semantics;

/// Whether the server can still hand this identifier to the application.
/// No stream record is allocated for a datagram by itself.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    Unseen,
    Pending,
    Retired,
}

use semantics::Semantics;

/// Authority proof granting external mutable access to [`StreamDatagrams`] and
/// [`StreamDatagramsRemains`].
#[derive(Clone, Copy)]
pub struct DatagramAuthority(());

impl DatagramAuthority {
    pub(crate) const fn grant() -> Self {
        Self(())
    }
}

#[derive(Numbered)]
pub struct StreamDatagramsTag;

/// The HTTP datagrams of the request streams of a connection on the layer
/// `Y`, as the datagram part keeps them on the connection node. Not stable.
///
/// The Quarter Stream ID selects a request. Until a declaration, eligible
/// datagrams share the connection's unclaimed buffer. Opening or accepting
/// a request and taking its datagram handles leave that decision open.
///
/// Declaring support transfers the surviving payloads to the stream queue
/// in arrival order. Its capacity also applies during the transfer. Once
/// the application has stopped reception, later arrivals are discarded.
/// A declaration of no datagram semantics instead aborts the request if
/// a datagram arrived while its receiving direction was open.
///
/// When this endpoint did not send SETTINGS_H3_DATAGRAM with the value 1,
/// every datagram is dropped once read.
pub struct StreamDatagrams<Y: DatagramLayer> {
    /// The request streams the application took over and still holds the
    /// reader or the writer of, or whose queue a receiver may still take.
    streams: BTreeMap<StreamId, TrackedStream<Y::ReceivedDatagram>>,
    /// The last request stream the application took over, if any: a server
    /// accepted it, or a client opened it.
    delivered: Option<StreamId>,
    /// The datagrams of potential or undecided requests, oldest first.
    unclaimed: Queue<Unclaimed<Y::ReceivedDatagram>>,
    /// A request that can still reach the application lost a buffered
    /// datagram. Only track IDs already open in QUIC and clear the mark at
    /// dispatch refusal or application handoff.
    lost_before_accept: BTreeSet<StreamId>,
    bounds: DatagramDriverArgs,
    /// A sender submits a datagram through this layer while it still
    /// holds the connection operation that checked its sending side.
    layer: Y,
    /// The sides of requests to abort once nothing borrows the connection.
    aborts: Vec<(StreamId, StreamSide)>,
    wakes: Wakes,
}

impl<Y: DatagramLayer> Numbered for StreamDatagrams<Y> {
    type Number = <StreamDatagramsTag as Numbered>::Number;
}

impl<Y: DatagramLayer> ExternalAuthority for StreamDatagrams<Y> {
    type Authority = DatagramAuthority;
}

impl<Y: DatagramLayer> Drop for StreamDatagrams<Y> {
    fn drop(&mut self) {
        for tracked in self.streams.values_mut() {
            tracked.wake_receivers(&mut self.wakes);
        }
    }
}

/// What [`StreamDatagrams`] keeps outside the connection tree once the
/// connection ends: queued datagrams for streams that still have active
/// [`DatagramReceiver`](crate::DatagramReceiver) handles or held stream ends,
/// and records of streams judged without datagram semantics.
pub struct StreamDatagramsRemains<Y: DatagramLayer> {
    streams: BTreeMap<StreamId, KeptStream<Y::ReceivedDatagram>>,
    // Still shared until the application declares use. The original
    // request limit applies even if the driver has since been dismantled.
    unclaimed: Queue<Unclaimed<Y::ReceivedDatagram>>,
    stream_queue: QueueBounds,
}

struct KeptStream<D> {
    attached: Attached,
    semantics: Semantics,
    queue: Queue<D>,
}

/// What the connection keeps of one request stream the application took
/// over.
struct TrackedStream<D> {
    attached: Attached,
    semantics: Semantics<RequestAbortHandle>,
    receive: Side,
    send: Side,
    /// The datagrams that came for the stream, in the order they came.
    queue: Queue<D>,
    /// The tasks of the application waiting for a datagram of the stream.
    waiting: Vec<Waker>,
    /// The tasks whose reads and writes of the stream wait, while its sides
    /// are open: an abort wakes them.
    ends: Ends,
}

/// The last task that waited with each end of a request stream.
#[derive(Default)]
struct Ends {
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Ends {
    const fn end_mut(&mut self, side: StreamSide) -> &mut Option<Waker> {
        match side {
            StreamSide::Receive => &mut self.reader,
            StreamSide::Send => &mut self.writer,
        }
    }

    /// The task that waits with `side` is not woken by an abort any more.
    fn let_go(&mut self, side: StreamSide, wakes: &mut Wakes) {
        if let Some(waker) = self.end_mut(side).take() {
            wakes.discard(waker);
        }
    }

    fn let_both_go(&mut self, wakes: &mut Wakes) {
        self.let_go(StreamSide::Receive, wakes);
        self.let_go(StreamSide::Send, wakes);
    }
}

/// What became of one side of a request stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// The application uses it.
    Open,
    /// The application is done with it.
    Closed,
}

/// A datagram for a request the application has not made a decision about.
struct Unclaimed<D> {
    stream: StreamId,
    payload: D,
}

/// Datagrams in the order they came, with the bytes of their payloads.
struct Queue<E> {
    entries: VecDeque<Queued<E>>,
    bytes: usize,
}

struct Queued<E> {
    entry: E,
    /// The bytes of its payload.
    len: usize,
}

impl<E> Queue<E> {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
        }
    }

    fn is_empty(&self) -> bool {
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

    /// Adds `entry` with `len` bytes of payload if it fits within `bounds`,
    /// and drops it otherwise: whether it was added.
    fn push_if_fits(&mut self, bounds: QueueBounds, entry: E, len: usize) -> bool {
        if !self.fits(bounds, len) {
            return false;
        }
        self.bytes += len;
        self.entries.push_back(Queued { entry, len });
        true
    }

    /// Adds `entry` with `len` bytes of payload, dropping the oldest until it
    /// fits within `bounds`; one that does not fit even alone is dropped.
    fn push_dropping_oldest(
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
        while !self.fits(bounds, len) {
            lost(self.pop_front().expect("an empty queue fits this entry"));
        }
        self.bytes += len;
        self.entries.push_back(Queued { entry, len });
    }

    fn pop_front(&mut self) -> Option<E> {
        let Queued { entry, len } = self.entries.pop_front()?;
        self.bytes -= len;
        Some(entry)
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }
}

impl<D> Queue<Unclaimed<D>> {
    /// The same admission rule applies before and after connection end.
    fn transfer(&mut self, stream: StreamId, dest: &mut Queue<D>, bounds: QueueBounds) {
        self.extract(stream, |payload, len| {
            dest.push_if_fits(bounds, payload, len);
        });
    }

    fn retain_streams(&mut self, keep: impl Fn(StreamId) -> bool) {
        self.entries.retain(|entry| {
            if keep(entry.entry.stream) {
                return true;
            }
            self.bytes -= entry.len;
            false
        });
    }

    /// Walk the original entries once and preserve the order of all others.
    fn extract(&mut self, stream: StreamId, mut take: impl FnMut(D, usize)) {
        for _ in 0..self.entries.len() {
            let entry = self
                .entries
                .pop_front()
                .expect("one of the original entries");
            if entry.entry.stream == stream {
                self.bytes -= entry.len;
                take(entry.entry.payload, entry.len);
            } else {
                self.entries.push_back(entry);
            }
        }
    }
}

impl<D> TrackedStream<D> {
    fn new(received: bool) -> Self {
        Self {
            attached: Attached::default(),
            semantics: Semantics::Undecided {
                received,
                notification: None,
            },
            receive: Side::Open,
            send: Side::Open,
            queue: Queue::new(),
            waiting: Vec::new(),
            ends: Ends::default(),
        }
    }

    const fn side_mut(&mut self, side: StreamSide) -> &mut Side {
        match side {
            StreamSide::Receive => &mut self.receive,
            StreamSide::Send => &mut self.send,
        }
    }

    fn close(&mut self, side: StreamSide, wakes: &mut Wakes) {
        *self.side_mut(side) = Side::Closed;
        self.ends.let_go(side, wakes);
        if side == StreamSide::Receive {
            // An application negotiation can still be resolved by a
            // datagram handle after the HTTP reader goes away. Closing
            // a protocol handshake instead discards its unreleased data.
            if self.semantics.waits_for_protocol() {
                self.queue.clear();
            }
            self.wake_receivers(wakes);
        }
    }

    /// Aborts the stream, for a datagram without semantics: the datagrams
    /// that came are dropped, and the connection aborts the sides that are
    /// open, noted in `aborts`, once nothing borrows it. The reader and the writer
    /// that hold them find why in the record of the request.
    fn abort(
        &mut self,
        stream: StreamId,
        aborts: &mut Vec<(StreamId, StreamSide)>,
        wakes: &mut Wakes,
    ) {
        self.queue.clear();
        let Semantics::Without(signal) = &self.semantics else {
            unreachable!("only a request without semantics can receive this abort")
        };
        for (side, state) in [
            (StreamSide::Receive, &mut self.receive),
            (StreamSide::Send, &mut self.send),
        ] {
            if *state == Side::Open {
                *state = Side::Closed;
                signal.abort(side, RequestAbort::DatagramWithoutSemantics);
                aborts.push((stream, side));
                wakes.note_later();
                if let Some(waker) = self.ends.end_mut(side).take() {
                    wakes.wake(waker);
                }
            }
        }
        self.wake_receivers(wakes);
    }

    fn wake_receivers(&mut self, wakes: &mut Wakes) {
        wakes.wake_all(self.waiting.drain(..));
    }
}

impl<Y: DatagramLayer> StreamDatagrams<Y> {
    pub(crate) fn is_exclusive(&self, stream: StreamId, side: StreamSide) -> bool {
        self.streams
            .get(&stream)
            .is_some_and(|entry| entry.attached.is_exclusive(side))
    }

    pub(crate) fn attached(&mut self, stream: StreamId) -> Option<&mut Attached> {
        self.streams
            .get_mut(&stream)
            .map(|tracked| &mut tracked.attached)
    }

    /// Nothing kept yet, with the bounds and the setting of `bounds` and the
    /// cloned `layer`.
    pub(crate) const fn new(bounds: DatagramDriverArgs, layer: Y, wakes: Wakes) -> Self {
        Self {
            streams: BTreeMap::new(),
            delivered: None,
            unclaimed: Queue::new(),
            lost_before_accept: BTreeSet::new(),
            bounds,
            layer,
            aborts: Vec::new(),
            wakes,
        }
    }

    /// The cloned QUIC layer held by this component.
    pub(crate) const fn layer(&self) -> &Y {
        &self.layer
    }

    /// A datagram the peer sent, whole: kept for its stream, or dropped.
    /// The server distinguishes requests not yet classified from streams
    /// already known to carry something else.
    ///
    /// # Errors
    ///
    /// [`ReadDatagramError`]: the datagram is too short for its Quarter
    /// Stream ID, or the Quarter Stream ID exceeds 2^60 − 1, which is a
    /// connection error of type H3_DATAGRAM_ERROR ([RFC 9297 §2.1]).
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    pub(crate) fn received(
        &mut self,
        datagram: Y::ReceivedDatagram,
        admit: impl Fn(StreamId) -> Admission,
        reading_ended: impl Fn(StreamId) -> bool,
    ) -> Result<(), ReadDatagramError> {
        let datagram = read_datagram(datagram)?;
        if !self.bounds.sent_h3_datagram {
            // The peer may not send any ([RFC 9297 §2.1.1]).
            //
            // [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
            return Ok(());
        }
        let stream = StreamId::new(datagram.quarter_stream_id().get().stream_id());
        let payload = datagram.into_payload();
        let len = payload.remaining();
        if let Some(tracked) = self.streams.get_mut(&stream) {
            // [RFC 9297 §2.1]: a datagram that comes once the receiving side
            // is closed is dropped, silently. This comes first: a request
            // judged without semantics ([RFC 9297 §2]) is aborted only for
            // a datagram that comes while the side is open, as one that is
            // not judged yet keeps only those.
            //
            // [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
            // [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
            if tracked.receive == Side::Open && reading_ended(stream) {
                // The application read the stream to its end itself.
                tracked.close(StreamSide::Receive, &mut self.wakes);
            }
            if tracked.receive != Side::Open {
                return Ok(());
            }
            match &mut tracked.semantics {
                Semantics::Undecided { received, .. } => {
                    *received = true;
                    if !tracked.attached.can_receive() {
                        return Ok(());
                    }
                }
                Semantics::Without(_) => {
                    tracked.abort(stream, &mut self.aborts, &mut self.wakes);
                    return Ok(());
                }
                Semantics::Declared { .. } => {
                    if tracked.attached.can_receive()
                        && tracked
                            .queue
                            .push_if_fits(self.bounds.stream_queue, payload, len)
                        && !tracked.semantics.waiting()
                    {
                        tracked.wake_receivers(&mut self.wakes);
                    }
                    return Ok(());
                }
            }
        } else {
            match admit(stream) {
                Admission::Retired => return Ok(()),
                Admission::Unseen if self.delivered.is_some_and(|id| stream <= id) => return Ok(()),
                Admission::Unseen | Admission::Pending => {}
            }
        }
        self.unclaimed.push_dropping_oldest(
            self.bounds.unclaimed,
            Unclaimed { stream, payload },
            len,
            |lost| {
                if !self.streams.contains_key(&lost.stream)
                    && admit(lost.stream) == Admission::Pending
                {
                    self.lost_before_accept.insert(lost.stream);
                }
            },
        );
        Ok(())
    }

    /// The sides of requests to abort, noted since this was asked last.
    pub(crate) fn take_aborts(&mut self) -> Vec<(StreamId, StreamSide)> {
        core::mem::take(&mut self.aborts)
    }

    pub(crate) fn release_unclaimed(&mut self, stream: StreamId) {
        self.lost_before_accept.remove(&stream);
        self.unclaimed.extract(stream, |_, _| {});
    }

    /// Taking the HTTP stream over only makes handles available.
    pub(crate) fn delivered(&mut self, stream: StreamId) {
        self.delivered = self.delivered.max(Some(stream));
        let received = self.lost_before_accept.remove(&stream)
            || self
                .unclaimed
                .entries
                .iter()
                .any(|queued| queued.entry.stream == stream);
        self.streams.insert(stream, TrackedStream::new(received));
    }

    /// `side` of the request stream `stream` closed: the receiving side
    /// takes no more datagrams. An application can still resolve its own
    /// deferred queue.
    pub(crate) fn side_closed(&mut self, stream: StreamId, side: StreamSide) {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return;
        };
        tracked.close(side, &mut self.wakes);
    }

    /// The application no longer holds the reader or the writer of the
    /// request stream `stream`, as `side` names it: its side is closed, if
    /// it was not, and once neither is held, the stream is forgotten when
    /// no receiver has its queue to take.
    pub(crate) fn released(&mut self, stream: StreamId, side: StreamSide) {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return;
        };
        tracked.attached.release(side);
        tracked.close(side, &mut self.wakes);
        self.forget_if_done(stream);
    }

    /// Transfer the pending datagrams only after a positive declaration.
    pub(crate) fn declare(&mut self, stream: StreamId) -> Result<(), NoDatagramSemanticsError> {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        let first = !tracked.semantics.has_semantics();
        tracked.semantics.declare()?;
        if first {
            tracked.ends.let_both_go(&mut self.wakes);
            self.unclaimed
                .transfer(stream, &mut tracked.queue, self.bounds.stream_queue);
            if !tracked.queue.is_empty() {
                tracked.wake_receivers(&mut self.wakes);
            }
            self.forget_if_done(stream);
        }
        Ok(())
    }

    /// The next datagram of the request stream `stream` for a receiver of
    /// the application, in the order they came: `None` once the receiving
    /// side is closed and the queue empty; or `Pending`, and `waker` is
    /// woken when that changes.
    pub(crate) fn poll_receive(
        &mut self,
        stream: StreamId,
        waker: &Waker,
    ) -> Poll<Option<Y::ReceivedDatagram>> {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return Poll::Ready(None);
        };
        if !tracked.semantics.waiting()
            && let Some(payload) = tracked.queue.pop_front()
        {
            self.forget_if_done(stream);
            return Poll::Ready(Some(payload));
        }
        // A stopped queue can still have data awaiting authorization.
        // It becomes empty on rejection, or consumable on acceptance.
        if (tracked.receive != Side::Open && tracked.queue.is_empty())
            || matches!(tracked.semantics, Semantics::Without(_))
        {
            return Poll::Ready(None);
        }
        if !tracked
            .waiting
            .iter()
            .any(|waiting| waiting.will_wake(waker))
        {
            tracked.waiting.push(waker.clone());
        }
        Poll::Pending
    }

    /// A read or a write of the application waits on the `side` of the
    /// request stream `stream`: `waker` is woken when the side is aborted.
    /// Returns whether it is kept, which it is not when nothing can abort the
    /// side any more.
    pub(crate) fn end_waits(&mut self, stream: StreamId, side: StreamSide, waker: &Waker) -> bool {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return false;
        };
        // A request with datagram semantics is not aborted.
        if *tracked.side_mut(side) != Side::Open || tracked.semantics.has_semantics() {
            return false;
        }
        match tracked.ends.end_mut(side) {
            Some(kept) => self.wakes.replace(kept, waker),
            kept => *kept = Some(waker.clone()),
        }
        true
    }

    /// The read or write that waited on the `side` of `stream` is over.
    pub(crate) fn end_waits_no_more(&mut self, stream: StreamId, side: StreamSide) {
        if let Some(tracked) = self.streams.get_mut(&stream) {
            tracked.ends.let_go(side, &mut self.wakes);
        }
    }

    /// Whether the sending side of the request stream `stream` is open: the
    /// application may send datagrams for it ([RFC 9297 §2.1]).
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    pub(crate) fn send_side_open(&self, stream: StreamId) -> bool {
        self.streams.get(&stream).is_some_and(|tracked| {
            tracked.send == Side::Open && !matches!(tracked.semantics, Semantics::Without(_))
        })
    }

    /// Discards the queue and closes both datagram directions when the
    /// owning protocol rejects a request. Not stable.
    #[doc(hidden)]
    pub fn discard(&mut self, stream: StreamId) {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return;
        };
        tracked.queue.clear();
        self.end(stream);
    }

    /// Stop both directions. Datagrams already released for delivery can
    /// still be drained by receivers that outlive the session.
    pub(crate) fn end(&mut self, stream: StreamId) {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return;
        };
        tracked.send = Side::Closed;
        tracked.close(StreamSide::Receive, &mut self.wakes);
        self.forget_if_done(stream);
    }

    /// Checks that the request can have datagram semantics. A protocol
    /// may check this without acquiring a handle or changing any queue.
    #[doc(hidden)]
    pub fn check_declaration(&self, stream: StreamId) -> Result<(), crate::TakeDatagramsError> {
        if let Some(tracked) = self.streams.get(&stream) {
            tracked.semantics.available()?;
            if matches!(
                tracked.semantics,
                Semantics::Declared {
                    delivery: semantics::Delivery::Rejected
                }
            ) {
                return Err(crate::DatagramsRejectedError.into());
            }
        }
        Ok(())
    }

    /// Whether this endpoint sends SETTINGS_H3_DATAGRAM with the value 1.
    #[doc(hidden)]
    pub const fn sent_h3_datagram(&self) -> bool {
        self.bounds.sent_h3_datagram
    }

    /// Moves the wakers this is done with into `wakes`.
    pub(crate) fn give_wakes(&mut self, wakes: &mut Wakes) {
        wakes.collect(&mut self.wakes);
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
            let mut record = entry.remove();
            record.ends.let_both_go(&mut self.wakes);
            for waker in record.waiting {
                self.wakes.discard(waker);
            }
        }
    }

    /// How many datagrams wait in the queue of the stream `stream`, and how
    /// many bytes; `None` when the stream is not kept.
    #[cfg(test)]
    pub(crate) fn queued(&self, stream: StreamId) -> Option<(usize, usize)> {
        self.streams
            .get(&stream)
            .map(|tracked| (tracked.queue.entries.len(), tracked.queue.bytes))
    }

    /// How many potential requests have already lost a datagram.
    #[cfg(test)]
    pub(crate) fn lost_count(&self) -> usize {
        self.lost_before_accept.len()
    }

    /// The streams of the unclaimed datagrams, oldest first, and their bytes.
    #[cfg(test)]
    pub(crate) fn unclaimed(&self) -> (Vec<StreamId>, usize) {
        (
            self.unclaimed
                .entries
                .iter()
                .map(|queued| queued.entry.stream)
                .collect(),
            self.unclaimed.bytes,
        )
    }

    /// The payloads that wait in the queue of `stream`, in order.
    #[cfg(test)]
    pub(crate) fn payloads(&self, stream: StreamId) -> Vec<Vec<u8>>
    where
        Y::ReceivedDatagram: Clone,
    {
        self.streams.get(&stream).map_or_else(Vec::new, |tracked| {
            tracked
                .queue
                .entries
                .iter()
                .map(|queued| {
                    let mut payload = queued.entry.clone();
                    let mut bytes = alloc::vec![0; payload.remaining()];
                    payload.copy_to_slice(&mut bytes);
                    bytes
                })
                .collect()
        })
    }
}

#[cfg(test)]
mod tests;
