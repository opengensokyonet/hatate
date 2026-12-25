//! The state of the HTTP datagrams of the request streams of a connection, as
//! synchronous operations: which datagrams wait and where, who answers for a
//! request that has no use for them, and which directions still take them.
//!
//! What must happen while nothing borrows the connection is left in
//! [`Effects`].
use alloc::{collections::BTreeMap, vec::Vec};
use core::task::{Poll, Waker};

use bytes::Bytes;
use hatate_connection::{
    driver_declarations::Wakes,
    protocol::{RequestAbortHandle, StreamSide},
    quic::StreamId,
};
use iku_semantics::status::{StatusClass, StatusCode};
use nitori_io::Value;

use crate::{NoDatagramSemanticsError, QueueBounds};

mod queue;
mod state;
mod waiters;

use queue::{Queue, Unclaimed};
use state::{Head, Opened, Place, Side, State, StoredStream};
use waiters::WaiterKey;

/// The datagrams that came for the request streams of one connection, each
/// with the metadata `M` of the layer.
///
/// It is used while the connection lives, and the part of it that
/// [`end`](Self::end) gives after that. Peers make it grow only within bounds:
/// the datagrams within those of the queues, and one record for each request
/// stream that the application was given.
pub(crate) struct DatagramStore<M> {
    streams: BTreeMap<StreamId, StoredStream<M>>,
    /// The datagrams of the requests that do not have a queue of their own,
    /// also of those the application has not been given, oldest first.
    unclaimed: Queue<Unclaimed<M>>,
    bounds: StoreBounds,
    /// The connection ended: no datagram comes, and nothing waits for one.
    ended: bool,
}

/// How much waits at most.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoreBounds {
    /// In the queue of each stream. A datagram that does not fit is dropped.
    pub(crate) stream_queue: QueueBounds,
    /// In what the requests of the connection share. The oldest are dropped for
    /// one that does not fit.
    pub(crate) unclaimed: QueueBounds,
}

/// What the operations leave to do once nothing borrows the connection.
pub(crate) struct Effects {
    /// The directions of requests to abort. The reason is already left for
    /// their ends.
    pub(crate) aborts: Vec<(StreamId, StreamSide)>,
    /// The tasks to wake, and the wakers to drop.
    pub(crate) wakes: Wakes,
}

/// The head of a request, as far as datagrams depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestHead {
    /// It has no `:protocol`, CONNECT included: the request has no datagram
    /// semantics.
    WithoutProtocol,
    /// An extended CONNECT.
    ExtendedConnect {
        /// Whether its protocol is listed as one that uses datagrams.
        listed: bool,
    },
}

/// What became of the wish to have a request without datagram semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForbidOutcome {
    /// It has none, now or since earlier.
    Forbidden,
    /// Datagrams were already used, or stopped.
    AlreadyOpen,
    /// The connection no longer answers for the request.
    AlreadyAppManaged,
    /// The connection ended before.
    ConnectionEnded,
}

/// Empty, and for a connection that ended.
impl<M> Default for DatagramStore<M> {
    fn default() -> Self {
        Self {
            streams: BTreeMap::new(),
            unclaimed: Queue::new(),
            bounds: StoreBounds::default(),
            ended: true,
        }
    }
}

/// What the application does, or a protocol on the request. A stream without a
/// record is one that nothing holds, or whose connection could not be kept: it
/// has no datagrams, and takes none.
impl<M> DatagramStore<M> {
    /// Nothing yet, for a connection that lives.
    pub(crate) fn new(bounds: StoreBounds) -> Self {
        Self {
            bounds,
            ended: false,
            ..Self::default()
        }
    }

    /// Whether `stream` may have datagram semantics.
    pub(crate) fn check_semantics(&self, stream: StreamId) -> Result<(), NoDatagramSemanticsError> {
        self.streams
            .get(&stream)
            .map_or(Ok(()), StoredStream::check_semantics)
    }

    /// Whether datagrams of `stream` were used or stopped: no protocol can
    /// take them over any more.
    pub(crate) fn is_open(&self, stream: StreamId) -> bool {
        self.streams
            .get(&stream)
            .is_some_and(|stored| matches!(stored.state, State::Open { .. }))
    }

    /// Whether datagrams may be sent on `stream` ([RFC 9297 §2.1]).
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    pub(crate) fn send_side_open(&self, stream: StreamId) -> bool {
        self.streams
            .get(&stream)
            .is_some_and(|stored| stored.send == Side::Open && stored.check_semantics().is_ok())
    }

    /// How many datagrams of `stream` were dropped before the application was
    /// given it.
    pub(crate) fn lost_before_accept(&self, stream: StreamId) -> u64 {
        self.streams
            .get(&stream)
            .map_or(0, |stored| stored.lost_before_accept)
    }

    /// Whether nothing is kept.
    pub(crate) fn is_empty(&self) -> bool {
        self.streams.is_empty() && self.unclaimed.is_empty()
    }

    /// Has the datagrams of `stream` wait in a queue of its own, without a use
    /// of them.
    pub(crate) fn move_to_stream_queue(
        &mut self,
        stream: StreamId,
    ) -> Result<(), NoDatagramSemanticsError> {
        let Some(stored) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        if let State::Fallback { place, .. } | State::SelfManaged { place } = &mut stored.state
            && matches!(place, Place::Connection)
        {
            *place = Place::Stream(self.unclaimed.claim(stream, self.bounds.stream_queue));
        }
        stored.check_semantics()
    }

    /// The application answers for the datagrams of `stream` from now on.
    pub(crate) fn disable_fallback(
        &mut self,
        stream: StreamId,
    ) -> Result<(), NoDatagramSemanticsError> {
        let Some(stored) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        stored.leave_fallback();
        stored.check_semantics()
    }

    /// `stream` has no datagram semantics: one that came, or that comes later,
    /// aborts the request.
    pub(crate) fn forbid(&mut self, stream: StreamId, effects: &mut Effects) -> ForbidOutcome {
        let state = self.streams.get(&stream).map(|stored| &stored.state);
        match state {
            Some(State::Forbidden { .. }) => ForbidOutcome::Forbidden,
            _ if self.ended => ForbidOutcome::ConnectionEnded,
            None => ForbidOutcome::Forbidden,
            Some(State::SelfManaged { .. }) => ForbidOutcome::AlreadyAppManaged,
            Some(State::Open { .. }) => ForbidOutcome::AlreadyOpen,
            Some(State::Fallback { .. }) => {
                self.forbid_fallback(stream, effects);
                ForbidOutcome::Forbidden
            }
        }
    }

    /// Notes a use of the datagrams of `stream`.
    pub(crate) fn open(&mut self, stream: StreamId) -> Result<(), NoDatagramSemanticsError> {
        self.opened(stream).map(|_| ())
    }

    /// Ends datagrams in both directions of `stream`, and drops those that
    /// wait if `drain`. The stream itself goes on.
    pub(crate) fn close(
        &mut self,
        stream: StreamId,
        drain: bool,
        effects: &mut Effects,
    ) -> Result<(), NoDatagramSemanticsError> {
        self.stop_receiving(stream, drain, effects)?;
        if let Some(stored) = self.streams.get_mut(&stream) {
            stored.send.stop();
        }
        Ok(())
    }

    /// Takes no more datagrams of `stream`, and drops those that wait if
    /// `drain`.
    pub(crate) fn stop_receiving(
        &mut self,
        stream: StreamId,
        drain: bool,
        effects: &mut Effects,
    ) -> Result<(), NoDatagramSemanticsError> {
        if let Some(opened) = self.opened(stream)? {
            opened.receive.stop();
            if drain {
                opened.queue.clear();
            }
            opened.waiting.wake_all(&mut effects.wakes);
        }
        Ok(())
    }

    /// The next datagram of `stream` for the receiver that keeps `waiter`, or
    /// `None` when none is left and none can come. Otherwise `waker` is woken
    /// when that may have changed.
    ///
    /// A protocol whose handshake is not complete passes `false` as
    /// `deliver`: the datagrams that wait are then not given, unless the
    /// connection ended.
    pub(crate) fn poll_receive(
        &mut self,
        stream: StreamId,
        waiter: &mut Option<WaiterKey>,
        waker: &Waker,
        deliver: bool,
        effects: &mut Effects,
    ) -> Poll<Result<Option<Value<Bytes, M>>, NoDatagramSemanticsError>> {
        let deliver = deliver || self.ended;
        let Some(opened) = self.opened(stream)? else {
            return Poll::Ready(Ok(None));
        };
        let next = if deliver {
            opened.queue.pop_front()
        } else {
            None
        };
        if next.is_none() && (*opened.receive == Side::Open || !opened.queue.is_empty()) {
            opened.waiting.register(waiter, waker, &mut effects.wakes);
            return Poll::Pending;
        }
        if let Some(key) = waiter.take() {
            opened.waiting.withdraw(key, &mut effects.wakes);
        }
        Poll::Ready(Ok(next))
    }

    /// The receiver that kept `waiter` no longer waits for a datagram of
    /// `stream`.
    pub(crate) fn withdraw(&mut self, stream: StreamId, waiter: WaiterKey, effects: &mut Effects) {
        if let Some(stored) = self.streams.get_mut(&stream)
            && let State::Open { waiting, .. } = &mut stored.state
        {
            waiting.withdraw(waiter, &mut effects.wakes);
        }
    }

    /// Wakes the receivers of `stream`, for a protocol that delivers its
    /// datagrams from now on.
    pub(crate) fn wake_receivers(&mut self, stream: StreamId, effects: &mut Effects) {
        if let Some(stored) = self.streams.get_mut(&stream) {
            stored.wake_receivers(effects);
        }
    }

    /// The last that could receive datagrams of `stream`, or send them, as
    /// `side` names it, is gone.
    pub(crate) fn let_go(&mut self, stream: StreamId, side: StreamSide, effects: &mut Effects) {
        let Some(stored) = self.streams.get_mut(&stream) else {
            return;
        };
        match side {
            StreamSide::Receive => {
                stored.holds_receive = false;
                stored.drop_datagrams(stream, &mut self.unclaimed);
            }
            StreamSide::Send => stored.holds_send = false,
        }
        self.forget_if_done(stream, effects);
    }

    fn opened(
        &mut self,
        stream: StreamId,
    ) -> Result<Option<Opened<'_, M>>, NoDatagramSemanticsError> {
        self.streams
            .get_mut(&stream)
            .map(|stored| stored.open(stream, &mut self.unclaimed, self.bounds.stream_queue))
            .transpose()
    }
}

/// What the connection tells of the request streams.
impl<M> DatagramStore<M> {
    /// The application is given `stream`, `lost` datagrams of which were
    /// dropped before. `abort` is for its ends.
    pub(crate) fn deliver(&mut self, stream: StreamId, lost: u64, abort: RequestAbortHandle) {
        let received = lost > 0 || self.unclaimed.has(stream);
        self.streams
            .insert(stream, StoredStream::new(received, lost, abort));
    }

    /// Drops the datagrams of `stream`, which the application will not be
    /// given.
    pub(crate) fn refuse(&mut self, stream: StreamId) {
        self.unclaimed.discard(stream);
    }

    /// A datagram came for `stream`, whose Quarter Stream ID is taken off.
    ///
    /// `reading_ended` tells whether the stream was read to its end, which
    /// closes the receiving direction; `admit`, whether a stream without a
    /// record may still reach the application. `lost` is told the stream of
    /// each datagram that is dropped to make room, or for its size, while the
    /// stream has no record.
    pub(crate) fn receive(
        &mut self,
        stream: StreamId,
        item: Value<Bytes, M>,
        reading_ended: impl FnOnce() -> bool,
        admit: impl FnOnce() -> bool,
        mut lost: impl FnMut(StreamId),
        effects: &mut Effects,
    ) {
        let len = item.value.len();
        if let Some(stored) = self.streams.get_mut(&stream) {
            // A datagram that comes once the receiving direction is closed is
            // dropped, silently ([RFC 9297 §2.1]). This comes first: only one
            // that comes before aborts a request without semantics.
            //
            // [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
            if stored.receive != Side::Open {
                return;
            }
            if reading_ended() {
                self.side_closed(stream, StreamSide::Receive, effects);
                return;
            }
            let bounds = self.bounds.stream_queue;
            let place = match &mut stored.state {
                State::Forbidden { .. } => {
                    stored.abort(stream, effects);
                    self.forget_if_done(stream, effects);
                    return;
                }
                State::Open { queue, waiting } => {
                    if stored.holds_receive && queue.push_if_fits(bounds, item, len) {
                        waiting.wake_all(&mut effects.wakes);
                    }
                    return;
                }
                State::Fallback {
                    place, received, ..
                } => {
                    *received = true;
                    place
                }
                State::SelfManaged { place } => place,
            };
            if !stored.holds_receive {
                return;
            }
            if let Place::Stream(queue) = place {
                queue.push_if_fits(bounds, item, len);
                return;
            }
        } else if !admit() {
            return;
        }
        self.unclaimed.push_dropping_oldest(
            self.bounds.unclaimed,
            Unclaimed { stream, item },
            len,
            |dropped| {
                if !self.streams.contains_key(&dropped.stream) {
                    lost(dropped.stream);
                }
            },
        );
    }

    /// The head of the request on `stream` is known. A later head takes the
    /// place of an earlier one, unless that one decided already.
    pub(crate) fn head_settled(
        &mut self,
        stream: StreamId,
        head: RequestHead,
        effects: &mut Effects,
    ) {
        let Some(stored) = self.streams.get_mut(&stream) else {
            return;
        };
        let State::Fallback {
            place, head: known, ..
        } = &mut stored.state
        else {
            return;
        };
        match head {
            RequestHead::WithoutProtocol => self.forbid_fallback(stream, effects),
            RequestHead::ExtendedConnect { listed: true } => stored.leave_fallback(),
            RequestHead::ExtendedConnect { listed: false } => {
                let refused = matches!(
                    known,
                    Head::Pending {
                        non_2xx_final_response: true
                    }
                );
                *known = Head::Unlisted;
                if refused && matches!(place, Place::Connection) {
                    self.forbid_fallback(stream, effects);
                }
            }
        }
    }

    /// The head of the request on `stream` will not be known: the application
    /// took the stream that carries it.
    pub(crate) fn head_given_up(&mut self, stream: StreamId) {
        if let Some(stored) = self.streams.get_mut(&stream)
            && let State::Fallback {
                head: Head::Pending { .. },
                ..
            } = stored.state
        {
            stored.leave_fallback();
        }
    }

    /// The final response on `stream` has `status`. One that is not successful
    /// refuses a request that nothing was done about: it has no datagram
    /// semantics.
    pub(crate) fn final_response(
        &mut self,
        stream: StreamId,
        status: StatusCode,
        effects: &mut Effects,
    ) {
        let refused = status.class() != StatusClass::Successful;
        let Some(stored) = self.streams.get_mut(&stream) else {
            return;
        };
        let State::Fallback { place, head, .. } = &mut stored.state else {
            return;
        };
        match head {
            Head::Pending {
                non_2xx_final_response,
            } => *non_2xx_final_response = refused,
            Head::Unlisted => {
                if refused && matches!(place, Place::Connection) {
                    self.forbid_fallback(stream, effects);
                }
            }
        }
    }

    /// The direction `side` of `stream` closed.
    pub(crate) fn side_closed(
        &mut self,
        stream: StreamId,
        side: StreamSide,
        effects: &mut Effects,
    ) {
        if let Some(stored) = self.streams.get_mut(&stream) {
            stored.close(side, effects);
            self.forget_if_done(stream, effects);
        }
    }

    /// Wakes every receiver, as the connection goes away.
    pub(crate) fn wake_all_receivers(&mut self, effects: &mut Effects) {
        for stored in self.streams.values_mut() {
            stored.wake_receivers(effects);
        }
    }

    /// The connection ends: takes out what the application can still ask for,
    /// and wakes every receiver.
    pub(crate) fn end(&mut self, effects: &mut Effects) -> Self {
        self.wake_all_receivers(effects);
        let mut kept = core::mem::take(self);
        kept.ended = true;
        kept.streams.retain(|_, stored| {
            stored.receive = Side::Closed;
            stored.send = Side::Closed;
            !stored.is_done()
        });
        kept.unclaimed.retain_streams(|stream| {
            kept.streams
                .get(&stream)
                .is_some_and(|stored| stored.holds_receive && stored.waits_unclaimed())
        });
        kept
    }

    fn forbid_fallback(&mut self, stream: StreamId, effects: &mut Effects) {
        if let Some(stored) = self.streams.get_mut(&stream) {
            stored.forbid(stream, &mut self.unclaimed, effects);
            self.forget_if_done(stream, effects);
        }
    }

    fn forget_if_done(&mut self, stream: StreamId, effects: &mut Effects) {
        if self.streams.get(&stream).is_some_and(StoredStream::is_done)
            && let Some(StoredStream {
                state: State::Open { mut waiting, .. },
                ..
            }) = self.streams.remove(&stream)
        {
            waiting.discard_all(&mut effects.wakes);
        }
    }
}

#[cfg(test)]
mod tests;
