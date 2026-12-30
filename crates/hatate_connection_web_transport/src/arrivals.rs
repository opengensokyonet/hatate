//! The connection separates streams awaiting a declaration from streams
//! already identified with its single active WebTransport session.
use alloc::collections::{BTreeMap, VecDeque};
use core::task::{Poll, Waker};

use hatate_connection::{
    driver_declarations::Wakes,
    protocol::{
        StreamSide,
        streams::{Receive, StreamExtension},
    },
    quic::{
        BidirectionalStream, Metadata, QuicLayer, ResetStream, ResetStreamAt, ResetStreamAtLayer,
        StopSending, StreamId, StreamIdentity, WtLayer,
    },
};
use hatate_wire::{
    error_code::ErrorCode,
    settings::set::{SettingList, Settings},
    stream::class::{
        ClientInitiatedBidirectional, ClientInitiatedUnidirectional, ServerInitiatedBidirectional,
        ServerInitiatedUnidirectional,
    },
};
use hatate_wire_web_transport::{
    BiStream, StreamParts, UniStream, WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE, WtEnabled,
};
use sakuya_var_int::VarInt;

use crate::{Part, SessionState, streams::StreamResets};

#[cfg(test)]
mod tests;
mod waiters;
pub(crate) use waiters::{Registration, Ticket, Waiters};

/// What the stream classifier hands to the WebTransport part.
#[doc(hidden)]
pub enum Arrived<Y: QuicLayer> {
    Bi(Bi<Y>),
    Uni(Uni<Y>),
}

impl<Y: ResetStreamAtLayer> StreamExtension<Y> for Part {
    type Item = Arrived<Y>;
    fn server_bidirectional<L: SettingList>(server: &Settings<L>) -> bool {
        server.find::<WtEnabled>().is_some_and(|s| s.enabled())
    }
    fn interrupted_bidirectional(mut send: Y::SendStream) {
        reset_reply(&mut send, ErrorCode::H3_STREAM_CREATION_ERROR);
    }
}

// An unclaimed stream has no negotiated reset mode. The reply carries no
// header or data, so a plain reset is safe if the transport refuses RESET_STREAM_AT.
fn reset_reply(send: &mut (impl ResetStream + ResetStreamAt), code: ErrorCode) {
    if send.reset_stream_at(code, VarInt::ZERO).is_err() {
        send.reset(code);
    }
}

macro_rules! bi {
    ($c:ident) => {
        impl<Y: ResetStreamAtLayer, L> Receive<Y, $c, L> for Part {
            fn receive(
                stream: BiStream<Y::ReceiveStream, Metadata<Y>>,
                send: Y::SendStream,
            ) -> Self::Item {
                Arrived::Bi(BidirectionalStream {
                    receive: stream.into_parts(),
                    send,
                })
            }
        }
    };
}

macro_rules! uni {
    ($c:ident) => {
        impl<Y: ResetStreamAtLayer, L> Receive<Y, $c, L> for Part {
            fn receive(stream: UniStream<Y::ReceiveStream, Metadata<Y>>, _: ()) -> Self::Item {
                Arrived::Uni(stream.into_parts())
            }
        }
    };
}
bi!(ClientInitiatedBidirectional);
bi!(ServerInitiatedBidirectional);
uni!(ClientInitiatedUnidirectional);
uni!(ServerInitiatedUnidirectional);

impl<Y: ResetStreamAtLayer> Arrived<Y> {
    pub fn session(&self) -> StreamId {
        StreamId::new(match self {
            Self::Uni(s) => s.header.session.value.get().get(),
            Self::Bi(s) => s.receive.header.session.value.get().get(),
        })
    }
    pub fn id(&self) -> StreamId {
        match self {
            Self::Uni(s) => s.io.stream_id(),
            Self::Bi(s) => s.receive.io.stream_id(),
        }
    }
    pub fn is_client_initiated(&self) -> bool {
        self.id().get().get() & 1 == 0
    }
    pub fn reject(self, code: ErrorCode) {
        self.reject_with(code, StreamResets::Reliable);
    }
    pub(crate) fn reject_with(self, code: ErrorCode, resets: StreamResets) {
        match self {
            Self::Uni(mut s) => s.io.stop_sending(code),
            Self::Bi(mut stream) => {
                stream.receive.io.stop_sending(code);
                match resets {
                    StreamResets::Reliable => reset_reply(&mut stream.send, code),
                    StreamResets::Plain => stream.send.reset(code),
                }
            }
        }
    }
}

/// How many streams a queue keeps room for once the application took all of
/// them.
const KEPT_ROOM: usize = 8;

/// Incoming streams of one direction, in classification order.
pub(crate) struct IncomingQueue<Q> {
    queue: VecDeque<Q>,
    pub(crate) tasks: Waiters,
}

impl<Q> IncomingQueue<Q> {
    fn new(wakes: Wakes) -> Self {
        Self {
            queue: VecDeque::new(),
            tasks: Waiters::new(wakes),
        }
    }
    pub(crate) fn accept(
        &mut self,
        deliver: bool,
        key: &mut Registration<'_>,
        w: &Waker,
    ) -> Poll<Q> {
        if deliver && let Some(item) = self.queue.pop_front() {
            if self.queue.is_empty() {
                self.queue.shrink_to(KEPT_ROOM);
            }
            self.tasks.forget(key.take());
            return Poll::Ready(item);
        }
        self.tasks.wait(key, w);
        Poll::Pending
    }
    fn give(&mut self, item: Q) {
        self.queue.push_back(item);
        self.tasks.wake();
    }
}
// Only the initiating direction has a header. A bidirectional arrival
// also carries the untouched reply direction.
pub(crate) type Uni<Y> = StreamParts<<Y as QuicLayer>::ReceiveStream, Metadata<Y>>;
pub(crate) type Bi<Y> = BidirectionalStream<Uni<Y>, <Y as QuicLayer>::SendStream>;

/// Which sides of a request stream did not close yet.
#[derive(Clone, Copy, Debug)]
pub(crate) struct OpenSides {
    receive: bool,
    send: bool,
}

impl OpenSides {
    const BOTH: Self = Self {
        receive: true,
        send: true,
    };

    pub(crate) const fn both(self) -> bool {
        self.receive && self.send
    }

    /// `side` closes. Whether it was open.
    pub(crate) const fn close(&mut self, side: StreamSide) -> bool {
        let open = match side {
            StreamSide::Receive => &mut self.receive,
            StreamSide::Send => &mut self.send,
        };
        core::mem::replace(open, false)
    }
}

pub(crate) struct SessionStreams<Y: WtLayer<R>, R> {
    // Requests held by the application that have yet to reach a final response,
    // with the sides of them that did not close.
    delivered: BTreeMap<StreamId, OpenSides>,
    early: VecDeque<Arrived<Y>>,
    pub(crate) live: crate::streams::ActiveStreams<Y, R>,
    // Only for the claimed session. Unclaimed arrivals have no negotiated version.
    resets: StreamResets,
    limit: usize,
    prefer_declared: bool,
    pub(crate) uni: IncomingQueue<Uni<Y>>,
    pub(crate) bi: IncomingQueue<Bi<Y>>,
}

impl<Y: WtLayer<R>, R> SessionStreams<Y, R> {
    /// `wakes` gives each part of this its place for the wakers it is done
    /// with.
    pub(crate) fn new(early: crate::EarlyStreams, wakes: impl Fn() -> Wakes) -> Self {
        Self {
            delivered: Default::default(),
            early: VecDeque::new(),
            limit: early.limit,
            prefer_declared: early.prefer_declared,
            live: crate::streams::ActiveStreams::new(&wakes),
            resets: StreamResets::Reliable,
            uni: IncomingQueue::new(wakes()),
            bi: IncomingQueue::new(wakes()),
        }
    }
    /// Moves the wakers that the parts of this are done with into `wakes`.
    pub(crate) fn give_wakes(&mut self, wakes: &mut Wakes) {
        wakes.collect(self.uni.tasks.wakes_mut());
        wakes.collect(self.bi.tasks.wakes_mut());
        self.live.give_wakes(wakes);
    }
    fn ready(&mut self, s: Arrived<Y>) {
        match s {
            Arrived::Uni(a) => self.uni.give(a),
            Arrived::Bi(stream) => self.bi.give(stream),
        }
    }
    fn hold(&mut self, s: Arrived<Y>) {
        match s {
            Arrived::Uni(r) => self.uni.queue.push_back(r),
            Arrived::Bi(stream) => self.bi.queue.push_back(stream),
        }
    }
    /// Unclaimed arrivals and those of a declared but unestablished
    /// session share one limit. After establishment the accepting task
    /// consumes the two ready queues independently of that limit.
    pub(crate) fn incoming(
        &mut self,
        s: Arrived<Y>,
        state: SessionState,
        eligible: bool,
        pending: bool,
    ) {
        match state {
            SessionState::Established => return self.ready(s),
            SessionState::Rejected if !eligible => return self.live.reject(s, WT_SESSION_GONE),
            _ => {}
        }
        let associated = if pending {
            self.uni.queue.len() + self.bi.queue.len()
        } else {
            0
        };
        if self.early.len() + associated >= self.limit {
            if self.prefer_declared
                && state == SessionState::Declared
                && let Some(older) = self.early.pop_front()
            {
                self.live.reject(older, WT_BUFFERED_STREAM_REJECTED);
            } else if state == SessionState::Declared {
                return self
                    .live
                    .reject_with(s, WT_BUFFERED_STREAM_REJECTED, self.resets);
            } else {
                return self.live.reject(s, WT_BUFFERED_STREAM_REJECTED);
            }
        }
        if state == SessionState::Declared {
            self.hold(s)
        } else {
            self.early.push_back(s)
        }
    }
    // Rotate the original entries exactly once. Keep all other sessions'
    // arrivals in their original order so eviction still removes the oldest.
    fn drain_early(&mut self, id: StreamId, claim: bool) {
        for _ in 0..self.early.len() {
            let Some(s) = self.early.pop_front() else {
                break;
            };
            if s.session() != id {
                self.early.push_back(s);
            } else if claim {
                self.hold(s);
            } else {
                self.live.reject(s, WT_SESSION_GONE);
            }
        }
    }
    pub(crate) fn claim(&mut self, id: StreamId, resets: StreamResets) {
        self.resets = resets;
        self.drain_early(id, true);
    }
    pub(crate) fn establish(&mut self) {
        self.live.established();
        if !self.uni.queue.is_empty() {
            self.uni.tasks.wake();
        }
        if !self.bi.queue.is_empty() {
            self.bi.tasks.wake();
        }
    }
    /// A terminal event for a different request must not cancel the
    /// current session or any of its pending operations.
    pub(crate) fn end(&mut self, id: StreamId, live: bool) {
        self.inactive(id);
        if live {
            self.end_active();
        }
    }
    fn end_active(&mut self) {
        for s in core::mem::take(&mut self.uni.queue) {
            self.live.reject(Arrived::Uni(s), WT_SESSION_GONE);
        }
        for stream in core::mem::take(&mut self.bi.queue) {
            self.live
                .reject_with(Arrived::Bi(stream), WT_SESSION_GONE, self.resets);
        }
        self.live.end();
        self.uni.tasks.wake();
        self.bi.tasks.wake();
    }
}

impl<Y: WtLayer<R>, R> Drop for SessionStreams<Y, R> {
    fn drop(&mut self) {
        for s in self.early.drain(..) {
            self.live.reject(s, WT_SESSION_GONE);
        }
        self.end_active();
    }
}

impl<Y: WtLayer<R>, R> SessionStreams<Y, R> {
    pub(crate) fn delivered(&mut self, id: StreamId) {
        self.delivered.insert(id, OpenSides::BOTH);
    }

    /// `side` of the request stream `id` closed.
    pub(crate) fn side_closed(&mut self, id: StreamId, side: StreamSide) {
        if let Some(open) = self.delivered.get_mut(&id) {
            open.close(side);
        }
    }

    /// The sides of the request stream `id` that are open, before its final
    /// response.
    pub(crate) fn open_sides(&self, id: StreamId) -> OpenSides {
        self.delivered.get(&id).copied().unwrap_or(OpenSides::BOTH)
    }

    pub(crate) fn inactive(&mut self, id: StreamId) {
        self.delivered.remove(&id);
        self.drain_early(id, false);
    }

    pub(crate) fn may_declare(&self, id: StreamId) -> bool {
        self.delivered.contains_key(&id)
    }
}
