//! The connection separates streams awaiting a declaration from streams
//! already identified with their WebTransport sessions.
use crate::flow::{Accounts, Flow, Limits, Signal};
use alloc::collections::{BTreeMap, VecDeque};
use core::task::{Poll, Waker};
use hatate_connection::quic::{SharedRead, SharedWrite};
use nitori_io::KnownLen;
use nitori_sync::IntoShared;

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

use crate::{
    Part, SessionState,
    streams::{ActiveStreams, StreamResets, given_up::GivenUp},
};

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

type ReadyRead<Y, R> = StreamParts<SharedRead<Y, R>, Metadata<Y>>;
struct Rejected<Y: WtLayer<R>, R> {
    id: StreamId,
    accounts: Accounts<Y, R>,
}
/// Connection-wide queues and work that can outlive a session.
pub(crate) struct Arrivals<Y: WtLayer<R>, R> {
    delivered: BTreeMap<StreamId, OpenSides>,
    early: VecDeque<Arrived<Y>>,
    rejected: VecDeque<Rejected<Y, R>>,
    policy: crate::EarlyStreams,
    // Claimed streams still waiting for a final response. An established
    // session never counts against the connection's early allowance.
    pending: usize,
    pub(crate) local: Limits,
    pub(crate) background: ActiveStreams<Y, R>,
    pub(crate) active: BTreeMap<StreamId, SessionStreams<Y, R>>,
}

pub(crate) struct SessionStreams<Y: WtLayer<R>, R> {
    pub(crate) live: ActiveStreams<Y, R>,
    resets: StreamResets,
    pub(crate) uni: IncomingQueue<ReadyRead<Y, R>>,
    pub(crate) bi: IncomingQueue<BidirectionalStream<ReadyRead<Y, R>, SharedWrite<Y, R>>>,
}

impl<Y: WtLayer<R>, R> Arrivals<Y, R> {
    pub(crate) fn new(policy: crate::EarlyStreams, wakes: impl Fn() -> Wakes) -> Self {
        Self {
            local: Limits::default(),
            rejected: VecDeque::new(),
            delivered: BTreeMap::new(),
            early: VecDeque::new(),
            policy,
            pending: 0,
            background: ActiveStreams::new(wakes),
            active: BTreeMap::new(),
        }
    }

    pub(crate) fn give_wakes(&mut self, wakes: &mut Wakes) {
        self.background.give_wakes(wakes);
        for streams in self.active.values_mut() {
            streams.give_wakes(wakes);
        }
    }

    pub(crate) fn give_up_to(&mut self, later: &mut GivenUp<Y, R>) {
        self.background.give_up_to(later);
        for streams in self.active.values_mut() {
            streams.live.give_up_to(later);
        }
    }

    pub(crate) fn poll_connection(&mut self, cx: &mut core::task::Context<'_>) -> Option<StreamId> {
        self.background.poll_connection(cx).or_else(|| {
            self.active
                .values_mut()
                .find_map(|streams| streams.live.poll_connection(cx))
        })
    }

    fn take_rejected(&mut self, id: StreamId) -> Option<Accounts<Y, R>> {
        let i = self.rejected.iter().position(|r| r.id == id)?;
        Some(self.rejected.remove(i)?.accounts)
    }

    pub(crate) fn claim(
        &mut self,
        id: StreamId,
        resets: StreamResets,
        peer: Limits,
        signal: &mut Signal,
    ) {
        let prior = self.take_rejected(id);
        let mut streams = SessionStreams::new(resets, || self.background.wakes.sibling());
        if self.local.negotiated_with(peer) {
            streams.live.flow = Some(Flow::new(
                self.local,
                peer,
                signal.enable(),
                prior.unwrap_or_default(),
            ));
        } else if let Some(a) = prior {
            a.release(&mut self.background.given_up);
            self.background.note_later();
        }
        self.active.insert(id, streams);
        // The new session has not yet registered the connection driver's
        // waker. Schedule its first poll even if it has no early streams.
        self.background.wake_driver();
        self.drain_early(id, true);
    }

    pub(crate) fn poll_rejected(&mut self, outer: &alloc::sync::Arc<Waker>) {
        let before = self.background.given_up.len();
        for record in &mut self.rejected {
            record.accounts.early(outer, &mut self.background.given_up);
        }
        if self.background.given_up.len() != before {
            self.background.note_later()
        }
    }

    // Refusals before declaration are charged only to this CONNECT ID.
    fn refuse(&mut self, s: Arrived<Y>) {
        if !self.local.enabled() {
            self.background.reject(s, WT_BUFFERED_STREAM_REJECTED);
            return;
        }
        let id = s.session();
        let index = self
            .rejected
            .iter()
            .position(|r| r.id == id)
            .unwrap_or_else(|| {
                if self.rejected.len() == 16 {
                    self.rejected
                        .pop_front()
                        .unwrap()
                        .accounts
                        .release(&mut self.background.given_up);
                }
                self.rejected.push_back(Rejected {
                    id,
                    accounts: Accounts::default(),
                });
                self.rejected.len() - 1
            });
        let stream = s.id();
        let (read, send) = share::<Y, R>(s);
        account(
            &mut self.rejected[index].accounts,
            stream,
            &read,
            &send,
            true,
        );
        self.background.wake_driver();
        reject(&mut self.background, read, send, StreamResets::Reliable);
    }

    pub(crate) fn incoming(&mut self, s: Arrived<Y>, state: SessionState, eligible: bool) {
        let id = s.session();
        match state {
            SessionState::Established => {
                return self.active.get_mut(&id).unwrap().route(s, true, false);
            }
            SessionState::Rejected if !eligible => {
                return self.background.reject(s, WT_SESSION_GONE);
            }
            _ => {}
        }
        if self.early.len() + self.pending >= self.policy.limit {
            if self.policy.prefer_declared
                && state == SessionState::Declared
                && let Some(older) = self.early.pop_front()
            {
                self.refuse(older);
            } else if state == SessionState::Declared {
                return self.active.get_mut(&id).unwrap().route(s, false, true);
            } else {
                return self.refuse(s);
            }
        }
        if state == SessionState::Declared {
            self.pending += 1;
            self.active.get_mut(&id).unwrap().route(s, false, false);
        } else {
            self.early.push_back(s)
        }
    }

    // Rotate once, preserving eviction order among unrelated arrivals.
    fn drain_early(&mut self, id: StreamId, claim: bool) {
        for _ in 0..self.early.len() {
            let s = self.early.pop_front().unwrap();
            if s.session() != id {
                self.early.push_back(s);
            } else if claim {
                self.pending += 1;
                self.active.get_mut(&id).unwrap().route(s, false, false);
            } else {
                self.background.reject(s, WT_SESSION_GONE);
            }
        }
    }

    pub(crate) fn establish(&mut self, id: StreamId) {
        let streams = self.active.get_mut(&id).expect("declared session");
        self.pending -= streams.queued();
        streams.establish();
    }

    pub(crate) fn end(&mut self, id: StreamId, pending: bool) {
        self.inactive(id);
        if let Some(mut streams) = self.active.remove(&id) {
            if pending {
                self.pending -= streams.queued();
            }
            streams.end_active();
            streams.give_wakes(&mut self.background.wakes);
            streams.live.retire_into(&mut self.background);
        }
    }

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

    // GOAWAY cannot name a dispatched CONNECT. Only unclaimed entries
    // can be in this range, irrespective of the data streams' own IDs.
    pub(crate) fn refused_from(&mut self, first: StreamId) {
        for _ in 0..self.early.len() {
            let s = self.early.pop_front().unwrap();
            if s.session() >= first {
                self.background.reject(s, WT_SESSION_GONE);
            } else {
                self.early.push_back(s);
            }
        }
        for _ in 0..self.rejected.len() {
            let record = self.rejected.pop_front().unwrap();
            if record.id >= first {
                record.accounts.release(&mut self.background.given_up);
                self.background.note_later();
            } else {
                self.rejected.push_back(record);
            }
        }
    }

    pub(crate) fn inactive(&mut self, id: StreamId) {
        self.delivered.remove(&id);
        if let Some(a) = self.take_rejected(id) {
            a.release(&mut self.background.given_up);
            self.background.note_later();
        }
        self.drain_early(id, false);
    }

    pub(crate) fn may_declare(&self, id: StreamId) -> bool {
        self.delivered.contains_key(&id)
    }
}

impl<Y: WtLayer<R>, R> Drop for Arrivals<Y, R> {
    fn drop(&mut self) {
        for s in self.early.drain(..) {
            self.background.reject(s, WT_SESSION_GONE);
        }
        for streams in self.active.values_mut() {
            streams.end_active();
        }
    }
}

fn share<Y: WtLayer<R>, R>(s: Arrived<Y>) -> (ReadyRead<Y, R>, Option<SharedWrite<Y, R>>) {
    let (raw, send) = match s {
        Arrived::Uni(s) => (s, None),
        Arrived::Bi(s) => (s.receive, Some(s.send.into_shared())),
    };
    (
        StreamParts {
            header: raw.header,
            io: raw.io.into_shared(),
        },
        send,
    )
}

fn account<Y: WtLayer<R>, R>(
    accounts: &mut Accounts<Y, R>,
    id: StreamId,
    read: &ReadyRead<Y, R>,
    send: &Option<SharedWrite<Y, R>>,
    refuse: bool,
) {
    accounts.receiving(
        id,
        read.io.clone(),
        read.header.known_len() as u64,
        Some(usize::from(send.is_some())),
        refuse,
    );
    if let Some(io) = send {
        accounts.sending(id, io.clone(), 0, false)
    }
}

fn reject<Y: WtLayer<R>, R>(
    live: &mut ActiveStreams<Y, R>,
    read: ReadyRead<Y, R>,
    send: Option<SharedWrite<Y, R>>,
    resets: StreamResets,
) {
    live.given_up.header(read.header);
    live.given_up
        .refuse(read.io, send, WT_BUFFERED_STREAM_REJECTED, resets);
    live.note_later();
}

impl<Y: WtLayer<R>, R> SessionStreams<Y, R> {
    fn new(resets: StreamResets, wakes: impl Fn() -> Wakes) -> Self {
        Self {
            live: ActiveStreams::new(&wakes),
            resets,
            uni: IncomingQueue::new(wakes()),
            bi: IncomingQueue::new(wakes()),
        }
    }

    fn give_wakes(&mut self, wakes: &mut Wakes) {
        wakes.collect(self.uni.tasks.wakes_mut());
        wakes.collect(self.bi.tasks.wakes_mut());
        self.live.give_wakes(wakes);
    }

    fn queued(&self) -> usize {
        self.uni.queue.len() + self.bi.queue.len()
    }

    fn route(&mut self, s: Arrived<Y>, ready: bool, refuse: bool) {
        let id = s.id();
        let (read, send) = share::<Y, R>(s);
        if let Some(flow) = &mut self.live.flow {
            account(&mut flow.accounts, id, &read, &send, refuse);
            self.live.wake_driver();
        }
        if refuse {
            reject(&mut self.live, read, send, self.resets);
        } else if let Some(send) = send {
            let item = BidirectionalStream {
                receive: read,
                send,
            };
            if ready {
                self.bi.give(item)
            } else {
                self.bi.queue.push_back(item)
            }
        } else if ready {
            self.uni.give(read)
        } else {
            self.uni.queue.push_back(read)
        }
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
    fn end_active(&mut self) {
        for s in core::mem::take(&mut self.uni.queue) {
            self.live.given_up.header(s.header);
            self.live
                .given_up
                .refuse(s.io, None, WT_SESSION_GONE, self.resets);
        }
        for stream in core::mem::take(&mut self.bi.queue) {
            self.live.given_up.header(stream.receive.header);
            self.live.given_up.refuse(
                stream.receive.io,
                Some(stream.send),
                WT_SESSION_GONE,
                self.resets,
            );
        }
        self.live.end();
        self.uni.tasks.wake();
        self.bi.tasks.wake();
    }
}
