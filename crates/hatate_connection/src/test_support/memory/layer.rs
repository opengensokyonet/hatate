//! The pair of layers of the in-memory connection, and what they share.
mod admission;

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::sync::Mutex;

use bytes::Bytes;
use hatate_wire::error_code::ErrorCode;
use nitori_io::Value;
use sakuya_var_int::VarInt;

use super::{
    locked::{Locked, lock, wake_each},
    pipe::{MemoryReceiveStream, MemorySendStream, Pipe, SharedPipe},
};
use crate::quic::{
    BidirectionalStream, CloseReason, ConnectionClose, DatagramFrameLimits, DatagramLayer,
    LayerEnd, PeerStreamLimit, QuicLayer, ResetStreamAtLayer, SendDatagramError, StreamDirection,
    StreamId,
};

/// The ends of a pair, 0 the client and 1 the server.
const ENDS: usize = 2;

/// What an end may send in a datagram until a test says otherwise.
const DATAGRAM_FRAME_LIMITS: DatagramFrameLimits = DatagramFrameLimits {
    guaranteed: 1000,
    peer: 1200,
};

/// How the layer of an end ends when the other end closed with `code`.
pub const fn closed_by_peer(code: ErrorCode) -> LayerEnd {
    LayerEnd::ConnectionClosed {
        reason: CloseReason::Peer(close_with(code)),
    }
}

/// How the layer of an end ends when that end closed with `code`.
pub const fn closed_here(code: ErrorCode) -> LayerEnd {
    LayerEnd::ConnectionClosed {
        reason: CloseReason::Local(close_with(code)),
    }
}

const fn close_with(code: ErrorCode) -> ConnectionClose {
    ConnectionClose::Application {
        code,
        reason_phrase: Bytes::new(),
    }
}

/// What the two ends share.
struct World {
    /// The streams each end opened and the other has not accepted yet.
    opened: [VecDeque<MemoryReceiveStream>; ENDS],
    /// The wakers of the futures accepting at each end.
    accepting: [Vec<Waker>; ENDS],
    /// How many unidirectional streams each end opened.
    opened_count: [u64; ENDS],
    /// The code the connection was closed with, and by which end.
    closed: Option<(usize, ErrorCode)>,
    /// How the layer of each end ended, other than by a close.
    rejected: [bool; ENDS],
    /// The wakers of the futures waiting for the end of each end's layer.
    ending: [Vec<Waker>; ENDS],
    /// From which stream on each end opened, counting from 0, the peer
    /// stops the streams that end opens, and with which code.
    stopping: [Option<(u64, ErrorCode)>; ENDS],
    /// The bidirectional streams each end opened and the other has not
    /// accepted yet, in the ends the accepting end holds.
    opened_bidirectional: [VecDeque<MemoryBidirectionalStream>; ENDS],
    /// The wakers of the futures accepting bidirectional streams at each end.
    accepting_bidirectional: [Vec<Waker>; ENDS],
    /// Per-operation registrations, shared by opening and merely waiting.
    credit_waiters: Vec<CreditWaiter>,
    next_ticket: u64,
    unidirectional_limit: [Option<u64>; ENDS],
    /// How many bidirectional streams each end opened.
    opened_bidirectional_count: [u64; ENDS],
    /// How many bidirectional streams in all each end may open, if there is
    /// a limit: what the peer allowed with MAX_STREAMS.
    bidirectional_limit: [Option<u64>; ENDS],
    /// Taken only when this end actually opens a stream.
    next_write_limit: [Option<usize>; ENDS],
    /// The pipes of the streams opened, which fail when the layer closes.
    pipes: Vec<alloc::sync::Weak<Mutex<Pipe>>>,
    /// What each end may send in a datagram: for `guaranteed` the size of
    /// the paths, for `peer` what the peer takes.
    datagram_limits: [Option<DatagramFrameLimits>; ENDS],
    /// The datagrams that arrived at each end and it has not received yet.
    received_datagrams: [VecDeque<Bytes>; ENDS],
    /// How many datagrams each end keeps waiting, if there is a bound: one
    /// that arrives over it is dropped.
    datagram_queue_bound: [Option<usize>; ENDS],
    /// How many datagrams were dropped at each end for that.
    dropped_datagrams: [u64; ENDS],
    /// Whether each end's queue of datagrams to send takes no more.
    datagram_send_queue_full: [bool; ENDS],
    /// The wakers of the futures receiving datagrams at each end.
    receiving_datagrams: [Vec<Waker>; ENDS],
    /// Whether the peer of each end advertised `reset_stream_at`.
    peer_reset_stream_at: [bool; ENDS],
    /// Local configuration for any peer-initiated bidirectional stream.
    reliable_replies: [bool; ENDS],
    /// The tasks to wake once the world is not locked.
    woken: Vec<Waker>,
}

impl Locked for World {
    fn woken(&mut self) -> &mut Vec<Waker> {
        &mut self.woken
    }
}

impl Default for World {
    fn default() -> Self {
        Self {
            opened: Default::default(),
            accepting: Default::default(),
            opened_count: Default::default(),
            closed: None,
            rejected: Default::default(),
            ending: Default::default(),
            stopping: Default::default(),
            opened_bidirectional: Default::default(),
            accepting_bidirectional: Default::default(),
            credit_waiters: Vec::new(),
            next_ticket: 0,
            unidirectional_limit: Default::default(),
            opened_bidirectional_count: Default::default(),
            bidirectional_limit: Default::default(),
            next_write_limit: Default::default(),
            pipes: Vec::new(),
            datagram_limits: [Some(DATAGRAM_FRAME_LIMITS); ENDS],
            received_datagrams: Default::default(),
            datagram_queue_bound: Default::default(),
            dropped_datagrams: Default::default(),
            datagram_send_queue_full: Default::default(),
            receiving_datagrams: Default::default(),
            peer_reset_stream_at: [true; ENDS],
            reliable_replies: [false; ENDS],
            woken: Vec::new(),
        }
    }
}

/// A bidirectional stream of the in-memory layer.
pub type MemoryBidirectionalStream = BidirectionalStream<MemoryReceiveStream, MemorySendStream>;

/// Wakes every waker of the list, and empties it.
fn wake(wakers: &mut Vec<Waker>) {
    wake_each(wakers.drain(..));
}

struct CreditWaiter {
    ticket: u64,
    end: usize,
    direction: StreamDirection,
    waker: Waker,
}

impl World {
    fn can_open(&self, end: usize, direction: StreamDirection) -> Result<bool, MemoryLayerError> {
        if MemoryLayer::over(self, end) {
            return Err(MemoryLayerError);
        }
        let (opened, limit) = match direction {
            StreamDirection::Unidirectional => {
                (self.opened_count[end], self.unidirectional_limit[end])
            }
            StreamDirection::Bidirectional => (
                self.opened_bidirectional_count[end],
                self.bidirectional_limit[end],
            ),
        };
        Ok(limit.is_none_or(|total| opened < total))
    }

    fn remove_ticket(&mut self, ticket: u64) -> Option<Waker> {
        let slot = self
            .credit_waiters
            .iter()
            .position(|wait| wait.ticket == ticket)?;
        Some(self.credit_waiters.swap_remove(slot).waker)
    }

    fn take_credit_waiters(
        &mut self,
        end: usize,
        direction: Option<StreamDirection>,
    ) -> Vec<Waker> {
        self.credit_waiters
            .extract_if(.., |wait| {
                wait.end == end && direction.is_none_or(|d| wait.direction == d)
            })
            .map(|wait| wait.waker)
            .collect()
    }

    /// A pipe of a new stream, which fails with the layer when it is closed.
    fn new_pipe(&mut self, sender: usize) -> SharedPipe {
        let pipe = Arc::new(Mutex::new(Pipe::new(sender)));
        self.pipes.push(Arc::downgrade(&pipe));
        pipe
    }

    fn new_sending_pipe(&mut self, end: usize) -> SharedPipe {
        let pipe = self.new_pipe(end);
        if let Some(bytes) = self.next_write_limit[end].take() {
            lock(&pipe).limit_write(bytes);
        }
        pipe
    }

    /// Fails the streams opened: the layer is closed.
    fn fail_streams(&mut self) {
        self.pipes.retain(|pipe| pipe.strong_count() > 0);
        for pipe in self.pipes.iter().filter_map(alloc::sync::Weak::upgrade) {
            let mut pipe = lock(&pipe);
            pipe.layer_closed = true;
            pipe.wake_reader();
            pipe.wake_writers();
            self.woken.append(pipe.woken());
        }
    }

    fn take_all(&mut self, mut waiting: Vec<Waker>) -> Vec<Waker> {
        for wakers in self
            .accepting
            .iter_mut()
            .chain(&mut self.ending)
            .chain(&mut self.accepting_bidirectional)
            .chain(&mut self.receiving_datagrams)
        {
            waiting.append(wakers);
        }
        waiting
    }
}

/// Why a [`MemoryLayer`] accepts or opens no more streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq, snafu::Snafu)]
#[snafu(display("the in-memory QUIC layer ended"))]
pub struct MemoryLayerError;

/// One end of an in-memory QUIC connection. A clone is the same end, which
/// a test keeps to look at the connection after a driver took the layer.
#[derive(Clone)]
pub struct MemoryLayer {
    end: usize,
    world: Arc<Mutex<World>>,
}

/// The two ends of an in-memory QUIC connection: the client and the server.
pub fn memory_layers() -> (MemoryLayer, MemoryLayer) {
    let world = Arc::new(Mutex::new(World::default()));
    (
        MemoryLayer {
            end: 0,
            world: world.clone(),
        },
        MemoryLayer { end: 1, world },
    )
}

impl MemoryLayer {
    /// The code the connection was closed with and whether this end closed
    /// it, if it was closed.
    pub fn closed(&self) -> Option<(bool, ErrorCode)> {
        lock(&self.world)
            .closed
            .map(|(end, code)| (end == self.end, code))
    }

    /// Ends this end's layer as a rejection of the 0-RTT data it was built
    /// on.
    pub fn reject_zero_rtt(&self) {
        let mut world = lock(&self.world);
        world.rejected[self.end] = true;
        let pipes = core::mem::take(&mut world.pipes);
        for pipe in pipes.iter().filter_map(alloc::sync::Weak::upgrade) {
            let mut pipe = lock(&pipe);
            pipe.reject_writer(self.end);
            world.woken.append(pipe.woken());
        }
        world.pipes = pipes;
        let waiting = world.take_credit_waiters(self.end, None);
        let mut waiting = world.take_all(waiting);
        drop(world);
        wake(&mut waiting);
    }

    /// Has the peer stop, with `code`, the unidirectional streams this end
    /// opens from the one that is number `first` on, counting from 0: a
    /// write to such a stream fails. The same threshold applies separately
    /// to bidirectional streams when the opener requires a reliable prefix.
    pub fn stop_streams_opened_from(&self, first: u64, code: ErrorCode) {
        lock(&self.world).stopping[self.end] = Some((first, code));
    }

    /// Limit writes on the next stream this end opens, in either direction
    /// class. A pending open does not take this budget. Only the opener's
    /// sending direction is limited, and its peer can grant more bytes.
    pub fn limit_next_write(&self, bytes: usize) {
        lock(&self.world).next_write_limit[self.end] = Some(bytes);
    }

    /// Lets go of the memory of the streams that no end holds any more, and of
    /// the room for more than what both ends have now. A test that measures
    /// the memory of an endpoint calls it before: the layer keeps both until
    /// it is closed.
    pub fn release_unused(&self) {
        let mut world = lock(&self.world);
        let World {
            opened,
            accepting,
            ending,
            opened_bidirectional,
            accepting_bidirectional,
            credit_waiters,
            pipes,
            received_datagrams,
            receiving_datagrams,
            woken,
            ..
        } = &mut *world;
        pipes.retain(|pipe| pipe.strong_count() > 0);
        pipes.shrink_to_fit();
        credit_waiters.shrink_to_fit();
        opened.iter_mut().for_each(VecDeque::shrink_to_fit);
        opened_bidirectional
            .iter_mut()
            .for_each(VecDeque::shrink_to_fit);
        received_datagrams
            .iter_mut()
            .for_each(VecDeque::shrink_to_fit);
        for wakers in [
            accepting,
            ending,
            accepting_bidirectional,
            receiving_datagrams,
        ] {
            wakers.iter_mut().for_each(Vec::shrink_to_fit);
        }
        woken.shrink_to_fit();
    }

    /// Opens a unidirectional stream for the peer to accept, without
    /// waiting, as the peer plays it in a test.
    pub fn open_unidirectional(&self) -> MemorySendStream {
        let mut waiting = Vec::new();
        let stream = open_unidirectional(&mut lock(&self.world), self.end, &mut waiting);
        wake(&mut waiting);
        stream
    }

    /// Accepts a unidirectional stream the peer opened, without waiting.
    pub fn accept_unidirectional(&self) -> Option<MemoryReceiveStream> {
        lock(&self.world).opened[1 - self.end].pop_front()
    }

    /// Opens a bidirectional stream for the peer to accept, without waiting
    /// and whatever the limit is, as the peer plays it in a test. The ends
    /// are this end's: the peer's are the ones it accepts.
    pub fn open_bidirectional(&self) -> MemoryBidirectionalStream {
        let mut waiting = Vec::new();
        let stream = open_bidirectional(&mut lock(&self.world), self.end, &mut waiting);
        wake(&mut waiting);
        stream
    }

    /// Accepts a bidirectional stream the peer opened, without waiting, as
    /// the peer plays it in a test.
    pub fn accept_bidirectional(&self) -> Option<MemoryBidirectionalStream> {
        lock(&self.world).opened_bidirectional[1 - self.end].pop_front()
    }

    /// Allows this end to open `total` bidirectional streams in all, as the
    /// peer does with MAX_STREAMS ([RFC 9000 §4.6]): from then on, opening
    /// one more waits. Without a call, there is no limit.
    ///
    /// [RFC 9000 §4.6]: https://www.rfc-editor.org/rfc/rfc9000.html#section-4.6
    pub fn limit_bidirectional_streams(&self, total: u64) {
        self.limit_streams(StreamDirection::Bidirectional, total);
    }

    /// Allows this end to open `total` unidirectional streams in all.
    /// Manual opens still bypass the limit and count towards the total.
    pub fn limit_unidirectional_streams(&self, total: u64) {
        self.limit_streams(StreamDirection::Unidirectional, total);
    }

    fn limit_streams(&self, direction: StreamDirection, total: u64) {
        let mut world = lock(&self.world);
        match direction {
            StreamDirection::Unidirectional => world.unidirectional_limit[self.end] = Some(total),
            StreamDirection::Bidirectional => world.bidirectional_limit[self.end] = Some(total),
        }
        if world.can_open(self.end, direction) == Ok(true) {
            let mut waiting = world.take_credit_waiters(self.end, Some(direction));
            drop(world);
            wake(&mut waiting);
        }
    }

    /// Sets what this end may send in a datagram, as the peer's
    /// `max_datagram_frame_size` and the paths decide: `guaranteed` is what
    /// fits every path, `peer` what the peer takes. `None` is a peer that
    /// takes no datagrams. Without a call, 1000 and 1200. A layer's limits do
    /// not shrink while it lives: a test sets them before it sends.
    pub fn set_datagram_frame_limits(&self, limits: impl Into<Option<DatagramFrameLimits>>) {
        lock(&self.world).datagram_limits[self.end] = limits.into();
    }

    /// Models a local responder policy selected before stream creation.
    ///
    /// Without it, a stop from the peer does not end a direction that requires no
    /// prefix, so neither end learns a final size until the direction is finished
    /// or reset.
    pub fn enable_reliable_replies(&self) {
        lock(&self.world).reliable_replies[self.end] = true;
    }

    /// Sets whether the peer of this end advertised `reset_stream_at`
    /// ([`ResetStreamAtLayer::peer_advertises_reset_stream_at`]). Without a
    /// call, it did. While a layer lives, the peer does not take that back: a
    /// test sets it before the layer is used.
    pub fn set_peer_advertises_reset_stream_at(&self, advertised: bool) {
        lock(&self.world).peer_reset_stream_at[self.end] = advertised;
    }

    /// Bounds the datagrams this end keeps waiting to be received to `count`:
    /// a datagram that arrives over the bound is dropped, as a layer does
    /// ([RFC 9221 §5.3]). Without a call, there is no bound.
    ///
    /// [RFC 9221 §5.3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-5.3
    pub fn limit_datagram_receive_queue(&self, count: usize) {
        lock(&self.world).datagram_queue_bound[self.end] = Some(count);
    }

    /// Makes this end's queue of datagrams to send full, or not: while it is
    /// full, sending a datagram fails with `QueueFull`.
    pub fn set_datagram_send_queue_full(&self, full: bool) {
        lock(&self.world).datagram_send_queue_full[self.end] = full;
    }

    /// How many datagrams this end dropped because its receive queue was at
    /// its bound ([`limit_datagram_receive_queue`](Self::limit_datagram_receive_queue)).
    pub fn dropped_datagrams(&self) -> u64 {
        lock(&self.world).dropped_datagrams[self.end]
    }
}

/// Opens a unidirectional stream of `end`, and queues its receiving end for
/// the peer to accept.
fn open_unidirectional(
    world: &mut World,
    end: usize,
    waiting: &mut Vec<Waker>,
) -> MemorySendStream {
    let count = world.opened_count[end];
    world.opened_count[end] += 1;
    // RFC 9000 §2.1: bit 0 is the initiator (0 client), bit 1 the
    // direction (1 unidirectional); the rest counts.
    let id =
        StreamId::new(VarInt::new(count * 4 + 2 + end as u64).expect("a test opens few streams"));
    let pipe = world.new_sending_pipe(end);
    if let Some((from, code)) = world.stopping[end]
        && count >= from
    {
        lock(&pipe).stop(code);
    }
    world.opened[end].push_back(MemoryReceiveStream::new(id, pipe.clone()));
    waiting.append(&mut world.accepting[1 - end]);
    MemorySendStream::new(id, pipe)
}

/// Opens a bidirectional stream of `end`, and queues the other end's ends for
/// the peer to accept.
fn open_bidirectional(
    world: &mut World,
    end: usize,
    waiting: &mut Vec<Waker>,
) -> MemoryBidirectionalStream {
    let count = world.opened_bidirectional_count[end];
    world.opened_bidirectional_count[end] += 1;
    // RFC 9000 §2.1: bit 0 is the initiator (0 client), bit 1 the direction
    // (0 bidirectional); the rest counts.
    let id = StreamId::new(VarInt::new(count * 4 + end as u64).expect("a test opens few streams"));
    let to_peer = world.new_sending_pipe(end);
    if let Some((from, code)) = world.stopping[end]
        && count >= from
    {
        lock(&to_peer).stop_on_prefix(code);
    }
    let responder = 1 - end;
    let from_peer = world.new_pipe(responder);
    lock(&from_peer).reset_reply_on_stop =
        world.reliable_replies[responder] && world.peer_reset_stream_at[responder];
    world.opened_bidirectional[end].push_back(BidirectionalStream {
        receive: MemoryReceiveStream::new(id, to_peer.clone()),
        send: MemorySendStream::new(id, from_peer.clone()),
    });
    waiting.append(&mut world.accepting_bidirectional[1 - end]);
    BidirectionalStream {
        receive: MemoryReceiveStream::new(id, from_peer),
        send: MemorySendStream::new(id, to_peer),
    }
}

/// What a [`MemoryLayer`] future does when polled: it takes the layer's state
/// and the number of its end, and gives what it waits for.
type Step<T> = fn(&mut World, usize) -> Poll<T>;

/// The list of wakers a [`MemoryLayer`] future waits on.
type Waiting = fn(&mut World, usize) -> &mut Vec<Waker>;

/// One token per pending operation, independent of the task polling it.
struct Registration {
    layer: MemoryLayer,
    ticket: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let removed = lock(&self.layer.world).remove_ticket(self.ticket);
        drop(removed);
    }
}

enum Operation<T> {
    Event {
        step: Step<T>,
        waiting: Waiting,
    },
    Credit {
        direction: StreamDirection,
        ready: fn(&mut World, usize, &mut Vec<Waker>) -> T,
        ended: fn() -> T,
        registered: Option<Registration>,
    },
}

/// An in-memory operation. A stream is only taken on the poll that returns
/// it. Waking a waiter never reserves stream credit.
pub struct MemoryLayerFuture<'a, T> {
    layer: &'a MemoryLayer,
    operation: Operation<T>,
}

impl<T> Future for MemoryLayerFuture<'_, T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let this = self.get_mut();
        let end = this.layer.end;
        match &mut this.operation {
            Operation::Event { step, waiting } => {
                let mut world = lock(&this.layer.world);
                let polled = step(&mut world, end);
                if polled.is_pending() {
                    let wakers = waiting(&mut world, end);
                    if !wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
                        wakers.push(cx.waker().clone());
                    }
                }
                polled
            }
            Operation::Credit {
                direction,
                ready,
                ended,
                registered,
            } => this
                .layer
                .poll_admission(cx, *direction, registered, *ready, *ended),
        }
    }
}

impl MemoryLayer {
    fn future<T>(&self, step: Step<T>, waiting: Waiting) -> MemoryLayerFuture<'_, T> {
        MemoryLayerFuture {
            layer: self,
            operation: Operation::Event { step, waiting },
        }
    }

    fn credit_future<T>(
        &self,
        direction: StreamDirection,
        ready: fn(&mut World, usize, &mut Vec<Waker>) -> Result<T, MemoryLayerError>,
    ) -> MemoryLayerFuture<'_, Result<T, MemoryLayerError>> {
        MemoryLayerFuture {
            layer: self,
            operation: Operation::Credit {
                direction,
                ready,
                ended: || Err(MemoryLayerError),
                registered: None,
            },
        }
    }

    /// Whether the layer of `end` accepts and opens no more.
    fn over(world: &World, end: usize) -> bool {
        world.closed.is_some() || world.rejected[end]
    }
}

impl QuicLayer for MemoryLayer {
    type Error = MemoryLayerError;
    type ReceiveStream = MemoryReceiveStream;
    type SendStream = MemorySendStream;
    type DefaultShare = nitori_sync::SyncShare;

    type AcceptUnidirectional<'a> =
        MemoryLayerFuture<'a, Result<MemoryReceiveStream, MemoryLayerError>>;
    type OpenUnidirectional<'a> = MemoryLayerFuture<'a, Result<MemorySendStream, MemoryLayerError>>;
    type AcceptBidirectional<'a> =
        MemoryLayerFuture<'a, Result<MemoryBidirectionalStream, MemoryLayerError>>;
    type OpenBidirectional<'a> =
        MemoryLayerFuture<'a, Result<MemoryBidirectionalStream, MemoryLayerError>>;
    type Ended<'a> = MemoryLayerFuture<'a, LayerEnd>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        self.future(
            |world, end| {
                if let Some(stream) = world.opened[1 - end].pop_front() {
                    return Poll::Ready(Ok(stream));
                }
                if Self::over(world, end) {
                    return Poll::Ready(Err(MemoryLayerError));
                }
                Poll::Pending
            },
            |world, end| &mut world.accepting[end],
        )
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        self.credit_future(StreamDirection::Unidirectional, |world, end, waiting| {
            Ok(open_unidirectional(world, end, waiting))
        })
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        self.future(
            |world, end| {
                if let Some(stream) = world.opened_bidirectional[1 - end].pop_front() {
                    return Poll::Ready(Ok(stream));
                }
                if Self::over(world, end) {
                    return Poll::Ready(Err(MemoryLayerError));
                }
                Poll::Pending
            },
            |world, end| &mut world.accepting_bidirectional[end],
        )
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        self.credit_future(StreamDirection::Bidirectional, |world, end, waiting| {
            Ok(open_bidirectional(world, end, waiting))
        })
    }

    fn close(&self, code: ErrorCode) {
        let mut world = lock(&self.world);
        if world.closed.is_none() {
            world.closed = Some((self.end, code));
            world.fail_streams();
        }
        let waiting = world
            .credit_waiters
            .drain(..)
            .map(|wait| wait.waker)
            .collect();
        let mut waiting = world.take_all(waiting);
        drop(world);
        wake(&mut waiting);
    }

    fn ended(&self) -> Self::Ended<'_> {
        self.future(
            |world, end| {
                if world.rejected[end] {
                    return Poll::Ready(LayerEnd::ZeroRttRejected);
                }
                if let Some((by, code)) = world.closed {
                    return Poll::Ready(if by == end {
                        closed_here(code)
                    } else {
                        closed_by_peer(code)
                    });
                }
                Poll::Pending
            },
            |world, end| &mut world.ending[end],
        )
    }
}

impl PeerStreamLimit for MemoryLayer {
    fn peer_limit(&self, direction: StreamDirection) -> Result<VarInt, MemoryLayerError> {
        let world = lock(&self.world);
        if Self::over(&world, self.end) {
            return Err(MemoryLayerError);
        }
        let peer = 1 - self.end;
        let limit = match direction {
            StreamDirection::Bidirectional => world.bidirectional_limit[peer],
            StreamDirection::Unidirectional => world.unidirectional_limit[peer],
        };
        // The test controls accept any u64, but QUIC allows at most 2^60.
        Ok(VarInt::new(limit.unwrap_or(u64::MAX).min(1 << 60)).expect("2^60 fits"))
    }
}

impl DatagramLayer for MemoryLayer {
    type DatagramMetadata = ();

    type ReceiveDatagram<'a> = MemoryLayerFuture<'a, Result<Value<Bytes, ()>, MemoryLayerError>>;

    fn datagram_frame_limits(&self) -> Result<Option<DatagramFrameLimits>, MemoryLayerError> {
        let world = lock(&self.world);
        if Self::over(&world, self.end) {
            return Err(MemoryLayerError);
        }
        Ok(world.datagram_limits[self.end])
    }

    fn send_datagram(&self, payload: Bytes) -> Result<(), SendDatagramError<MemoryLayerError>> {
        let mut world = lock(&self.world);
        let end = self.end;
        if Self::over(&world, end) {
            return Err(SendDatagramError::LayerEnded {
                error: MemoryLayerError,
            });
        }
        let Some(DatagramFrameLimits { peer: limit, .. }) = world.datagram_limits[end] else {
            return Err(SendDatagramError::NotSupportedByPeer);
        };
        if payload.len() > limit {
            return Err(SendDatagramError::TooLarge { limit });
        }
        if world.datagram_send_queue_full[end] {
            return Err(SendDatagramError::QueueFull);
        }
        let peer = 1 - end;
        if world.datagram_queue_bound[peer]
            .is_some_and(|bound| world.received_datagrams[peer].len() >= bound)
        {
            world.dropped_datagrams[peer] += 1;
        } else {
            world.received_datagrams[peer].push_back(payload);
            let mut waiting = core::mem::take(&mut world.receiving_datagrams[peer]);
            drop(world);
            wake(&mut waiting);
        }
        Ok(())
    }

    fn receive_datagram(&self) -> Self::ReceiveDatagram<'_> {
        self.future(
            |world, end| {
                if let Some(value) = world.received_datagrams[end].pop_front() {
                    return Poll::Ready(Ok(Value {
                        value,
                        metadata: (),
                    }));
                }
                if Self::over(world, end) {
                    return Poll::Ready(Err(MemoryLayerError));
                }
                Poll::Pending
            },
            |world, end| &mut world.receiving_datagrams[end],
        )
    }
}

impl ResetStreamAtLayer for MemoryLayer {
    fn peer_advertises_reset_stream_at(&self) -> Result<bool, MemoryLayerError> {
        let world = lock(&self.world);
        if Self::over(&world, self.end) {
            return Err(MemoryLayerError);
        }
        Ok(world.peer_reset_stream_at[self.end])
    }
}
