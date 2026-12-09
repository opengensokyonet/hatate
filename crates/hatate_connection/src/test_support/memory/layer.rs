//! The pair of layers of the in-memory connection, and what they share.
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::sync::Mutex;

use hatate_wire::error_code::ErrorCode;
use sakuya_var_int::VarInt;

use super::pipe::{MemoryReceiveStream, MemorySendStream, Pipe, SharedPipe, lock};
use crate::quic::{BidirectionalStream, LayerEnd, QuicLayer, StreamId};

/// The ends of a pair, 0 the client and 1 the server.
const ENDS: usize = 2;

/// What the two ends share.
#[derive(Default)]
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
    /// The wakers of the futures waiting to open a bidirectional stream at
    /// each end.
    opening_bidirectional: [Vec<Waker>; ENDS],
    /// How many bidirectional streams each end opened.
    opened_bidirectional_count: [u64; ENDS],
    /// How many bidirectional streams in all each end may open, if there is
    /// a limit: what the peer allowed with MAX_STREAMS.
    bidirectional_limit: [Option<u64>; ENDS],
    /// The pipes of the streams opened, which fail when the layer closes.
    pipes: Vec<alloc::sync::Weak<Mutex<Pipe>>>,
}

/// A bidirectional stream of the in-memory layer.
pub type MemoryBidirectionalStream = BidirectionalStream<MemoryReceiveStream, MemorySendStream>;

/// Wakes every waker of the list, and empties it.
fn wake(wakers: &mut Vec<Waker>) {
    for waker in wakers.drain(..) {
        waker.wake();
    }
}

impl World {
    /// A pipe of a new stream, which fails with the layer when it is closed.
    fn new_pipe(&mut self) -> SharedPipe {
        let pipe = SharedPipe::default();
        self.pipes.push(Arc::downgrade(&pipe));
        pipe
    }

    /// Fails the streams opened: the layer is closed.
    fn fail_streams(&mut self) {
        self.pipes.retain(|pipe| pipe.strong_count() > 0);
        for pipe in self.pipes.iter().filter_map(alloc::sync::Weak::upgrade) {
            let mut pipe = lock(&pipe);
            pipe.layer_closed = true;
            pipe.wake_reader();
        }
    }

    fn wake_all(&mut self) {
        for wakers in self
            .accepting
            .iter_mut()
            .chain(&mut self.ending)
            .chain(&mut self.accepting_bidirectional)
            .chain(&mut self.opening_bidirectional)
        {
            wake(wakers);
        }
    }
}

/// Why a [`MemoryLayer`] accepts or opens no more streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
        world.wake_all();
    }

    /// Has the peer stop, with `code`, the unidirectional streams this end
    /// opens from the one that is number `first` on, counting from 0: a
    /// write to such a stream fails.
    pub fn stop_streams_opened_from(&self, first: u64, code: ErrorCode) {
        lock(&self.world).stopping[self.end] = Some((first, code));
    }

    /// Opens a unidirectional stream for the peer to accept, without
    /// waiting, as the peer plays it in a test.
    pub fn open_unidirectional(&self) -> MemorySendStream {
        open_unidirectional(&mut lock(&self.world), self.end)
    }

    /// Accepts a unidirectional stream the peer opened, without waiting.
    pub fn accept_unidirectional(&self) -> Option<MemoryReceiveStream> {
        lock(&self.world).opened[1 - self.end].pop_front()
    }

    /// Opens a bidirectional stream for the peer to accept, without waiting
    /// and whatever the limit is, as the peer plays it in a test. The ends
    /// are this end's: the peer's are the ones it accepts.
    pub fn open_bidirectional(&self) -> MemoryBidirectionalStream {
        open_bidirectional(&mut lock(&self.world), self.end)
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
        let mut world = lock(&self.world);
        world.bidirectional_limit[self.end] = Some(total);
        wake(&mut world.opening_bidirectional[self.end]);
    }
}

/// Opens a unidirectional stream of `end`, and queues its receiving end for
/// the peer to accept.
fn open_unidirectional(world: &mut World, end: usize) -> MemorySendStream {
    let count = world.opened_count[end];
    world.opened_count[end] += 1;
    // RFC 9000 §2.1: bit 0 is the initiator (0 client), bit 1 the
    // direction (1 unidirectional); the rest counts.
    let id =
        StreamId::new(VarInt::new(count * 4 + 2 + end as u64).expect("a test opens few streams"));
    let pipe = world.new_pipe();
    if let Some((from, code)) = world.stopping[end]
        && count >= from
    {
        lock(&pipe).stopped = Some(code);
    }
    world.opened[end].push_back(MemoryReceiveStream {
        id,
        pipe: pipe.clone(),
    });
    wake(&mut world.accepting[1 - end]);
    MemorySendStream { id, pipe }
}

/// Opens a bidirectional stream of `end`, and queues the other end's ends for
/// the peer to accept.
fn open_bidirectional(world: &mut World, end: usize) -> MemoryBidirectionalStream {
    let count = world.opened_bidirectional_count[end];
    world.opened_bidirectional_count[end] += 1;
    // RFC 9000 §2.1: bit 0 is the initiator (0 client), bit 1 the direction
    // (0 bidirectional); the rest counts.
    let id = StreamId::new(VarInt::new(count * 4 + end as u64).expect("a test opens few streams"));
    let to_peer = world.new_pipe();
    let from_peer = world.new_pipe();
    world.opened_bidirectional[end].push_back(BidirectionalStream {
        receive: MemoryReceiveStream {
            id,
            pipe: to_peer.clone(),
        },
        send: MemorySendStream {
            id,
            pipe: from_peer.clone(),
        },
    });
    wake(&mut world.accepting_bidirectional[1 - end]);
    BidirectionalStream {
        receive: MemoryReceiveStream {
            id,
            pipe: from_peer,
        },
        send: MemorySendStream { id, pipe: to_peer },
    }
}

/// What a [`MemoryLayer`] future does when polled: it takes the layer's state
/// and the number of its end, and gives what it waits for.
type Step<T> = fn(&mut World, usize) -> Poll<T>;

/// The list of wakers a [`MemoryLayer`] future waits on.
type Waiting = fn(&mut World, usize) -> &mut Vec<Waker>;

/// The future of a [`MemoryLayer`] that accepts or opens a stream, or waits
/// for its end.
///
/// It takes what it waits for in the poll that returns it, and nothing before
/// that, so dropping it loses nothing. Each future has its own waker in the
/// list of the event it waits for, and an event wakes every waker on the
/// list, so a future that was woken and is dropped before it was polled
/// leaves no other waiting.
pub struct MemoryLayerFuture<'a, T> {
    layer: &'a MemoryLayer,
    step: Step<T>,
    waiting: Waiting,
}

impl<T> Future for MemoryLayerFuture<'_, T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let this = &mut *self;
        let mut world = lock(&this.layer.world);
        let end = this.layer.end;
        let polled = (this.step)(&mut world, end);
        if polled.is_pending() {
            let wakers = (this.waiting)(&mut world, end);
            if !wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
                wakers.push(cx.waker().clone());
            }
        }
        polled
    }
}

impl MemoryLayer {
    fn future<T>(&self, step: Step<T>, waiting: Waiting) -> MemoryLayerFuture<'_, T> {
        MemoryLayerFuture {
            layer: self,
            step,
            waiting,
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
        // Opening does not wait: the in-memory layer has no limit on these.
        self.future(
            |world, end| {
                if Self::over(world, end) {
                    return Poll::Ready(Err(MemoryLayerError));
                }
                Poll::Ready(Ok(open_unidirectional(world, end)))
            },
            |world, end| &mut world.accepting[end],
        )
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
        self.future(
            |world, end| {
                if Self::over(world, end) {
                    return Poll::Ready(Err(MemoryLayerError));
                }
                if let Some(limit) = world.bidirectional_limit[end]
                    && world.opened_bidirectional_count[end] >= limit
                {
                    return Poll::Pending;
                }
                Poll::Ready(Ok(open_bidirectional(world, end)))
            },
            |world, end| &mut world.opening_bidirectional[end],
        )
    }

    fn close(&self, code: ErrorCode) {
        let mut world = lock(&self.world);
        if world.closed.is_none() {
            world.closed = Some((self.end, code));
            world.fail_streams();
        }
        world.wake_all();
    }

    fn ended(&self) -> Self::Ended<'_> {
        self.future(
            |world, end| {
                if world.rejected[end] {
                    return Poll::Ready(LayerEnd::ZeroRttRejected);
                }
                if world.closed.is_some() {
                    return Poll::Ready(LayerEnd::ConnectionClosed);
                }
                Poll::Pending
            },
            |world, end| &mut world.ending[end],
        )
    }
}
