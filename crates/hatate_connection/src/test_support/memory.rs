//! The in-memory pair of QUIC layers.
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::sync::{Mutex, MutexGuard};

use bytes::{BufMut, Bytes};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::family_receiver;
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment, Skip, Write, WriteSegment};
use sakuya_var_int::VarInt;

use crate::quic::{BidirectionalStream, LayerEnd, QuicLayer, ReceiveStream, SendStream, StreamId};

/// The ends of a pair, 0 the client and 1 the server.
const ENDS: usize = 2;

/// A pipe: the bytes one end writes and the other reads.
#[derive(Default)]
struct Pipe {
    data: VecDeque<u8>,
    finished: bool,
    reader: Option<Waker>,
    /// The code the reading end stopped the stream with.
    stopped: Option<ErrorCode>,
    /// The code the writing end reset the stream with.
    reset: Option<ErrorCode>,
    /// The code the transport failed the reading end with.
    transport_failure: Option<ErrorCode>,
    /// The layer was closed: the stream is gone with it.
    layer_closed: bool,
}

impl Pipe {
    /// What a read of the stream meets, if it cannot go on.
    fn read_failure(&self) -> Option<MemoryReadError> {
        if self.layer_closed {
            return Some(MemoryReadError::LayerClosed);
        }
        if let Some(code) = self.transport_failure {
            return Some(MemoryReadError::TransportFailed { code });
        }
        self.reset.map(|code| MemoryReadError::Reset { code })
    }

    fn wake_reader(&mut self) {
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
    }
}

type SharedPipe = Arc<Mutex<Pipe>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the two ends share.
#[derive(Default)]
struct World {
    /// The streams each end opened and the other has not accepted yet.
    opened: [VecDeque<MemoryReceiveStream>; ENDS],
    /// The waker of the call accepting at each end.
    accepting: [Option<Waker>; ENDS],
    /// How many unidirectional streams each end opened.
    opened_count: [u64; ENDS],
    /// The code the connection was closed with, and by which end.
    closed: Option<(usize, ErrorCode)>,
    /// How the layer of each end ended, other than by a close.
    rejected: [bool; ENDS],
    /// The waker of the call waiting for the end of each end's layer.
    ending: [Option<Waker>; ENDS],
    /// From which stream on each end opened, counting from 0, the peer
    /// stops the streams that end opens, and with which code.
    stopping: [Option<(u64, ErrorCode)>; ENDS],
    /// The bidirectional streams each end opened and the other has not
    /// accepted yet, in the ends the accepting end holds.
    opened_bidirectional: [VecDeque<MemoryBidirectionalStream>; ENDS],
    /// The waker of the call accepting bidirectional streams at each end.
    accepting_bidirectional: [Option<Waker>; ENDS],
    /// The waker of the call waiting to open a bidirectional stream at each
    /// end.
    opening_bidirectional: [Option<Waker>; ENDS],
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
        for waker in self
            .accepting
            .iter_mut()
            .chain(&mut self.ending)
            .chain(&mut self.accepting_bidirectional)
            .chain(&mut self.opening_bidirectional)
        {
            if let Some(waker) = waker.take() {
                waker.wake();
            }
        }
    }
}

/// Why a [`MemoryLayer`] accepts or opens no more streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryLayerError;

/// Why a [`MemoryReceiveStream`] reads no more.
///
/// A reset by the peer is not a failure of the transport, so it has no code
/// of the kind [`ErrorCodeOf`] gives; the peer's own code is in the variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryReadError {
    /// The peer reset the stream (RESET_STREAM) with its application code.
    Reset {
        /// The code of the peer.
        code: ErrorCode,
    },
    /// The transport failed the stream with the code it names.
    TransportFailed {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// The connection was closed, and the stream with it.
    LayerClosed,
}

impl ErrorCodeOf<ErrorCode> for MemoryReadError {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Reset { .. } | Self::LayerClosed => None,
            Self::TransportFailed { code } => Some(*code),
        }
    }
}

/// Why a [`MemorySendStream`] writes no more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryWriteError {
    /// The peer stopped the stream (STOP_SENDING) with its application code.
    Stopped {
        /// The code of the peer.
        code: ErrorCode,
    },
    /// The connection was closed, and the stream with it.
    LayerClosed,
}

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
        let mut world = lock(&self.world);
        let count = world.opened_count[self.end];
        world.opened_count[self.end] += 1;
        // RFC 9000 §2.1: bit 0 is the initiator (0 client), bit 1 the
        // direction (1 unidirectional); the rest counts.
        let id = StreamId::new(
            VarInt::new(count * 4 + 2 + self.end as u64).expect("a test opens few streams"),
        );
        let pipe = world.new_pipe();
        if let Some((from, code)) = world.stopping[self.end]
            && count >= from
        {
            lock(&pipe).stopped = Some(code);
        }
        world.opened[self.end].push_back(MemoryReceiveStream {
            id,
            pipe: pipe.clone(),
        });
        if let Some(waker) = world.accepting[1 - self.end].take() {
            waker.wake();
        }
        MemorySendStream { id, pipe }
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
        if let Some(waker) = world.opening_bidirectional[self.end].take() {
            waker.wake();
        }
    }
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
    if let Some(waker) = world.accepting_bidirectional[1 - end].take() {
        waker.wake();
    }
    BidirectionalStream {
        receive: MemoryReceiveStream {
            id,
            pipe: from_peer,
        },
        send: MemorySendStream { id, pipe: to_peer },
    }
}

impl QuicLayer for MemoryLayer {
    type Error = MemoryLayerError;
    type ReceiveStream = MemoryReceiveStream;
    type SendStream = MemorySendStream;

    fn poll_accept_unidirectional(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<MemoryReceiveStream, MemoryLayerError>> {
        let mut world = lock(&self.world);
        if let Some(stream) = world.opened[1 - self.end].pop_front() {
            return Poll::Ready(Ok(stream));
        }
        if world.closed.is_some() || world.rejected[self.end] {
            return Poll::Ready(Err(MemoryLayerError));
        }
        world.accepting[self.end] = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_open_unidirectional(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<MemorySendStream, MemoryLayerError>> {
        {
            let world = lock(&self.world);
            if world.closed.is_some() || world.rejected[self.end] {
                return Poll::Ready(Err(MemoryLayerError));
            }
        }
        Poll::Ready(Ok(self.open_unidirectional()))
    }

    fn poll_accept_bidirectional(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<MemoryBidirectionalStream, MemoryLayerError>> {
        let mut world = lock(&self.world);
        if let Some(stream) = world.opened_bidirectional[1 - self.end].pop_front() {
            return Poll::Ready(Ok(stream));
        }
        if world.closed.is_some() || world.rejected[self.end] {
            return Poll::Ready(Err(MemoryLayerError));
        }
        world.accepting_bidirectional[self.end] = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_open_bidirectional(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<MemoryBidirectionalStream, MemoryLayerError>> {
        let mut world = lock(&self.world);
        if world.closed.is_some() || world.rejected[self.end] {
            return Poll::Ready(Err(MemoryLayerError));
        }
        if let Some(limit) = world.bidirectional_limit[self.end]
            && world.opened_bidirectional_count[self.end] >= limit
        {
            world.opening_bidirectional[self.end] = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(open_bidirectional(&mut world, self.end)))
    }

    fn close(&mut self, code: ErrorCode) {
        let mut world = lock(&self.world);
        if world.closed.is_none() {
            world.closed = Some((self.end, code));
            world.fail_streams();
        }
        world.wake_all();
    }

    fn poll_ended(&mut self, cx: &mut Context<'_>) -> Poll<LayerEnd> {
        let mut world = lock(&self.world);
        if world.rejected[self.end] {
            return Poll::Ready(LayerEnd::ZeroRttRejected);
        }
        if world.closed.is_some() {
            return Poll::Ready(LayerEnd::ConnectionClosed);
        }
        world.ending[self.end] = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// The receiving end of an in-memory stream.
pub struct MemoryReceiveStream {
    id: StreamId,
    pipe: SharedPipe,
}

impl core::fmt::Debug for MemoryReceiveStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemoryReceiveStream")
            .field("id", &self.id)
            .finish()
    }
}

family_receiver!(impl [] for MemoryReceiveStream);

impl Read for MemoryReceiveStream {
    type Error = MemoryReadError;
    type Metadata = ();

    fn poll_read<'visit, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<Result<Option<ReadSegment<()>>, MemoryReadError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        if pipe.data.is_empty() && destination.has_remaining_mut() {
            if pipe.finished {
                return Poll::Ready(Ok(None));
            }
            pipe.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = pipe.data.len().min(destination.remaining_mut());
        for byte in pipe.data.drain(..count) {
            destination.put_u8(byte);
        }
        Poll::Ready(Ok(NonZeroUsize::new(count).map(|count| ReadSegment {
            count,
            metadata: (),
        })))
    }
}

impl ReadChunk for MemoryReceiveStream {
    type Chunk = Bytes;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<Bytes, ()>>, MemoryReadError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        if pipe.data.is_empty() {
            if pipe.finished {
                return Poll::Ready(Ok(None));
            }
            pipe.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = pipe.data.len().min(maximum.get());
        let chunk: Vec<u8> = pipe.data.drain(..count).collect();
        Poll::Ready(Ok(Some(ChunkSegment {
            chunk: Bytes::from(chunk),
            metadata: (),
        })))
    }
}

impl Skip for MemoryReceiveStream {
    type Count = usize;

    fn poll_skip<'visit, M: nitori_io::Min<usize, Output = usize> + Clone>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<usize>, MemoryReadError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        let allowed = nitori_io::Min::min(maximum, usize::MAX);
        if allowed != 0 && pipe.data.is_empty() {
            if pipe.finished {
                return Poll::Ready(Ok(None));
            }
            pipe.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = allowed.min(pipe.data.len());
        pipe.data.drain(..count);
        Poll::Ready(Ok(Some(count)))
    }
}

impl ReceiveStream for MemoryReceiveStream {
    fn stream_id(&self) -> StreamId {
        self.id
    }

    fn stop_sending(&mut self, code: ErrorCode) {
        lock(&self.pipe).stopped = Some(code);
    }
}

impl MemoryReceiveStream {
    /// Takes the bytes that have arrived, without waiting.
    pub fn read_available(&self) -> Vec<u8> {
        lock(&self.pipe).data.drain(..).collect()
    }

    /// The code the reading end stopped the stream with, if it did.
    pub fn stopped(&self) -> Option<ErrorCode> {
        lock(&self.pipe).stopped
    }

    /// The code the sending end reset the stream with, if it did.
    pub fn reset_code(&self) -> Option<ErrorCode> {
        lock(&self.pipe).reset
    }

    /// Whether the sending end finished the stream.
    pub fn finished(&self) -> bool {
        lock(&self.pipe).finished
    }
}

/// The sending end of an in-memory stream.
pub struct MemorySendStream {
    id: StreamId,
    pipe: SharedPipe,
}

impl core::fmt::Debug for MemorySendStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemorySendStream")
            .field("id", &self.id)
            .finish()
    }
}

family_receiver!(impl [] for MemorySendStream);

impl Write<()> for MemorySendStream {
    type Error = MemoryWriteError;
    type Report = ();

    fn poll_write<'visit, B: bytes::Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        _: &mut Context<'_>,
        input: &mut B,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, MemoryWriteError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let count = input.remaining();
        let Some(count) = NonZeroUsize::new(count) else {
            return Poll::Ready(Ok(None));
        };
        let mut pipe = lock(&this.pipe);
        if pipe.layer_closed {
            return Poll::Ready(Err(MemoryWriteError::LayerClosed));
        }
        if let Some(code) = pipe.stopped {
            return Poll::Ready(Err(MemoryWriteError::Stopped { code }));
        }
        while input.has_remaining() {
            let chunk = input.chunk();
            pipe.data.extend(chunk);
            let length = chunk.len();
            input.advance(length);
        }
        if let Some(waker) = pipe.reader.take() {
            waker.wake();
        }
        Poll::Ready(Ok(Some(WriteSegment { count, report: () })))
    }
}

impl SendStream for MemorySendStream {
    fn stream_id(&self) -> StreamId {
        self.id
    }

    fn finish(&mut self) -> Result<(), MemoryWriteError> {
        let mut pipe = lock(&self.pipe);
        if pipe.layer_closed {
            return Err(MemoryWriteError::LayerClosed);
        }
        if let Some(code) = pipe.stopped {
            return Err(MemoryWriteError::Stopped { code });
        }
        pipe.finished = true;
        pipe.wake_reader();
        Ok(())
    }

    fn reset(&mut self, code: ErrorCode) {
        let mut pipe = lock(&self.pipe);
        pipe.reset = Some(code);
        pipe.wake_reader();
    }
}

impl MemorySendStream {
    /// Writes `bytes` to the stream without waiting, as the peer plays it in
    /// a test.
    pub fn write(&self, bytes: &[u8]) {
        let mut pipe = lock(&self.pipe);
        pipe.data.extend(bytes);
        if let Some(waker) = pipe.reader.take() {
            waker.wake();
        }
    }

    /// Has the transport fail the reading end of the stream with `code`:
    /// a read fails with [`MemoryReadError::TransportFailed`].
    pub fn fail_transport(&self, code: ErrorCode) {
        let mut pipe = lock(&self.pipe);
        pipe.transport_failure = Some(code);
        pipe.wake_reader();
    }

    /// Ends the stream without waiting, as the peer plays it in a test: the
    /// reading end reads to its end. [`SendStream::finish`] does the same
    /// from the end a connection holds, and fails once the stream is
    /// stopped.
    pub fn end(&self) {
        let mut pipe = lock(&self.pipe);
        pipe.finished = true;
        if let Some(waker) = pipe.reader.take() {
            waker.wake();
        }
    }

    /// The code the reading end stopped the stream with, if it did.
    pub fn stopped(&self) -> Option<ErrorCode> {
        lock(&self.pipe).stopped
    }
}

#[cfg(test)]
mod tests {
    use alloc::{sync::Arc, task::Wake};
    use core::{
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
    };

    use bytes::Bytes;
    use nitori_io::{PollReadExt as _, PollWriteExt as _};

    use super::*;

    /// A waker that counts how often it is woken.
    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting() -> (Arc<Counter>, Waker) {
        let counter = Arc::new(Counter::default());
        (counter.clone(), Waker::from(counter))
    }

    fn id(value: u64) -> StreamId {
        StreamId::new(VarInt::new(value).unwrap())
    }

    /// Reads what is available from `stream`.
    fn read(stream: &mut MemoryReceiveStream) -> Poll<Option<Vec<u8>>> {
        let mut bytes = Vec::new();
        let polled =
            Pin::new(stream).poll_read(&mut Context::from_waker(Waker::noop()), &mut bytes);
        polled.map(|read| read.expect("no failure").map(|_| bytes))
    }

    fn write(stream: &mut MemorySendStream, bytes: &'static [u8]) -> Result<(), MemoryWriteError> {
        let polled = Pin::new(stream).poll_write(
            &mut Context::from_waker(Waker::noop()),
            &mut Bytes::from_static(bytes),
            &(),
        );
        match polled {
            Poll::Ready(Ok(_)) => Ok(()),
            Poll::Ready(Err(error)) => Err(error),
            Poll::Pending => panic!("a write does not wait"),
        }
    }

    #[test]
    fn a_bidirectional_stream_carries_bytes_both_ways_and_has_the_id_of_its_opener() {
        let (client, mut server) = memory_layers();
        let mut client_layer = client.clone();
        let cx = &mut Context::from_waker(Waker::noop());
        let Poll::Ready(Ok(mut opened)) = client_layer.poll_open_bidirectional(cx) else {
            panic!("a stream opens at once");
        };
        let Poll::Ready(Ok(mut accepted)) = server.poll_accept_bidirectional(cx) else {
            panic!("the stream is there to accept");
        };
        assert_eq!(opened.send.stream_id(), id(0));
        assert_eq!(opened.receive.stream_id(), id(0));
        assert_eq!(accepted.send.stream_id(), id(0));
        assert_eq!(accepted.receive.stream_id(), id(0));
        write(&mut opened.send, b"request").unwrap();
        write(&mut accepted.send, b"response").unwrap();
        assert_eq!(
            read(&mut accepted.receive),
            Poll::Ready(Some(b"request".to_vec()))
        );
        assert_eq!(
            read(&mut opened.receive),
            Poll::Ready(Some(b"response".to_vec()))
        );
        // Nothing more has arrived, and then the end does.
        assert_eq!(read(&mut accepted.receive), Poll::Pending);
        opened.send.finish().unwrap();
        assert_eq!(read(&mut accepted.receive), Poll::Ready(None));
        assert!(accepted.receive.finished());
        assert!(!opened.receive.finished());
        // The ones the server opens are 1, 5, ..., and the client's 0, 4, ...
        assert_eq!(server.open_bidirectional().send.stream_id(), id(1));
        assert_eq!(server.open_bidirectional().send.stream_id(), id(5));
        assert_eq!(client.open_bidirectional().send.stream_id(), id(4));
    }

    #[test]
    fn a_reset_and_a_stop_sending_are_seen_by_the_other_end() {
        let (client, server) = memory_layers();
        let mut opened = client.open_bidirectional();
        let mut accepted = server.accept_bidirectional().expect("the stream");
        accepted
            .receive
            .stop_sending(ErrorCode::H3_REQUEST_REJECTED);
        accepted.send.reset(ErrorCode::H3_REQUEST_CANCELLED);
        assert_eq!(opened.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
        assert_eq!(
            opened.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_CANCELLED)
        );
        // STOP_SENDING is known by the next write or finish.
        assert_eq!(
            write(&mut opened.send, b"x"),
            Err(MemoryWriteError::Stopped {
                code: ErrorCode::H3_REQUEST_REJECTED
            })
        );
        assert_eq!(
            opened.send.finish(),
            Err(MemoryWriteError::Stopped {
                code: ErrorCode::H3_REQUEST_REJECTED
            })
        );
        assert!(!opened.receive.finished());
    }

    #[test]
    fn opening_a_stream_waits_for_the_limit_the_peer_gives() {
        let (mut client, _server) = memory_layers();
        client.limit_bidirectional_streams(2);
        let (counter, waker) = counting();
        let cx = &mut Context::from_waker(&waker);
        assert!(client.poll_open_bidirectional(cx).is_ready());
        assert!(client.poll_open_bidirectional(cx).is_ready());
        assert!(client.poll_open_bidirectional(cx).is_pending());
        assert_eq!(counter.0.load(Ordering::SeqCst), 0);
        // A larger limit wakes the call that waits.
        client.limit_bidirectional_streams(3);
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        let Poll::Ready(Ok(third)) = client.poll_open_bidirectional(cx) else {
            panic!("the third stream is allowed");
        };
        assert_eq!(third.send.stream_id(), id(8));
        assert!(client.poll_open_bidirectional(cx).is_pending());
    }

    #[test]
    fn accepting_waits_for_a_stream_and_ends_with_the_layer() {
        let (client, mut server) = memory_layers();
        let (counter, waker) = counting();
        let cx = &mut Context::from_waker(&waker);
        assert!(server.poll_accept_bidirectional(cx).is_pending());
        let _stream = client.open_bidirectional();
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            server.poll_accept_bidirectional(cx),
            Poll::Ready(Ok(_))
        ));
        assert!(server.poll_accept_bidirectional(cx).is_pending());
        server.close(ErrorCode::H3_NO_ERROR);
        assert_eq!(counter.0.load(Ordering::SeqCst), 2);
        assert!(matches!(
            server.poll_accept_bidirectional(cx),
            Poll::Ready(Err(MemoryLayerError))
        ));
        let mut client = client;
        assert!(matches!(
            client.poll_open_bidirectional(cx),
            Poll::Ready(Err(MemoryLayerError))
        ));
    }
}
