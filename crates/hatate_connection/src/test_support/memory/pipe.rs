//! The pipes of the in-memory streams: what one end writes and the other
//! reads, and the two ends of a stream.
mod committed;
mod final_size;
mod prefix;
mod waiting;
use final_size::SizeWaiters;
pub use prefix::MemoryPrefixError;
use prefix::Prefix;
use waiting::{Copied, Waiting, register, wake_all};

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::sync::Mutex;

use bytes::{BufMut, Bytes};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::family_receiver;
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment, Skip, Write, WriteSegment};
use sakuya_var_int::VarInt;
use snafu::Snafu;

pub(super) use super::locked::lock;
use super::{interruption::operation_begins, locked::Locked};
use crate::quic::{
    AbortReading, FinishSending, PeerResetCode, PeerStopCode, ResetReceived, ResetStream,
    ResetStreamAt, StopSending, StreamId, StreamIdentity,
};
use nitori_sync::{IntoShared, IsExclusive, SatisfiesShare};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum End {
    #[default]
    Open,
    Finished,
    Reset(ErrorCode),
    Reliable {
        code: ErrorCode,
        final_size: VarInt,
        size: VarInt,
    },
}

/// A reliable reset the in-memory transport refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum MemoryResetError {
    /// The end has already been acknowledged.
    Committed,
    /// The connection is closed.
    Closed,
    /// An ordinary reset is already in effect.
    OrdinaryReset,
    /// A prior reset used another application code.
    CodeChanged,
    /// A prior reset kept fewer bytes.
    Increased,
    /// The reliable prefix exceeds the bytes sent.
    PastFinalSize,
    /// The stream length exceeds the QUIC offset range.
    FinalSizeOverflow,
}

struct WriteBudget {
    left: usize,
    waiting: Waiting,
}

/// A pipe: the bytes one end writes and the other reads.
#[derive(Default)]
pub(super) struct Pipe {
    pub(super) data: VecDeque<u8>,
    pub(super) end: End,
    consumed: u64,
    /// An artificial receive allowance, independent of local write budget.
    /// This is the smaller of the two limits for this one test direction.
    delivery_limit: Option<VarInt>,
    prefix: Prefix,
    /// Chosen by the responder before HTTP/3 knows the stream kind.
    pub(super) reset_reply_on_stop: bool,
    // Rejection applies to the sending side even without a write limit.
    sender: usize,
    rejected: bool,
    budget: Option<WriteBudget>,
    // Copies of the receiving end can wait at once.
    readers: Waiting,
    /// The copies that wait for the peer to reset the stream. A copy can wait
    /// for a read as well, with another waker.
    reset_waiters: Waiting,
    /// The copies of either end that wait for a size.
    sizes: SizeWaiters,
    /// The code with which the reading end gave up, unless a read had already
    /// reported the end of the stream.
    abandoned: Option<ErrorCode>,
    /// A read reported the end or the reset of the stream.
    end_read: bool,
    /// The code the reading end stopped the stream with.
    pub(super) stopped: Option<ErrorCode>,
    /// The code the transport failed the reading end with.
    pub(super) transport_failure: Option<ErrorCode>,
    /// The layer was closed: the stream is gone with it.
    pub(super) layer_closed: bool,
    acknowledged: bool,
    observations: usize,
    // Observe the lifetime of the handles without holding one open.
    senders: alloc::sync::Weak<()>,
    receivers: alloc::sync::Weak<()>,
    wake_during_poll: bool,
    observer: Option<Waker>,
    /// The tasks to wake once the pipe is not locked.
    woken: Vec<Waker>,
}

impl Pipe {
    pub(super) fn stop(&mut self, code: ErrorCode) {
        self.stopped.get_or_insert(code);
        self.answer_stop();
        self.wake_writers();
    }

    /// Ends the reading at this end of the stream.
    fn abandon(&mut self, code: ErrorCode) {
        if self.layer_closed || self.transport_failure.is_some() {
            return;
        }
        // The peer sends no more once the end has arrived.
        if self.visible_end() == End::Open {
            self.stop(code);
        }
        if self.end_read {
            return;
        }
        self.abandoned.get_or_insert(code);
        self.take(self.data.len());
        self.wake_reader();
    }

    /// Whether a read reported the end or the reset, or the reads fail for
    /// another reason.
    fn reading_ended(&self) -> bool {
        let reset = |failure: &MemoryReadError| matches!(failure, MemoryReadError::Reset { .. });
        self.end_read || self.failure().is_some_and(|failure| !reset(&failure))
    }

    /// Whether the reader is at the end of a finished stream, which the
    /// caller reports.
    fn reads_end(&mut self) -> bool {
        let finished = self.visible_end() == End::Finished;
        self.end_read |= finished;
        finished
    }

    /// The portion of the queued bytes visible to the receiver.
    fn deliverable(&self) -> usize {
        let Some(limit) = self.delivery_limit else {
            return self.data.len();
        };
        let available = limit.get().saturating_sub(self.consumed);
        self.data
            .len()
            .min(usize::try_from(available).unwrap_or(usize::MAX))
    }
    fn visible_end(&self) -> End {
        if let (Some(limit), Some(size)) = (self.delivery_limit, self.final_size())
            && size > limit
        {
            End::Open
        } else {
            self.end
        }
    }

    /// What a read of the stream meets, if it cannot go on.
    pub(super) fn read_failure(&mut self) -> Option<MemoryReadError> {
        let failure = self.failure()?;
        self.end_read |= matches!(failure, MemoryReadError::Reset { .. });
        Some(failure)
    }

    /// The failure that the next read reports, without reporting it.
    fn failure(&self) -> Option<MemoryReadError> {
        if self.layer_closed {
            return Some(MemoryReadError::LayerClosed);
        }
        if let Some(code) = self.transport_failure {
            return Some(MemoryReadError::TransportFailed { code });
        }
        if let Some(code) = self.abandoned {
            return Some(MemoryReadError::Abandoned { code });
        }
        let code = match self.visible_end() {
            End::Reset(code) => code,
            End::Reliable { code, .. } if self.data.is_empty() => code,
            _ => return None,
        };
        Some(MemoryReadError::Reset { code })
    }

    pub(super) fn new(sender: usize) -> Self {
        Self {
            sender,
            ..Self::default()
        }
    }

    pub(super) fn limit_write(&mut self, left: usize) {
        self.budget = Some(WriteBudget {
            left,
            waiting: Vec::new(),
        });
    }

    pub(super) fn reject_writer(&mut self, sender: usize) {
        if self.sender != sender || self.acknowledged {
            return;
        }
        self.rejected = true;
        self.wake_writers();
    }

    pub(super) fn wake_writers(&mut self) {
        self.woken.extend(self.observer.take());
        self.wake_local_end();
        if let Some(budget) = &mut self.budget {
            let waiting = budget.waiting.drain(..);
            self.woken.extend(waiting.map(|(_, waker)| waker));
        }
    }

    fn write_layer_ended(&self) -> bool {
        self.layer_closed || self.rejected
    }

    fn writable(&self) -> Result<(), MemoryWriteError> {
        if self.write_layer_ended() {
            return Err(MemoryWriteError::LayerClosed);
        }
        if let Some(code) = self.stopped
            && !self.lacks_prefix()
        {
            return Err(MemoryWriteError::Stopped { code });
        }
        match self.end {
            End::Finished => Err(MemoryWriteError::Finished),
            End::Reset(code) | End::Reliable { code, .. } => Err(MemoryWriteError::Reset { code }),
            End::Open => Ok(()),
        }
    }

    fn take(&mut self, count: usize) -> alloc::collections::vec_deque::Drain<'_, u8> {
        // The reset counts once the last byte that it keeps was read, by
        // whichever copy: nothing else arrives to wake those that wait for it.
        if count == self.data.len() && matches!(self.visible_end(), End::Reliable { .. }) {
            self.wake_reset_waiters();
        }
        self.consumed += count as u64;
        self.data.drain(..count)
    }

    fn reset_code(&self) -> Option<ErrorCode> {
        match self.end {
            End::Reset(code) | End::Reliable { code, .. } => Some(code),
            _ => None,
        }
    }

    fn reliable_size(&self) -> Option<VarInt> {
        match self.end {
            End::Reliable { size, .. } => Some(size),
            _ => None,
        }
    }

    fn submitted(&self) -> Option<VarInt> {
        self.consumed
            .checked_add(self.data.len() as u64)
            .and_then(|n| VarInt::new(n).ok())
    }

    fn final_size(&self) -> Option<VarInt> {
        match self.end {
            End::Reliable { final_size, .. } => Some(final_size),
            End::Open => None,
            End::Finished | End::Reset(_) => self.submitted(),
        }
    }

    fn reset_at(&mut self, code: ErrorCode, size: VarInt) -> Result<(), MemoryResetError> {
        if self.write_layer_ended() {
            return Err(MemoryResetError::Closed);
        }
        if self.acknowledged {
            return Err(MemoryResetError::Committed);
        }
        let final_size = match self.end {
            End::Open | End::Finished => self
                .submitted()
                .ok_or(MemoryResetError::FinalSizeOverflow)?,
            End::Reset(_) => return Err(MemoryResetError::OrdinaryReset),
            End::Reliable {
                code: old,
                final_size,
                size: current,
            } => {
                if code != old {
                    return Err(MemoryResetError::CodeChanged);
                }
                if size == current {
                    return Ok(());
                }
                if size > current {
                    return Err(MemoryResetError::Increased);
                }
                final_size
            }
        };
        if size > final_size {
            return Err(MemoryResetError::PastFinalSize);
        }
        let keep = size.get().saturating_sub(self.consumed);
        self.data
            .truncate(usize::try_from(keep).expect("remaining prefix fits the queue"));
        self.end = End::Reliable {
            code,
            final_size,
            size,
        };
        self.wake_reader();
        self.wake_writers();
        Ok(())
    }

    pub(super) fn wake_reader(&mut self) {
        let readers = self.readers.drain(..);
        self.woken.extend(readers.map(|(_, waker)| waker));
        self.wake_received();
        // Neither bytes nor the end of the stream end the wait for a reset.
        if self.failure().is_some() {
            self.wake_reset_waiters();
        }
    }

    fn wake_reset_waiters(&mut self) {
        let waiting = self.reset_waiters.drain(..);
        self.woken.extend(waiting.map(|(_, waker)| waker));
    }
}

impl Locked for Pipe {
    fn woken(&mut self) -> &mut Vec<Waker> {
        &mut self.woken
    }
}

pub(super) type SharedPipe = Arc<Mutex<Pipe>>;

/// Why a [`MemoryReceiveStream`] reads no more.
///
/// A reset by the peer is not a failure of the transport, so it has no code
/// of the kind [`ErrorCodeOf`] gives; the peer's own code is in the variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum MemoryReadError {
    /// The peer reset the stream (RESET_STREAM) with its application code.
    #[snafu(display("the peer reset the stream ({code})"))]
    Reset {
        /// The code of the peer.
        code: ErrorCode,
    },
    /// The transport failed the stream with the code it names.
    #[snafu(display("the transport failed the stream ({code})"))]
    TransportFailed {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// This endpoint gave up reading the stream
    /// ([`AbortReading::abort_reading`]).
    #[snafu(display("this endpoint gave up reading the stream ({code})"))]
    Abandoned {
        /// The code it gave.
        code: ErrorCode,
    },
    /// The connection was closed, and the stream with it.
    #[snafu(display("the connection was closed"))]
    LayerClosed,
}

impl ErrorCodeOf<ErrorCode> for MemoryReadError {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Reset { .. } | Self::Abandoned { .. } | Self::LayerClosed => None,
            Self::TransportFailed { code } => Some(*code),
        }
    }
}

/// Why a [`MemorySendStream`] writes no more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum MemoryWriteError {
    /// The local sending direction was finished.
    Finished,
    /// A local handle reset the sending direction.
    Reset {
        /// The code of the first reset.
        code: ErrorCode,
    },
    /// The peer stopped the stream (STOP_SENDING) with its application code.
    #[snafu(display("the peer stopped the stream ({code})"))]
    Stopped {
        /// The code of the peer.
        code: ErrorCode,
    },
    /// The connection was closed, and the stream with it.
    #[snafu(display("the connection was closed"))]
    LayerClosed,
}

/// The receiving end of an in-memory stream.
#[derive(Clone)]
pub struct MemoryReceiveStream {
    pub(super) id: StreamId,
    pub(super) pipe: SharedPipe,
    copy: Copied,
}

impl MemoryReceiveStream {
    pub(super) fn new(id: StreamId, pipe: SharedPipe) -> Self {
        let owners = Arc::new(());
        lock(&pipe).receivers = Arc::downgrade(&owners);
        Self {
            id,
            pipe,
            copy: Copied::new(owners),
        }
    }
}

impl IsExclusive for MemoryReceiveStream {
    fn is_exclusive(&self) -> bool {
        self.copy.is_only()
    }
}

impl core::fmt::Debug for MemoryReceiveStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemoryReceiveStream")
            .field("id", &self.id)
            .finish()
    }
}

family_receiver!(impl [] for MemoryReceiveStream);

impl nitori_io::AtEnd for MemoryReceiveStream {
    type RemainderError = MemoryReadError;

    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        if pipe.deliverable() > 0 {
            return Poll::Ready(Ok(false));
        }
        if pipe.reads_end() {
            return Poll::Ready(Ok(true));
        }
        register(&mut pipe.readers, &this.copy, cx);
        Poll::Pending
    }
}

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
        operation_begins();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        if pipe.deliverable() == 0 && destination.has_remaining_mut() {
            if pipe.reads_end() {
                return Poll::Ready(Ok(None));
            }
            register(&mut pipe.readers, &this.copy, cx);
            return Poll::Pending;
        }
        let count = pipe.deliverable().min(destination.remaining_mut());
        for byte in pipe.take(count) {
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
        operation_begins();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        if pipe.deliverable() == 0 {
            if pipe.reads_end() {
                return Poll::Ready(Ok(None));
            }
            register(&mut pipe.readers, &this.copy, cx);
            return Poll::Pending;
        }
        let count = pipe.deliverable().min(maximum.get());
        let chunk: Vec<u8> = pipe.take(count).collect();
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
        operation_begins();
        let mut pipe = lock(&this.pipe);
        if let Some(error) = pipe.read_failure() {
            return Poll::Ready(Err(error));
        }
        let allowed = nitori_io::Min::min(maximum, usize::MAX);
        if allowed != 0 && pipe.deliverable() == 0 {
            if pipe.reads_end() {
                return Poll::Ready(Ok(None));
            }
            register(&mut pipe.readers, &this.copy, cx);
            return Poll::Pending;
        }
        let count = allowed.min(pipe.deliverable());
        pipe.take(count);
        Poll::Ready(Ok(Some(count)))
    }
}

impl StreamIdentity for MemoryReceiveStream {
    fn stream_id(&self) -> StreamId {
        self.id
    }
}

impl StopSending for MemoryReceiveStream {
    fn stop_sending(&mut self, code: ErrorCode) {
        lock(&self.pipe).stop(code);
    }
}

impl AbortReading for MemoryReceiveStream {
    fn abort_reading(&mut self, code: ErrorCode) {
        lock(&self.pipe).abandon(code);
    }

    fn reading_ended(&self) -> bool {
        lock(&self.pipe).reading_ended()
    }
}

impl ResetReceived for MemoryReceiveStream {
    type Error = MemoryReadError;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<MemoryReadError> {
        let mut pipe = lock(&self.pipe);
        if let Some(failure) = pipe.failure() {
            return Poll::Ready(failure);
        }
        register(&mut pipe.reset_waiters, &self.copy, cx);
        Poll::Pending
    }
}

impl PeerResetCode<MemoryReadError> for MemoryReceiveStream {
    fn reset_code(error: &MemoryReadError) -> Option<ErrorCode> {
        match error {
            MemoryReadError::Reset { code } => Some(*code),
            _ => None,
        }
    }
}

impl<R> IntoShared<R> for MemoryReceiveStream
where
    Self: SatisfiesShare<R>,
{
    type Shared = Self;
    fn into_shared(self) -> Self {
        self
    }
}

impl MemoryReceiveStream {
    /// Grant more writes to this stream's sender. An unlimited stream
    /// remains unlimited.
    pub fn grant_write(&self, extra: usize) {
        let mut pipe = lock(&self.pipe);
        if let Some(budget) = &mut pipe.budget
            && extra != 0
        {
            budget.left = budget.left.saturating_add(extra);
            let writers = core::mem::take(&mut budget.waiting);
            drop(pipe);
            wake_all(writers);
        }
    }

    /// Configure an initial delivery limit on a fresh direction or grant more.
    pub fn allow_delivery_to(&self, limit: VarInt) {
        let mut pipe = lock(&self.pipe);
        if pipe.delivery_limit.is_some_and(|old| old >= limit) {
            return;
        }
        // Giving up reading takes bytes beyond a limit that was set before.
        assert!(pipe.delivery_limit.is_some() || limit.get() >= pipe.consumed);
        pipe.delivery_limit = Some(limit);
        if pipe.deliverable() != 0 || pipe.visible_end() != End::Open {
            pipe.wake_reader();
        } else {
            pipe.wake_received();
        }
    }

    /// Takes the bytes that have arrived, without waiting.
    pub fn read_available(&self) -> Vec<u8> {
        let mut pipe = lock(&self.pipe);
        let count = pipe.deliverable();
        pipe.take(count).collect()
    }

    /// The code the reading end stopped the stream with, if it did.
    pub fn stopped(&self) -> Option<ErrorCode> {
        lock(&self.pipe).stopped
    }

    /// The code of the ordinary or reliable reset, if any.
    pub fn reset_code(&self) -> Option<ErrorCode> {
        let pipe = lock(&self.pipe);
        if pipe.visible_end() == End::Open {
            None
        } else {
            pipe.reset_code()
        }
    }

    /// The current reliable prefix, if RESET_STREAM_AT was accepted.
    pub fn reliable_size(&self) -> Option<VarInt> {
        let pipe = lock(&self.pipe);
        if pipe.visible_end() == End::Open {
            None
        } else {
            pipe.reliable_size()
        }
    }

    /// The original stream size at FIN or reset, before any truncation.
    pub fn final_size(&self) -> Option<VarInt> {
        let pipe = lock(&self.pipe);
        if pipe.visible_end() == End::Open {
            None
        } else {
            pipe.final_size()
        }
    }

    /// Whether the sending end finished the stream.
    pub fn finished(&self) -> bool {
        lock(&self.pipe).visible_end() == End::Finished
    }
}

/// The sending end of an in-memory stream.
#[derive(Clone)]
pub struct MemorySendStream {
    pub(super) id: StreamId,
    pub(super) pipe: SharedPipe,
    copy: Copied,
}

impl MemorySendStream {
    pub(super) fn new(id: StreamId, pipe: SharedPipe) -> Self {
        let owners = Arc::new(());
        lock(&pipe).senders = Arc::downgrade(&owners);
        Self {
            id,
            pipe,
            copy: Copied::new(owners),
        }
    }
}

impl IsExclusive for MemorySendStream {
    fn is_exclusive(&self) -> bool {
        self.copy.is_only()
    }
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
        cx: &mut Context<'_>,
        input: &mut B,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, MemoryWriteError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let count = input.remaining();
        if count == 0 {
            return Poll::Ready(Ok(None));
        }
        operation_begins();
        let mut pipe = lock(&this.pipe);
        pipe.writable()?;
        let Some(count) = pipe.write_allowance(&this.copy, cx, count) else {
            return Poll::Pending;
        };
        if let Some(budget) = &mut pipe.budget {
            budget.left -= count;
        }
        let mut left = count;
        while left != 0 {
            let chunk = input.chunk();
            let length = chunk.len().min(left);
            pipe.data.extend(&chunk[..length]);
            input.advance(length);
            left -= length;
        }
        pipe.wake_reader();
        pipe.answer_stop();
        let count = NonZeroUsize::new(count).expect("nonempty write with available credit");
        Poll::Ready(Ok(Some(WriteSegment { count, report: () })))
    }
}

impl StreamIdentity for MemorySendStream {
    fn stream_id(&self) -> StreamId {
        self.id
    }
}

impl FinishSending for MemorySendStream {
    type Error = MemoryWriteError;

    fn finish(&mut self) -> Result<(), MemoryWriteError> {
        let mut pipe = lock(&self.pipe);
        pipe.writable()?;
        pipe.end = End::Finished;
        pipe.wake_reader();
        pipe.wake_writers();
        Ok(())
    }
}

impl ResetStream for MemorySendStream {
    fn reset(&mut self, code: ErrorCode) {
        let mut pipe = lock(&self.pipe);
        if pipe.acknowledged {
            return;
        }
        if !matches!(pipe.end, End::Open | End::Finished) {
            return;
        }
        pipe.end = End::Reset(code);
        pipe.wake_reader();
        pipe.wake_writers();
    }
}

impl PeerStopCode<MemoryWriteError> for MemorySendStream {
    fn stop_code(error: &MemoryWriteError) -> Option<ErrorCode> {
        match error {
            MemoryWriteError::Stopped { code } => Some(*code),
            _ => None,
        }
    }
}

impl<R> IntoShared<R> for MemorySendStream
where
    Self: SatisfiesShare<R>,
{
    type Shared = Self;
    fn into_shared(self) -> Self {
        self
    }
}

impl ResetStreamAt for MemorySendStream {
    type ResetError = MemoryResetError;
    fn reset_stream_at(
        &mut self,
        code: ErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), Self::ResetError> {
        lock(&self.pipe).reset_at(code, reliable_size)
    }
}

impl MemorySendStream {
    /// The code of the ordinary or reliable reset, if any.
    pub fn reset_code(&self) -> Option<ErrorCode> {
        lock(&self.pipe).reset_code()
    }

    /// The current reliable prefix, if RESET_STREAM_AT was accepted.
    pub fn reliable_size(&self) -> Option<VarInt> {
        lock(&self.pipe).reliable_size()
    }

    /// The original stream size at FIN or reset, before any truncation.
    pub fn final_size(&self) -> Option<VarInt> {
        lock(&self.pipe).final_size()
    }

    /// Writes `bytes` to the stream without waiting, as the peer plays it in
    /// a test.
    pub fn write(&self, bytes: &[u8]) {
        let mut pipe = lock(&self.pipe);
        if pipe.end != End::Open {
            return;
        }
        pipe.data.extend(bytes);
        pipe.wake_reader();
        pipe.answer_stop();
    }

    /// Wakes the copies of the reading end that wait for a reset, although
    /// none came: the stream lets go of their wakers.
    pub fn wake_reset_waiters(&self) {
        lock(&self.pipe).wake_reset_waiters();
    }

    /// Has the transport fail the reading end of the stream with `code`:
    /// a read fails with [`MemoryReadError::TransportFailed`].
    pub fn fail_transport(&self, code: ErrorCode) {
        let mut pipe = lock(&self.pipe);
        pipe.transport_failure = Some(code);
        pipe.wake_reader();
    }

    /// Ends the stream without waiting, as the peer plays it in a test: the
    /// reading end reads to its end. [`FinishSending::finish`] does the same
    /// from the end a connection holds, and fails once the stream is
    /// stopped.
    pub fn end(&self) {
        let mut pipe = lock(&self.pipe);
        if pipe.end != End::Open {
            return;
        }
        pipe.end = End::Finished;
        pipe.wake_reader();
        pipe.wake_writers();
    }

    /// The code the reading end stopped the stream with, if it did.
    pub fn stopped(&self) -> Option<ErrorCode> {
        lock(&self.pipe).stopped
    }

    /// The code the reading end gave up with
    /// ([`AbortReading::abort_reading`]), if it did before it read the end of
    /// the stream. The peer of a real connection cannot tell.
    pub fn abandoned(&self) -> Option<ErrorCode> {
        lock(&self.pipe).abandoned
    }
}

impl MemoryReceiveStream {
    /// Set the initial write budget for the server's response on this request.
    pub fn limit_new_response(&self, bytes: usize) {
        assert_eq!(self.id.get().get() % 4, 0);
        lock(&self.pipe).limit_write(bytes);
    }
    /// Number of surviving handles on the opposite sending end of this
    /// direction. The transport's pending data does not count as a handle.
    pub fn sending_handles(&self) -> usize {
        lock(&self.pipe).senders.strong_count()
    }
}

impl MemorySendStream {
    /// Number of surviving handles on the opposite receiving end of this
    /// direction.
    pub fn receiving_handles(&self) -> usize {
        lock(&self.pipe).receivers.strong_count()
    }

    /// A loan for the test adapter. The lock protects only this direction.
    pub fn poll_test_loan<T, A, F>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: F,
    ) -> Poll<nitori_io::WriteLentResult<Self, (), T, A>>
    where
        F: for<'b> FnOnce(
            &mut nitori_io::LentBuffer<&'b mut [u8]>,
        ) -> Result<nitori_io::Filled<T, ()>, A>,
    {
        use nitori_io::{Filled, LentBuffer, LentOutcome, LentSegment};
        let mut pipe = lock(&self.pipe);
        pipe.writable()?;
        let mut storage = [0u8; 8];
        let Some(n) = pipe.write_allowance(&self.copy, cx, wanted.get().min(storage.len())) else {
            return Poll::Pending;
        };
        let granted = NonZeroUsize::new(n).expect("positive quota");
        let mut lent = LentBuffer::new(&mut storage[..n], granted).expect("exact grant");
        let outcome = match fill(&mut lent) {
            Err(value) => LentOutcome::GaveUp(value),
            Ok(Filled { value, options: () }) => {
                if let Some(count) = NonZeroUsize::new(lent.filled()) {
                    if let Some(budget) = &mut pipe.budget {
                        budget.left -= count.get();
                    }
                    pipe.data.extend(&storage[..count.get()]);
                    pipe.wake_reader();
                    pipe.answer_stop();
                    LentOutcome::Kept(LentSegment {
                        count,
                        report: (),
                        value,
                    })
                } else {
                    LentOutcome::NotKept(value)
                }
            }
        };
        Poll::Ready(Ok(Some(outcome)))
    }
}
