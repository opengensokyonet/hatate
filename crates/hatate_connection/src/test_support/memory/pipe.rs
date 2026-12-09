//! The pipes of the in-memory streams: what one end writes and the other
//! reads, and the two ends of a stream.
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
use snafu::Snafu;

use crate::quic::{ReceiveStream, SendStream, StreamId};

/// A pipe: the bytes one end writes and the other reads.
#[derive(Default)]
pub(super) struct Pipe {
    pub(super) data: VecDeque<u8>,
    pub(super) finished: bool,
    pub(super) reader: Option<Waker>,
    /// The code the reading end stopped the stream with.
    pub(super) stopped: Option<ErrorCode>,
    /// The code the writing end reset the stream with.
    pub(super) reset: Option<ErrorCode>,
    /// The code the transport failed the reading end with.
    pub(super) transport_failure: Option<ErrorCode>,
    /// The layer was closed: the stream is gone with it.
    pub(super) layer_closed: bool,
}

impl Pipe {
    /// What a read of the stream meets, if it cannot go on.
    pub(super) fn read_failure(&self) -> Option<MemoryReadError> {
        if self.layer_closed {
            return Some(MemoryReadError::LayerClosed);
        }
        if let Some(code) = self.transport_failure {
            return Some(MemoryReadError::TransportFailed { code });
        }
        self.reset.map(|code| MemoryReadError::Reset { code })
    }

    pub(super) fn wake_reader(&mut self) {
        if let Some(waker) = self.reader.take() {
            waker.wake();
        }
    }
}

pub(super) type SharedPipe = Arc<Mutex<Pipe>>;

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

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
    /// The connection was closed, and the stream with it.
    #[snafu(display("the connection was closed"))]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum MemoryWriteError {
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
pub struct MemoryReceiveStream {
    pub(super) id: StreamId,
    pub(super) pipe: SharedPipe,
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
    pub(super) id: StreamId,
    pub(super) pipe: SharedPipe,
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
