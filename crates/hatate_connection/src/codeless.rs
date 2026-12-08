//! A receive stream whose read failures carry no code.
//!
//! `hatate_wire` gives the failure of the stream underneath the code of the
//! stream: what the stream says. The connection decides what a failure of a
//! stream means, whatever the code the layer gave it, so it reads its
//! streams through this wrapper, whose failures have none
//! ([`ErrorCodeOf`]: "the stream underneath failed: whoever owns the stream
//! decides"). The connection then closes with H3_CLOSED_CRITICAL_STREAM for
//! a critical stream ([RFC 9114 §6.2.1], [RFC 9204 §4.2]), and ignores the
//! failure of a stream that is none.
//!
//! [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
//! [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::BufMut;
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::{ChunkResult, Min, Read, ReadChunk, ReadResult, Skip};

use crate::quic::ReceiveStream;

/// The failure of reading a stream, which has no code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CodelessReadError<E>(
    // Kept for the `Debug` output, which is what shows it.
    #[allow(dead_code, reason = "read through Debug")] E,
);

impl<E> ErrorCodeOf<ErrorCode> for CodelessReadError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        None
    }
}

/// A receive stream read through [`Codeless`].
pub(crate) struct CodelessReceiveStream<S>(S);

impl<S> CodelessReceiveStream<S> {
    pub(crate) const fn new(stream: S) -> Self {
        Self(stream)
    }
}

impl<S: ReceiveStream> CodelessReceiveStream<S> {
    /// Stops the peer from sending on the stream: see
    /// [`ReceiveStream::stop_sending`].
    pub(crate) fn stop_sending(&mut self, code: ErrorCode) {
        self.0.stop_sending(code);
    }
}

/// The family of the views of a [`CodelessReceiveStream`]: those of `F`,
/// whose reads fail with a [`CodelessReadError`].
pub(crate) struct Codeless<F>(PhantomData<fn(F) -> F>);

impl<F: ReceiverFamily> ReceiverFamily for Codeless<F> {
    type ReceiverView<'v>
        = F::ReceiverView<'v>
    where
        Self: 'v;
}

impl<S: Receiver + Unpin> Receiver for CodelessReceiveStream<S> {
    type Family = Codeless<S::Family>;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        Pin::new(&mut self.get_mut().0).view()
    }
}

impl<F: Read> Read for Codeless<F> {
    type Error = CodelessReadError<F::Error>;
    type Metadata = F::Metadata;

    fn poll_read<'visit, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'visit,
    {
        F::poll_read(host, cx, destination).map_err(CodelessReadError)
    }
}

impl<F: ReadChunk> ReadChunk for Codeless<F> {
    type Chunk = F::Chunk;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'visit,
    {
        F::poll_read_chunk(host, cx, maximum).map_err(CodelessReadError)
    }
}

impl<F: Skip> Skip for Codeless<F> {
    type Count = F::Count;

    fn poll_skip<'visit, M>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<Self::Count>, <Self as Read>::Error>>
    where
        Self: 'visit,
        M: Min<Self::Count, Output = Self::Count> + Clone,
    {
        F::poll_skip(host, cx, maximum).map_err(CodelessReadError)
    }
}
