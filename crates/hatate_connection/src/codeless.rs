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
use alloc::sync::Arc;
use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};

use bytes::BufMut;
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::{ChunkResult, Min, Read, ReadChunk, ReadResult, Skip};

use crate::quic::ReceiveStream;

/// The failure of reading a stream, which has no code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodelessReadError<E>(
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

impl<S> CodelessReceiveStream<S> {
    /// The stream.
    pub(crate) fn into_inner(self) -> S {
        self.0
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
pub struct Codeless<F>(PhantomData<fn(F) -> F>);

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

/// Whether the final response of a request was sent whole: the receiving end
/// of the request stream of a server stops the peer with a different code
/// once it was ([RFC 9114 §4.1]). The request body and the response body
/// share one.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
#[derive(Clone, Debug, Default)]
pub(crate) struct Answered(Arc<AtomicBool>);

impl Answered {
    /// The final response was sent whole.
    pub(crate) fn mark(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn is_marked(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// What a [`StoppedOnDrop`] stops the peer with when it is dropped.
pub(crate) enum StopOnDrop {
    /// This code.
    With(ErrorCode),
    /// The request of a server: H3_NO_ERROR if the final response was sent
    /// whole, since the rest of the request is not needed to answer it
    /// ([RFC 9114 §4.1]); otherwise H3_REQUEST_CANCELLED, since the request
    /// is abandoned ([RFC 9114 §4.1.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    UnlessAnswered(Answered),
}

impl StopOnDrop {
    fn code(&self) -> ErrorCode {
        match self {
            Self::With(code) => *code,
            Self::UnlessAnswered(answered) if answered.is_marked() => ErrorCode::H3_NO_ERROR,
            Self::UnlessAnswered(_) => ErrorCode::H3_REQUEST_CANCELLED,
        }
    }
}

/// The receiving end of a request stream, read without codes
/// ([`CodelessReceiveStream`]), that stops the peer from sending when it is
/// dropped: the one who holds it has not read the stream to its end, and the
/// peer is told with a code ([`StopOnDrop`]) that it need not send the rest.
///
/// It is given up with [`stop`](Self::stop) for another code, or
/// [`done`](Self::done) when nothing is left to stop.
pub(crate) struct StoppedOnDrop<S: ReceiveStream> {
    /// The stream, until it is given up with
    /// [`into_stream`](Self::into_stream).
    stream: Option<CodelessReceiveStream<S>>,
    on_drop: Option<StopOnDrop>,
}

impl<S: ReceiveStream> StoppedOnDrop<S> {
    pub(crate) const fn new(stream: CodelessReceiveStream<S>, on_drop: StopOnDrop) -> Self {
        Self {
            stream: Some(stream),
            on_drop: Some(on_drop),
        }
    }

    /// Stops the peer from sending with `code` now, and not when dropped.
    pub(crate) fn stop(mut self, code: ErrorCode) {
        self.on_drop = Some(StopOnDrop::With(code));
    }

    /// Gives the stream up without stopping the peer: it sent all it had, or
    /// the connection is closing.
    pub(crate) fn done(mut self) {
        self.on_drop = None;
    }

    /// The stream, which the peer is not stopped on: the one who takes it
    /// reads it.
    pub(crate) fn into_stream(mut self) -> S {
        self.on_drop = None;
        self.stream
            .take()
            .map(CodelessReceiveStream::into_inner)
            // invariant: the stream is taken here only, which consumes `self`.
            .expect("the stream is present until it is given up")
    }
}

impl<S: ReceiveStream> Drop for StoppedOnDrop<S> {
    fn drop(&mut self) {
        if let (Some(on_drop), Some(stream)) = (&self.on_drop, self.stream.as_mut()) {
            stream.stop_sending(on_drop.code());
        }
    }
}

impl<S: ReceiveStream> Receiver for StoppedOnDrop<S> {
    type Family = <CodelessReceiveStream<S> as Receiver>::Family;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        match self.get_mut().stream.as_mut() {
            Some(stream) => Pin::new(stream).view(),
            // invariant: the stream is absent only in `into_stream`, which
            // consumes the value.
            None => unreachable!("the stream is present until it is given up"),
        }
    }
}
