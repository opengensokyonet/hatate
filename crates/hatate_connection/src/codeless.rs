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
use nitori_codec::{Poison, PoisonError, PoisonState};
use nitori_io::{ChunkResult, Min, Read, ReadChunk, ReadResult, Skip};

use crate::quic::ReceiveStream;

/// The failure of reading a stream, which has no code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodelessReadError<E> {
    /// The stream failed.
    Host(
        // Kept for the `Debug` output, which is what shows it.
        #[allow(dead_code, reason = "read through Debug")] E,
    ),
    /// A `Whole` value stopped midway on the stream, or failed after it
    /// moved bytes: the stream refused the read.
    Refused(#[allow(dead_code, reason = "read through Debug")] PoisonError),
}

impl<E> ErrorCodeOf<ErrorCode> for CodelessReadError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        None
    }
}

/// A receive stream read through [`Codeless`], which keeps the record of
/// the `Whole` values read from it ([`PoisonState`]).
pub(crate) struct CodelessReceiveStream<S> {
    stream: S,
    poison: PoisonState,
}

impl<S> CodelessReceiveStream<S> {
    pub(crate) const fn new(stream: S) -> Self {
        Self {
            stream,
            poison: PoisonState::new(),
        }
    }
}

impl<S> CodelessReceiveStream<S> {
    /// The stream.
    pub(crate) fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: ReceiveStream> CodelessReceiveStream<S> {
    /// Stops the peer from sending on the stream: see
    /// [`ReceiveStream::stop_sending`].
    pub(crate) fn stop_sending(&mut self, code: ErrorCode) {
        self.stream.stop_sending(code);
    }
}

/// The family of the views of a [`CodelessReceiveStream`]: those of `F`,
/// whose reads fail with a [`CodelessReadError`].
pub struct Codeless<F>(PhantomData<fn(F) -> F>);

impl<F: ReceiverFamily> ReceiverFamily for Codeless<F> {
    type ReceiverView<'v>
        = CodelessView<'v, F>
    where
        Self: 'v;
}

pin_project_lite::pin_project! {
    /// The view of [`Codeless<F>`]: the view of `F`, and the record of the
    /// `Whole` values read from the stream.
    pub struct CodelessView<'v, F>
    where
        F: ReceiverFamily,
        F: 'v,
    {
        #[pin]
        inner: F::ReceiverView<'v>,
        poison: &'v mut PoisonState,
    }
}

/// The stream keeps the record of the `Whole` values read from it.
impl<F: ReceiverFamily> Poison for Codeless<F> {
    fn visit_poison_state<'v, R>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        visit: impl FnOnce(&mut PoisonState) -> R,
    ) -> R
    where
        Self: 'v,
    {
        visit(view.project().poison)
    }
}

impl<S: Receiver + Unpin> Receiver for CodelessReceiveStream<S> {
    type Family = Codeless<S::Family>;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        let this = self.get_mut();
        CodelessView {
            inner: Pin::new(&mut this.stream).view(),
            poison: &mut this.poison,
        }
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
        let this = host.project();
        if let Err(refusal) = this.poison.check() {
            return Poll::Ready(Err(CodelessReadError::Refused(refusal)));
        }
        F::poll_read(this.inner, cx, destination).map_err(CodelessReadError::Host)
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
        let this = host.project();
        if let Err(refusal) = this.poison.check() {
            return Poll::Ready(Err(CodelessReadError::Refused(refusal)));
        }
        F::poll_read_chunk(this.inner, cx, maximum).map_err(CodelessReadError::Host)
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
        let this = host.project();
        if let Err(refusal) = this.poison.check() {
            return Poll::Ready(Err(CodelessReadError::Refused(refusal)));
        }
        F::poll_skip(this.inner, cx, maximum).map_err(CodelessReadError::Host)
    }
}

/// The receiving end of a request stream, read without codes
/// ([`CodelessReceiveStream`]), that stops the peer from sending when it is
/// dropped: the one who holds it has not read the stream to its end, and the
/// peer is told with a code that it need not send the rest.
///
/// It is given up with [`stop`](Self::stop) for another code, or
/// [`done`](Self::done) when nothing is left to stop.
pub(crate) struct StoppedOnDrop<S: ReceiveStream> {
    /// The stream, until it is given up with
    /// [`into_stream`](Self::into_stream).
    stream: Option<CodelessReceiveStream<S>>,
    /// The code to stop the peer with when dropped, if it is to be stopped.
    on_drop: Option<ErrorCode>,
}

impl<S: ReceiveStream> StoppedOnDrop<S> {
    pub(crate) const fn new(stream: CodelessReceiveStream<S>, on_drop: ErrorCode) -> Self {
        Self {
            stream: Some(stream),
            on_drop: Some(on_drop),
        }
    }

    /// Stops the peer from sending with `code` now, and not when dropped.
    pub(crate) fn stop(mut self, code: ErrorCode) {
        self.on_drop = Some(code);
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
            stream.stop_sending(*on_drop);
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
