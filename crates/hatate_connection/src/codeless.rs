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
//! [`ErrorCodeOf`]: hatate_wire::error_code::ErrorCodeOf
//! [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
//! [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut};
use hatate_wire::error_code::ErrorCode;
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::{ChunkResult, Min, Read, ReadChunk, ReadResult, Skip};

use crate::{error::StreamReadError, origins::Position, quic::ReceiveStream};

/// A receive stream read through [`Codeless`].
pub(crate) struct CodelessReceiveStream<S, P = ()> {
    stream: S,
    position: P,
}

impl<S, P: Position> CodelessReceiveStream<S, P> {
    pub(crate) const fn new(stream: S) -> Self {
        Self {
            stream,
            position: P::ZERO,
        }
    }
}

impl<S, P> CodelessReceiveStream<S, P> {
    /// The stream.
    pub(crate) fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: ReceiveStream, P> CodelessReceiveStream<S, P> {
    /// Stops the peer from sending on the stream: see
    /// [`StopSending::stop_sending`].
    pub(crate) fn stop_sending(&mut self, code: ErrorCode) {
        self.stream.stop_sending(code);
    }
}

/// The family of the views of a [`CodelessReceiveStream`]: those of `F`,
/// whose reads fail with a [`StreamReadError`] that has the failure of `F` as
/// its source, and no code
/// ([`ErrorCodeOf`](hatate_wire::error_code::ErrorCodeOf)).
pub struct Codeless<F, P = ()>(PhantomData<fn(F, P) -> F>);

pin_project_lite::pin_project! {
    /// The receiver view and its position advance together. Only the
    /// underlying receiver view needs to stay pinned.
    pub struct WithPosition<'a, F, P>
    where
        F: ReceiverFamily,
        F: 'a,
        P: Position,
    {
        #[pin]
        input: F::ReceiverView<'a>,
        position: P::View<'a>,
    }
}

impl<F: ReceiverFamily, P: Position> ReceiverFamily for Codeless<F, P> {
    type ReceiverView<'v>
        = WithPosition<'v, F, P>
    where
        Self: 'v;
}

impl<S: Receiver + Unpin, P: Position> Receiver for CodelessReceiveStream<S, P> {
    type Family = Codeless<S::Family, P>;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        let this = self.get_mut();
        WithPosition {
            input: Pin::new(&mut this.stream).view(),
            position: this.position.view(),
        }
    }
}

impl<F: Read, P: Position> Read for Codeless<F, P> {
    type Error = StreamReadError<F::Error>;
    type Metadata = F::Metadata;

    fn poll_read<'visit, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'visit,
    {
        let parts = host.project();
        F::poll_read(parts.input, cx, destination)
            .map_err(|source| StreamReadError { source })
            .map_ok(|result| {
                result.inspect(|segment| P::consumed(parts.position, || segment.count.get()))
            })
    }
}

impl<F: ReadChunk, P: Position> ReadChunk for Codeless<F, P> {
    type Chunk = F::Chunk;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'visit,
    {
        let parts = host.project();
        F::poll_read_chunk(parts.input, cx, maximum)
            .map_err(|source| StreamReadError { source })
            .map_ok(|result| {
                result.inspect(|segment| P::consumed(parts.position, || segment.chunk.remaining()))
            })
    }
}

impl<F: Skip<Count = usize>, P: Position> Skip for Codeless<F, P> {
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
        let parts = host.project();
        F::poll_skip(parts.input, cx, maximum)
            .map_err(|source| StreamReadError { source })
            .map_ok(|result| result.inspect(|segment| P::consumed(parts.position, || *segment)))
    }
}

/// The receiving end of a request stream, read without codes
/// ([`CodelessReceiveStream`]), that stops the peer from sending when it is
/// dropped: the one who holds it has not read the stream to its end, and the
/// peer is told with a code that it need not send the rest.
///
/// It is given up with [`stop`](Self::stop) for another code, or
/// [`done`](Self::done) when nothing is left to stop.
pub(crate) struct StoppedOnDrop<S: ReceiveStream, P: Position = ()> {
    /// The stream, until it is given up with
    /// [`into_stream`](Self::into_stream).
    stream: Option<CodelessReceiveStream<S, P>>,
    /// The code to stop the peer with when dropped, if it is to be stopped.
    on_drop: Option<ErrorCode>,
}

impl<S: ReceiveStream, P: Position> StoppedOnDrop<S, P> {
    pub(crate) const fn new(stream: CodelessReceiveStream<S, P>, on_drop: ErrorCode) -> Self {
        Self {
            stream: Some(stream),
            on_drop: Some(on_drop),
        }
    }

    /// The same end over what `map` makes of the stream.
    pub(crate) fn map_stream<T: ReceiveStream>(
        mut self,
        map: impl FnOnce(S) -> T,
    ) -> StoppedOnDrop<T, P> {
        StoppedOnDrop {
            stream: self
                .stream
                .take()
                .map(
                    |CodelessReceiveStream { stream, position }| CodelessReceiveStream {
                        stream: map(stream),
                        position,
                    },
                ),
            on_drop: self.on_drop.take(),
        }
    }

    /// The next octet's offset from the start of the stream, if tracked.
    pub(crate) fn position(&self) -> Option<u64> {
        self.stream.as_ref()?.position.offset()
    }

    /// Waits until the reads of the stream fail, which is when the peer resets
    /// it, and gives the failure
    /// ([`ResetReceived`](crate::quic::ResetReceived)).
    pub(crate) fn poll_reset_received(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<StreamReadError<<S::Family as Read>::Error>> {
        match self.stream.as_mut() {
            Some(stream) => stream
                .stream
                .poll_reset_received(cx)
                .map(|source| StreamReadError { source }),
            // invariant: the stream is absent only in `into_stream`, which
            // consumes the value.
            None => unreachable!("the stream is present until it is given up"),
        }
    }

    /// Stops the peer from sending with `code` now, and not when dropped.
    pub(crate) fn stop(mut self, code: ErrorCode) {
        self.stop_borrowed(code);
    }

    /// Stop while the frame payload still holds the stream. Neither a
    /// later stop nor dropping the request may issue a second STOP_SENDING.
    pub(crate) fn stop_borrowed(&mut self, code: ErrorCode) {
        if self.on_drop.take().is_some()
            && let Some(stream) = self.stream.as_mut()
        {
            stream.stop_sending(code);
        }
    }

    /// Stops the peer with `code` when dropped, if it is to be stopped.
    pub(crate) const fn stop_on_drop_with(&mut self, code: ErrorCode) {
        if self.on_drop.is_some() {
            self.on_drop = Some(code);
        }
    }

    /// Does what dropping this does, once, and keeps the stream.
    pub(crate) fn stop_as_dropped(&mut self) {
        if let Some(on_drop) = self.on_drop {
            self.stop_borrowed(on_drop);
        }
    }

    /// Gives the stream up without stopping the peer: it sent all it had, or
    /// the connection is closing.
    pub(crate) fn done(mut self) {
        self.done_borrowed();
    }

    /// Does what [`done`](Self::done) does while the frame payload still
    /// holds the stream.
    pub(crate) const fn done_borrowed(&mut self) {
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

impl<S: ReceiveStream, P: Position> Drop for StoppedOnDrop<S, P> {
    fn drop(&mut self) {
        self.stop_as_dropped();
    }
}

impl<S: ReceiveStream, P: Position> Receiver for StoppedOnDrop<S, P> {
    type Family = Codeless<S::Family, P>;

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
