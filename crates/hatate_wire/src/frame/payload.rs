//! The payload of a frame and the stream it is read from.
//!
//! [`FramePayload`] holds the stream and what is left of the payload, and
//! lends access limited to that rest ([`ProvideAccess`]): reads end at the
//! end of the payload, so whoever consumes it cannot read the next frame.
//! The limited stream passes on [`Read`] and [`ReadChunk`], and [`Skip`] where
//! the stream skips, and reports its exact remaining length ([`ExactLen`]). A
//! stream that ends inside the payload is a truncated frame
//! ([`PayloadError::Truncated`]), not an early EOF.
//!
//! The payload keeps the poison state of the [`Whole`] values read from it
//! ([`PoisonState`]). Reads, skips, and the length and end queries through the
//! limited stream are refused while a value stopped midway: a read fails with
//! [`PayloadError::Interrupted`], whose `source` is the [`PoisonError`],
//! and the length and end queries fail with the bare [`PoisonError`]. The
//! refusal lasts until [`FramePayload::finish`] or
//! [`FrameStream::next_frame`](crate::stream::FrameStream::next_frame)
//! skips the rest.
//!
//! [`FramePayload::finish`] skips what is left and gives the stream back at
//! the frame boundary. A payload dropped without it leaves the stream inside
//! the payload; to read frame after frame, read them on a
//! [`FrameStream`](crate::stream::FrameStream), which skips for itself.
use super::codec::DecodeToEndError;
use crate::{
    error_code::{ErrorCode, ErrorCodeOf},
    poisonable::PoisonableError,
};
use bytes::{Buf, BufMut};
use core::{
    borrow::BorrowMut,
    future::Future,
    marker::PhantomData,
    num::{NonZeroU64, NonZeroUsize},
    pin::Pin,
    task::{Context, Poll, ready},
};
use nitori_call::{
    AccessMode, AccessOperation, AccessPlan, Lent, ProvideAccess, Receiver, ReceiverAccess,
    ReceiverFamily, ViewProjection, project_access,
};
use nitori_codec::{DecodeFrom, Poison, PoisonError, PoisonState, Whole, staged::MapIo};
use nitori_io::{
    AtEnd, ChunkSegment, ExactLen, Infinite, Min, Read, ReadChunk, ReadSegment, Skip, prelude::*,
};
use snafu::Snafu;

pin_project_lite::pin_project! {
    /// The payload of a frame ([RFC 9114 §7.1]): the stream `S` it is read
    /// from, at a point inside the payload, and an owned or borrowed limit
    /// `B` holding what is left of the payload.
    ///
    /// It lends access limited to the rest of the payload. [`finish`](Self::finish)
    /// skips what is left and gives `S` back at the frame boundary;
    /// [`into_source`](Self::into_source) gives it back when nothing is left.
    /// Dropped without either, it leaves the stream inside the payload.
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    #[must_use = "a payload not finished leaves its stream inside the payload"]
    #[derive(Debug)]
    pub struct FramePayload<S, B = PayloadLimit> {
        #[pin]
        io: S,
        limit: B,
    }

}

impl<S> FramePayload<S> {
    /// The payload of `length` bytes that `io` is at the start of.
    pub(crate) const fn new(io: S, length: u64) -> Self {
        Self {
            io,
            limit: PayloadLimit::new(length),
        }
    }
}

impl<'a, S> FramePayload<S, &'a mut PayloadLimit> {
    pub(crate) const fn borrowing(io: S, limit: &'a mut PayloadLimit) -> Self {
        Self { io, limit }
    }
}

impl<S, B: BorrowMut<PayloadLimit>> FramePayload<S, B> {
    /// The bytes of the payload not yet consumed.
    pub fn remaining(&self) -> u64 {
        self.limit.borrow().remaining()
    }

    /// Whether a read found the stream ended inside the payload
    /// ([`PayloadError::Truncated`]), which on a stream that ended cleanly is
    /// a connection error of type H3_FRAME_ERROR ([RFC 9114 §7.1]). It stays
    /// so after later reads fail with [`PayloadError::Failed`].
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    pub fn truncated(&self) -> bool {
        self.limit.borrow().read.state == ReadState::Truncated
    }

    /// The stream, at the frame boundary, if nothing of the payload is left
    /// and reading it has not failed; otherwise the payload itself.
    ///
    /// # Errors
    ///
    /// The payload, when bytes of it are left or reading it failed.
    pub fn into_source(self) -> Result<S, Self> {
        let limit = self.limit.borrow();
        if limit.remaining() == 0 && limit.read.state == ReadState::Open {
            Ok(self.io)
        } else {
            Err(self)
        }
    }

    /// Skips what is left of the payload and gives the stream back at the
    /// frame boundary.
    ///
    /// A call dropped before it completes resumes where it stopped: the
    /// payload counts what it skipped.
    ///
    /// # Errors
    ///
    /// [`PayloadError`] when the stream fails or ends inside the payload,
    /// or reading it had already failed; the stream is then inside the
    /// payload and is not given back.
    pub async fn finish<How: AccessMode, E>(mut self) -> Result<S, PayloadError<E>>
    where
        for<'a> Finish<'a>: AccessOperation<S, How, Output = Result<(), PayloadError<E>>>,
    {
        Finish(self.limit.borrow_mut()).run_on(&mut self.io).await?;
        Ok(self.io)
    }

    /// Reads a value of the payload, such as a field of a frame.
    ///
    /// The value is read as a [`Whole`]: if it stops after it read some of
    /// its bytes, other reads on that payload fail with
    /// [`PayloadError::Interrupted`]. The unread bytes can still be
    /// skipped ([`finish`](Self::finish),
    /// [`FrameStream::next_frame`](crate::stream::FrameStream::next_frame)).
    /// A decoding dropped before its first byte can be retried.
    ///
    /// # Errors
    ///
    /// The value's error.
    pub fn decode<'a, V, How: AccessMode>(
        &'a mut self,
    ) -> impl Future<Output = <DecodePayloadValue<'a, V> as AccessOperation<S, How>>::Output>
    where
        DecodePayloadValue<'a, V>: AccessOperation<S, How>,
    {
        DecodePayloadValue {
            limit: self.limit.borrow_mut(),
            value: PhantomData,
        }
        .run_on(&mut self.io)
    }

    /// Reads a value of the payload as [`decode`](Self::decode) does, which
    /// must take all of what is left of it, such as the integer of a GOAWAY.
    ///
    /// # Errors
    ///
    /// [`DecodeToEndError`]: the value's error, or bytes of the payload
    /// left after it.
    pub fn decode_to_end<'a, V, How: AccessMode>(
        &'a mut self,
    ) -> impl Future<Output = <DecodeToEnd<'a, V> as AccessOperation<S, How>>::Output>
    where
        DecodeToEnd<'a, V>: AccessOperation<S, How>,
    {
        DecodeToEnd::<V>::new(self.limit.borrow_mut()).run_on(&mut self.io)
    }
}

impl<S, B> MapIo for FramePayload<S, B> {
    type Io = S;
    type With<U> = FramePayload<U, B>;

    fn map_io<U>(self, f: impl FnOnce(S) -> U) -> Self::With<U> {
        FramePayload {
            io: f(self.io),
            limit: self.limit,
        }
    }
}

/// A payload held with its stream receives through the stream, limited to
/// the rest of the payload.
impl<S: Receiver, B: BorrowMut<PayloadLimit>> Receiver for FramePayload<S, B> {
    type Family = PayloadSource<S::Family>;

    fn view<'a>(self: Pin<&'a mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'a>
    where
        Self::Family: 'a,
    {
        let this = self.project();
        PayloadView {
            parent: this.io.view(),
            state: &mut this.limit.borrow_mut().read,
        }
    }
}

impl<S: ReceiverAccess, B: BorrowMut<PayloadLimit>> ProvideAccess for FramePayload<S, B> {
    type AccessFamily = PayloadSource<Lent<S::Family>>;
    type Lentness = S::Lentness;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        self.limit.borrow_mut().access_plan(&mut self.io)
    }
}

/// Skips the unread bytes of a frame payload.
pub struct Finish<'a>(&'a mut PayloadLimit);

impl<S> AccessOperation<S> for Finish<'_>
where
    S: ReceiverAccess<Family: Skip<Count: Clone + Min<u64, Output = u64>>>,
    u64: Min<<S::Family as Skip>::Count, Output = <S::Family as Skip>::Count>,
    Infinite: Min<<S::Family as Skip>::Count, Output = <S::Family as Skip>::Count>,
{
    type Output = Result<(), PayloadError<<S::Family as Read>::Error>>;

    async fn run_on(self, io: &mut S) -> Self::Output {
        self.0.skip_to_end(io).await
    }
}

/// The operation behind [`FramePayload::decode`]: decodes one value of a
/// frame payload.
pub struct DecodePayloadValue<'a, V> {
    limit: &'a mut PayloadLimit,
    value: PhantomData<fn() -> V>,
}

impl<S, V, E> AccessOperation<S> for DecodePayloadValue<'_, V>
where
    S: ReceiverAccess,
    Whole<V>: for<'a> DecodeFrom<FramePayload<&'a mut S, &'a mut PayloadLimit>, Error = E>,
{
    type Output = Result<V, E>;

    async fn run_on(self, io: &mut S) -> Self::Output {
        let Whole(value) = Whole::<V>::decode_from(FramePayload::borrowing(io, self.limit)).await?;
        Ok(value)
    }
}

/// Decodes a value that must consume the rest of a frame payload.
pub struct DecodeToEnd<'a, V> {
    limit: &'a mut PayloadLimit,
    value: PhantomData<fn() -> V>,
}

impl<'a, V> DecodeToEnd<'a, V> {
    pub(super) fn new(limit: &'a mut PayloadLimit) -> Self {
        Self {
            limit,
            value: PhantomData,
        }
    }
}

impl<S, V, E> AccessOperation<S> for DecodeToEnd<'_, V>
where
    S: ReceiverAccess,
    Whole<V>: for<'a> DecodeFrom<FramePayload<&'a mut S, &'a mut PayloadLimit>, Error = E>,
{
    type Output = Result<V, DecodeToEndError<E>>;

    async fn run_on(self, io: &mut S) -> Self::Output {
        let Whole(value) = Whole::<V>::decode_from(FramePayload::borrowing(io, &mut *self.limit))
            .await
            .map_err(|source| DecodeToEndError::Value { source })?;
        match NonZeroU64::new(self.limit.remaining()) {
            None => Ok(value),
            Some(left) => Err(DecodeToEndError::Unread { left }),
        }
    }
}

/// What is left of the payload of a frame. A [`FramePayload`] keeps it
/// to limit reads through its [`PayloadSource`].
#[derive(Debug)]
pub struct PayloadLimit {
    read: PayloadRead,
}

impl PayloadLimit {
    /// A payload of `length` bytes.
    pub(crate) const fn new(length: u64) -> Self {
        Self {
            read: PayloadRead {
                remaining: length,
                state: ReadState::Open,
                poison: PoisonState::new(),
            },
        }
    }

    pub(crate) const fn remaining(&self) -> u64 {
        self.read.remaining
    }

    fn access_plan<'a, S: ReceiverAccess>(
        &'a mut self,
        io: &'a mut S,
    ) -> impl AccessPlan<'a, Family = PayloadSource<Lent<S::Family>>, Lentness = S::Lentness> {
        project_access::<_, PayloadProjection>(io, &mut self.read)
    }

    pub(crate) async fn skip_to_end<S>(
        &mut self,
        io: &mut S,
    ) -> Result<(), PayloadError<<S::Family as Read>::Error>>
    where
        S: ReceiverAccess<Family: Skip<Count: Clone + Min<u64, Output = u64>>>,
        u64: Min<<S::Family as Skip>::Count, Output = <S::Family as Skip>::Count>,
        Infinite: Min<<S::Family as Skip>::Count, Output = <S::Family as Skip>::Count>,
    {
        // The poison state starts over here, which goes beyond the letter of
        // `PoisonState` (it replaces the state only when `check` succeeds,
        // that is, when no value is midway). It is sound because this
        // function is the only reset and it takes the limit by `&mut self`:
        // the `FramePayload` and every `Whole` future borrowing the limit
        // are gone, so each value has ended (completed or failed) or has
        // been dropped, and none can go on with an identity the old poison state
        // handed out. A value left midway is thus no longer refused, and the
        // unread bytes it left can be skipped. Callers: `Finish` and
        // `FrameStream::next_frame`.
        self.read.poison = PoisonState::new();
        FramePayload::borrowing(io, self).skip_to_end().await
    }
}

#[derive(Debug)]
struct PayloadRead {
    remaining: u64,
    state: ReadState,
    /// The poison state of the [`Whole`] values read from the payload.
    poison: PoisonState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadState {
    Open,
    /// A read failed with the stream's own error.
    Failed,
    /// A read found the stream ended inside the payload.
    Truncated,
}

impl PayloadRead {
    /// Whether a read may go on: not after a failure, nor while the
    /// payload's [`Whole`] values refuse it.
    fn check_read<E>(&self) -> Result<(), PayloadError<E>> {
        match self.state {
            ReadState::Open => self.check_values(),
            ReadState::Failed | ReadState::Truncated => Err(PayloadError::Failed),
        }
    }

    /// Whether the payload's [`Whole`] values let the capability call in
    /// progress go on.
    fn check_values<E>(&self) -> Result<(), PayloadError<E>> {
        self.poison
            .check()
            .map_err(|source| PayloadError::Interrupted { source })
    }

    /// Takes `count` consumed bytes off the remaining length.
    fn consume(&mut self, count: usize) {
        // invariant: the parent's contract in `nitori_io` bounds a read by
        // the room of the destination and a chunk by the requested maximum,
        // and both were limited to the remaining length.
        self.remaining = u64::try_from(count)
            .ok()
            .and_then(|count| self.remaining.checked_sub(count))
            .expect("the parent delivered at most the remaining length");
    }

    fn poll<'v, F: Read + 'v, O: BufMut + ?Sized>(
        &mut self,
        parent: Pin<&mut F::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> PayloadPoll<F> {
        if let Err(error) = self.check_read() {
            return Poll::Ready(Err(error));
        }
        let Some(missing) = NonZeroU64::new(self.remaining) else {
            return Poll::Ready(Ok(None));
        };
        let empty = destination.remaining_mut() == 0;
        let allowed = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        let result = ready!(F::poll_read(parent, cx, &mut destination.limit(allowed)));
        match result {
            Ok(None) if !empty => {
                self.state = ReadState::Truncated;
                Poll::Ready(Err(PayloadError::Truncated { missing }))
            }
            Ok(None) => Poll::Ready(Ok(None)),
            Ok(Some(segment)) => {
                self.consume(segment.count.get());
                Poll::Ready(Ok(Some(segment)))
            }
            Err(source) => {
                self.state = ReadState::Failed;
                Poll::Ready(Err(PayloadError::Host { source }))
            }
        }
    }
}

type PayloadPoll<F> =
    Poll<Result<Option<ReadSegment<<F as Read>::Metadata>>, PayloadError<<F as Read>::Error>>>;

/// Failures reading a payload through [`FramePayload`].
#[derive(Debug, Snafu)]
pub enum PayloadError<E> {
    /// The stream ended inside the payload. On a stream that ended cleanly
    /// this is a connection error of type H3_FRAME_ERROR ([RFC 9114 §7.1]).
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    #[snafu(display("frame payload ended with {missing} bytes missing"))]
    Truncated {
        /// Bytes of the payload that did not arrive.
        missing: NonZeroU64,
    },
    /// The stream failed.
    #[snafu(display("could not read frame payload"))]
    Host {
        /// The stream's error.
        source: E,
    },
    /// Reading this payload has already failed.
    #[snafu(display("frame payload has already failed"))]
    Failed,
    /// A [`Whole`] value read from this payload stopped after it had read
    /// some of its bytes, or is still reading them: this read is not that
    /// value's. Once the value is gone, the rest of the payload can only be
    /// skipped, by [`FramePayload::finish`] or by reading the next frame of
    /// a [`FrameStream`](crate::stream::FrameStream).
    #[snafu(display("frame payload was left inside a value"))]
    Interrupted {
        /// Why the payload's values refused the read.
        source: PoisonError,
    },
}

impl<E> PayloadError<PoisonableError<E>> {
    /// The failure as one of the IO below the poisonable, or the refusal of
    /// the poison state.
    ///
    /// # Errors
    ///
    /// The refusal, when the failure is the poison state of the IO refusing.
    pub(crate) fn into_host(self) -> Result<PayloadError<E>, PoisonError> {
        Ok(match self {
            Self::Truncated { missing } => PayloadError::Truncated { missing },
            Self::Host { source } => PayloadError::Host {
                source: source.into_host()?,
            },
            Self::Failed => PayloadError::Failed,
            Self::Interrupted { source } => PayloadError::Interrupted { source },
        })
    }
}

/// H3_FRAME_ERROR when the stream ended inside the payload
/// ([RFC 9114 §7.1]); the code of the stream's own failure, such as
/// H3_CLOSED_CRITICAL_STREAM on a critical stream. `None` for a read after a
/// failure, whose first failure was already reported.
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for PayloadError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Truncated { .. } => Some(ErrorCode::H3_FRAME_ERROR),
            Self::Host { source } => source.error_code(),
            Self::Failed | Self::Interrupted { .. } => None,
        }
    }
}

/// The receiver family of a stream limited to a frame payload by a
/// [`PayloadLimit`].
pub struct PayloadSource<F>(PhantomData<fn(F) -> F>);

pin_project_lite::pin_project! {
    /// The view of a [`PayloadSource`]: the parent view, held by value, and
    /// the payload state.
    pub struct PayloadView<'v, F>
    where
        F: ReceiverFamily,
        F: 'v,
    {
        #[pin]
        parent: F::ReceiverView<'v>,
        state: &'v mut PayloadRead,
    }
}

impl<F: ReceiverFamily> ReceiverFamily for PayloadSource<F> {
    type ReceiverView<'v>
        = PayloadView<'v, F>
    where
        Self: 'v;
}

/// The payload keeps the poison state of the [`Whole`] values read from it; the
/// poison state does not pass on to the stream.
impl<F: ReceiverFamily> Poison for PayloadSource<F> {
    fn visit_poison_state<'v, R>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        visit: impl FnOnce(&mut PoisonState) -> R,
    ) -> R
    where
        Self: 'v,
    {
        visit(&mut view.project().state.poison)
    }
}

struct PayloadProjection;

impl<F: ReceiverFamily> ViewProjection<F> for PayloadProjection {
    type State = PayloadRead;
    type Family = PayloadSource<F>;

    fn project<'v>(parent: F::ReceiverView<'v>, state: &'v mut PayloadRead) -> PayloadView<'v, F>
    where
        F: 'v,
        Self::Family: 'v,
    {
        PayloadView { parent, state }
    }
}

// A short parent is a truncation error, so reading succeeds to EOF exactly
// when the rest of the payload has been read, even on a live stream.
impl<F: ReceiverFamily> AtEnd for PayloadSource<F> {
    type RemainderError = PoisonError;

    fn poll_at_end<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<bool, PoisonError>>
    where
        Self: 'v,
    {
        let state = view.project().state;
        Poll::Ready(state.poison.check().map(|()| state.remaining == 0))
    }
}

impl<F: ReceiverFamily> ExactLen for PayloadSource<F> {
    type Length = u64;

    fn poll_remaining_len<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<u64, PoisonError>>
    where
        Self: 'v,
    {
        let state = view.project().state;
        Poll::Ready(state.poison.check().map(|()| state.remaining))
    }
}

impl<F: Read> Read for PayloadSource<F> {
    type Error = PayloadError<F::Error>;
    type Metadata = F::Metadata;
    fn poll_read<'v, O: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> Poll<Result<Option<ReadSegment<F::Metadata>>, Self::Error>>
    where
        Self: 'v,
    {
        let view = host.project();
        view.state.poll::<F, O>(view.parent, cx, destination)
    }
}

impl<F: ReadChunk> ReadChunk for PayloadSource<F> {
    type Chunk = F::Chunk;
    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<F::Chunk, <F as Read>::Metadata>>, Self::Error>>
    where
        Self: 'v,
    {
        let view = host.project();
        let state = view.state;
        if let Err(error) = state.check_read() {
            return Poll::Ready(Err(error));
        }
        let Some(missing) = NonZeroU64::new(state.remaining) else {
            return Poll::Ready(Ok(None));
        };
        let allowed = usize::try_from(state.remaining)
            .ok()
            .and_then(NonZeroUsize::new)
            .map_or(maximum, |remaining| remaining.min(maximum));
        let result = ready!(F::poll_read_chunk(view.parent, cx, allowed));
        match result {
            Ok(Some(chunk)) => {
                state.consume(chunk.chunk.remaining());
                Poll::Ready(Ok(Some(chunk)))
            }
            Ok(None) => {
                state.state = ReadState::Truncated;
                Poll::Ready(Err(PayloadError::Truncated { missing }))
            }
            Err(source) => {
                state.state = ReadState::Failed;
                Poll::Ready(Err(PayloadError::Host { source }))
            }
        }
    }
}

/// The smaller of a caller's maximum and the rest of the payload, as one
/// maximum for the parent.
#[derive(Clone)]
struct PayloadMaximum<M>(M, u64);

impl<C, M: Min<C, Output = C>> Min<C> for PayloadMaximum<M>
where
    u64: Min<C, Output = C>,
{
    type Output = C;
    fn min(self, rhs: C) -> C {
        Min::min(self.0, Min::min(self.1, rhs))
    }
}

/// Skips within the payload, answering EOF at its end without polling the
/// stream, as reads do; a stream that ends inside the payload is a
/// truncated frame. Each skip is bounded by the rest of the payload, so the
/// count, in the stream's own `Count`, fits it.
impl<F: Skip> Skip for PayloadSource<F>
where
    F::Count: Clone + Min<u64, Output = u64>,
    u64: Min<F::Count, Output = F::Count>,
{
    type Count = F::Count;
    fn poll_skip<'v, M: Min<F::Count, Output = F::Count> + Clone>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<F::Count>, Self::Error>>
    where
        Self: 'v,
    {
        let view = host.project();
        let state = view.state;
        if let Err(error) = state.check_read() {
            return Poll::Ready(Err(error));
        }
        let Some(missing) = NonZeroU64::new(state.remaining) else {
            return Poll::Ready(Ok(None));
        };
        let result = ready!(F::poll_skip(
            view.parent,
            cx,
            PayloadMaximum(maximum, state.remaining)
        ));
        match result {
            Ok(Some(count)) => {
                // invariant: the stream skipped at most the rest of the
                // payload, so the minimum is the count itself. Reading
                // panics on a source that reports more than it was given;
                // here the minimum would hide it.
                debug_assert!(
                    Min::min(count.clone(), u64::MAX) <= state.remaining,
                    "the stream skipped more than the rest of the payload"
                );
                state.remaining -= Min::min(count.clone(), state.remaining);
                Poll::Ready(Ok(Some(count)))
            }
            Ok(None) => {
                state.state = ReadState::Truncated;
                Poll::Ready(Err(PayloadError::Truncated { missing }))
            }
            Err(source) => {
                state.state = ReadState::Failed;
                Poll::Ready(Err(PayloadError::Host { source }))
            }
        }
    }
}
