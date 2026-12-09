//! An in-memory source of bytes that keeps the record of the [`Whole`]
//! values read from it, for tests of the code that reads frames.
//!
//! The frames of a stream are read as [`Whole`] values on a resource whose
//! family is [`Poison`]: [`RecordedSlice`] is such a resource. It gives its
//! bytes whole or a few at a time, as the test needs. [`BorrowedFrames`]
//! reads the first frame of a stream that a test borrows from its source.
//!
//! [`Whole`]: nitori_codec::Whole
use crate::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{codec::ReadFrameHeadError, set::FrameSetOn},
    stream::{FrameStream, FrameStreamParts, FrameStreamState, ReadFrameStream, kind::StreamKind},
};
use bytes::BufMut;
use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use nitori_call::{AccessMode, AccessOperation};
use nitori_codec::{Poison, PoisonError, PoisonState};
use nitori_io::{AtEnd, ChunkSegment, ExactLen, Min, Read, ReadChunk, ReadSegment, Skip};
use snafu::Snafu;

/// Why a read of a [`RecordedSlice`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum RecordedSliceError {
    /// The failure that [`failing_at`](RecordedSlice::failing_at) asked for.
    #[snafu(display("the source failed where it was asked to"))]
    Failed,
    /// A [`Whole`] value stopped midway on the source, or failed after it
    /// moved bytes: the source refuses the read.
    ///
    /// [`Whole`]: nitori_codec::Whole
    #[snafu(display("the source refused the read"))]
    Refused {
        /// Why the source refused.
        source: PoisonError,
    },
}

/// A source has no code of its own, whether it failed or refused.
impl ErrorCodeOf<ErrorCode> for RecordedSliceError {
    fn error_code(&self) -> Option<ErrorCode> {
        None
    }
}

/// A slice that is read as a stream, and keeps the record of the [`Whole`]
/// values read from it ([`PoisonState`]): once a read of one was dropped or
/// failed after a byte, every other read fails with
/// [`RecordedSliceError::Refused`].
///
/// It gives at most `chunk` bytes per read, skip or chunk. After
/// [`new`](Self::new) that is as many as asked; after
/// [`dribbling`](Self::dribbling) it answers `Pending` once before each of
/// them as well, so that every state a reader keeps across a suspension is
/// exercised, and after [`paced`](Self::paced) before every `period`-th one.
/// [`failing_at`](Self::failing_at) makes it fail once, and
/// [`with_metadata`](Self::with_metadata) gives each byte the metadata `M`.
/// It has [`Read`], [`ReadChunk`], [`Skip`], [`AtEnd`] and [`ExactLen`], each
/// checking the record first.
///
/// [`Whole`]: nitori_codec::Whole
#[derive(Debug)]
pub struct RecordedSlice<'a, M = ()> {
    input: &'a [u8],
    /// How many bytes were given or skipped.
    position: usize,
    chunk: usize,
    /// Every how many calls the call answers `Pending` once first; 0 for
    /// none.
    period: usize,
    /// How many calls ran.
    calls: usize,
    /// Whether the call in progress was answered `Pending`.
    waiting: bool,
    /// The position at which the next call fails, once.
    failure: Option<usize>,
    /// The metadata of the byte at a position.
    marks: fn(usize) -> M,
    record: PoisonState,
}

impl<'a> RecordedSlice<'a> {
    /// A source that gives `input` as fast as it is asked for.
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            position: 0,
            chunk: usize::MAX,
            period: 0,
            calls: 0,
            waiting: false,
            failure: None,
            marks: |_| (),
            record: PoisonState::new(),
        }
    }

    /// A source that gives `input` at most `chunk` bytes at a time, after a
    /// `Pending` before each.
    ///
    /// # Panics
    ///
    /// If `chunk` is zero.
    pub const fn dribbling(input: &'a [u8], chunk: usize) -> Self {
        Self::paced(input, chunk, 1)
    }

    /// A source that gives `input` at most `chunk` bytes at a time, after a
    /// `Pending` before every `period`-th call (none if `period` is 0).
    ///
    /// # Panics
    ///
    /// If `chunk` is zero.
    pub const fn paced(input: &'a [u8], chunk: usize, period: usize) -> Self {
        assert!(chunk > 0, "a dribble of nothing never ends");
        Self {
            chunk,
            period,
            ..Self::new(input)
        }
    }
}

impl<'a, M> RecordedSlice<'a, M> {
    /// The source, failing once, with [`RecordedSliceError::Failed`], at the
    /// first call after `position` bytes were given or skipped. A read or
    /// skip that would pass `position` stops there. The call after the
    /// failure goes on.
    #[must_use]
    pub const fn failing_at(mut self, position: usize) -> Self {
        self.failure = Some(position);
        self
    }

    /// The source, giving the byte at position `p` the metadata `marks(p)`.
    /// A segment has one metadata, so it gives one byte at a time.
    #[must_use]
    pub fn with_metadata<N>(self, marks: fn(usize) -> N) -> RecordedSlice<'a, N> {
        RecordedSlice {
            input: self.input,
            position: self.position,
            chunk: 1,
            period: self.period,
            calls: self.calls,
            waiting: self.waiting,
            failure: self.failure,
            marks,
            record: self.record,
        }
    }

    /// The bytes not yet read.
    pub const fn rest(&self) -> &'a [u8] {
        self.input
    }

    /// How many bytes at most the call that is about to run may give or
    /// skip, if it may run: `Err` if the record refuses it or the source is
    /// due to fail, `Ok(None)` if the call must answer `Pending` now.
    fn begin(&mut self, cx: &mut Context<'_>) -> Result<Option<usize>, RecordedSliceError> {
        self.record
            .check()
            .map_err(|source| RecordedSliceError::Refused { source })?;
        if self.period != 0 && !self.waiting && self.calls.is_multiple_of(self.period) {
            self.waiting = true;
            cx.waker().wake_by_ref();
            return Ok(None);
        }
        self.waiting = false;
        self.calls += 1;
        match self.failure {
            Some(at) if at == self.position => {
                self.failure = None;
                Err(RecordedSliceError::Failed)
            }
            Some(at) => Ok(Some(Ord::min(self.chunk, at - self.position))),
            None => Ok(Some(self.chunk)),
        }
    }

    /// Takes `count` bytes off the input.
    fn take(&mut self, count: usize) -> &'a [u8] {
        let (head, tail) = self.input.split_at(count);
        self.input = tail;
        self.position += count;
        head
    }
}

nitori_call::family_receiver!(impl ['a, M] for RecordedSlice<'a, M>);

/// The source keeps the record of the values read from it.
impl<M> Poison for RecordedSlice<'_, M> {
    fn visit_poison_state<'v, R>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        visit: impl FnOnce(&mut PoisonState) -> R,
    ) -> R
    where
        Self: 'v,
    {
        visit(&mut view.get_pin_mut().get_mut().record)
    }
}

impl<M> Read for RecordedSlice<'_, M> {
    type Error = RecordedSliceError;
    type Metadata = M;

    fn poll_read<'visit, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        dst: &mut B,
    ) -> Poll<Result<Option<ReadSegment<M>>, Self::Error>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let allowed = match this.begin(cx) {
            Err(error) => return Poll::Ready(Err(error)),
            Ok(None) => return Poll::Pending,
            Ok(Some(allowed)) => allowed,
        };
        let metadata = (this.marks)(this.position);
        let count = Ord::min(Ord::min(allowed, this.input.len()), dst.remaining_mut());
        dst.put_slice(this.take(count));
        Poll::Ready(Ok(
            NonZeroUsize::new(count).map(|count| ReadSegment { count, metadata })
        ))
    }
}

impl<'a, M> ReadChunk for RecordedSlice<'a, M> {
    type Chunk = &'a [u8];

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<&'a [u8], M>>, Self::Error>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let allowed = match this.begin(cx) {
            Err(error) => return Poll::Ready(Err(error)),
            Ok(None) => return Poll::Pending,
            Ok(Some(allowed)) => allowed,
        };
        if this.input.is_empty() {
            return Poll::Ready(Ok(None));
        }
        let metadata = (this.marks)(this.position);
        let count = Ord::min(Ord::min(allowed, this.input.len()), maximum.get());
        Poll::Ready(Ok(Some(ChunkSegment {
            chunk: this.take(count),
            metadata,
        })))
    }
}

impl<M> Skip for RecordedSlice<'_, M> {
    type Count = usize;

    fn poll_skip<'visit, N: Min<usize, Output = usize> + Clone>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: N,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let allowed = match this.begin(cx) {
            Err(error) => return Poll::Ready(Err(error)),
            Ok(None) => return Poll::Pending,
            Ok(Some(allowed)) => Min::min(maximum, allowed),
        };
        if allowed != 0 && this.input.is_empty() {
            return Poll::Ready(Ok(None));
        }
        let count = Ord::min(allowed, this.input.len());
        this.take(count);
        Poll::Ready(Ok(Some(count)))
    }
}

impl<M> AtEnd for RecordedSlice<'_, M> {
    type RemainderError = RecordedSliceError;

    fn poll_at_end<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<bool, RecordedSliceError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        Poll::Ready(
            this.record
                .check()
                .map(|()| this.input.is_empty())
                .map_err(|source| RecordedSliceError::Refused { source }),
        )
    }
}

impl<M> ExactLen for RecordedSlice<'_, M> {
    type Length = usize;

    fn poll_remaining_len<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<usize, RecordedSliceError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        Poll::Ready(
            this.record
                .check()
                .map(|()| this.input.len())
                .map_err(|source| RecordedSliceError::Refused { source }),
        )
    }
}

/// The frames of the stream of kind `K` in a connection whose list of parts
/// is `L`, read from a source that the stream borrows.
pub struct BorrowedFrames<L, K>(PhantomData<fn() -> (L, K)>);

impl<L: FrameSetOn<K>, K: StreamKind> BorrowedFrames<L, K> {
    /// Reads the first frame of the stream `io` at an endpoint of role
    /// `role` ([`FrameStream::read`]), and gives the stream at it, which
    /// borrows `io`. Returns `None` if the stream ends before the first byte.
    ///
    /// # Errors
    ///
    /// [`ReadFrameHeadError`], as for [`FrameStream::read`].
    pub async fn read<How: AccessMode, A, M, E>(
        io: &mut A,
        role: Role,
    ) -> Result<Option<FrameStream<L, K, &mut A, M>>, ReadFrameHeadError<E>>
    where
        ReadFrameStream<L, K, M>: AccessOperation<
                A,
                How,
                Output = Result<Option<FrameStreamState<L, K, M>>, ReadFrameHeadError<E>>,
            >,
    {
        let state = FrameStream::<L, K, A, M>::read::<How, E>(&mut *io, role).await?;
        Ok(state.map(|state| FrameStream::from_parts(FrameStreamParts { io, state })))
    }
}
