//! Temporary IO progress adapter, intended to move to nitori.
//!
//! Skipping is forwarded when the source's count implements
//! `Clone + Min<usize, Output = usize>`, which lets the adapter distinguish
//! a zero count from a skip that consumed bytes.

use bytes::{Buf, BufMut};
use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use nitori_call::{
    AccessPlan, Lent, ProvideAccess, Receiver, ReceiverAccess, ReceiverFamily, ViewProjection,
    project_access,
};
use nitori_io::{
    AtEnd, ChunkResult, ExactLen, Filled, LentBuffer, LentOutcome, Min, Read, ReadChunk,
    ReadResult, Skip, Write, WriteLent, WriteLentResult, WriteResult,
};

/// Tracks actual transfers and possible transfers during unwinding.
pub trait TrackProgress {
    /// A poll moved bytes or unwound before ruling out progress.
    /// This may run during unwinding and must not panic.
    fn progressed(&mut self);
}

// A normal poll reports its exact progress. An unwind can follow a partial
// transfer, including while inspecting the returned chunk or skip count.
struct Transfer<'a, P: TrackProgress + ?Sized> {
    tracker: &'a mut P,
    moved: bool,
}

impl<'a, P: TrackProgress + ?Sized> Transfer<'a, P> {
    fn begin(tracker: &'a mut P) -> Self {
        Self {
            tracker,
            moved: true,
        }
    }
}

impl<P: TrackProgress + ?Sized> Drop for Transfer<'_, P> {
    fn drop(&mut self) {
        if self.moved {
            self.tracker.progressed();
        }
    }
}

pin_project_lite::pin_project! {
    /// IO that reports each transfer or unwinding transfer poll to its tracker.
    pub struct Progress<'p, IO, P: ?Sized> {
        #[pin]
        io: IO,
        tracker: &'p mut P,
    }
}

impl<'p, IO, P: TrackProgress + ?Sized> Progress<'p, IO, P> {
    /// Wrap IO and borrow its progress tracker.
    pub const fn borrowing(io: IO, tracker: &'p mut P) -> Self {
        Self { io, tracker }
    }
}

/// The family of IO from `F` that reports progress to `P`.
pub struct Progressing<F, P: ?Sized>(PhantomData<fn(F) -> F>, PhantomData<P>);

impl<F: ReceiverFamily, P: TrackProgress + ?Sized> ReceiverFamily for Progressing<F, P> {
    type ReceiverView<'v>
        = Progress<'v, F::ReceiverView<'v>, P>
    where
        Self: 'v;
}

struct ProgressView<'p, P: ?Sized>(PhantomData<&'p mut P>);

impl<'p, F: ReceiverFamily, P: TrackProgress + ?Sized> ViewProjection<F> for ProgressView<'p, P> {
    // ViewProjection's state is Sized, even when the tracker itself is not.
    type State = &'p mut P;
    type Family = Progressing<F, P>;

    fn project<'v>(
        view: F::ReceiverView<'v>,
        tracker: &'v mut Self::State,
    ) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        F: 'v,
        Self::Family: 'v,
    {
        Progress::borrowing(view, tracker)
    }
}

impl<'p, R: Receiver, P: TrackProgress + ?Sized> Receiver for Progress<'p, R, P> {
    type Family = Progressing<R::Family, P>;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        let this = self.project();
        <ProgressView<'p, P> as ViewProjection<R::Family>>::project(this.io.view(), this.tracker)
    }
}

impl<'p, A: ReceiverAccess, P: TrackProgress + ?Sized> ProvideAccess for Progress<'p, A, P> {
    type AccessFamily = Progressing<Lent<A::Family>, P>;
    type Lentness = <A as ProvideAccess>::Lentness;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, ProgressView<'p, P>>(&mut self.io, &mut self.tracker)
    }
}

impl<F: Read, P: TrackProgress + ?Sized> Read for Progressing<F, P> {
    type Error = F::Error;
    type Metadata = F::Metadata;

    fn poll_read<'v, O: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        let this = host.project();
        let mut transfer = Transfer::begin(*this.tracker);
        let result = F::poll_read(this.io, cx, destination);
        transfer.moved = matches!(result, Poll::Ready(Ok(Some(_))));
        result
    }
}

impl<F: ReadChunk, P: TrackProgress + ?Sized> ReadChunk for Progressing<F, P> {
    type Chunk = F::Chunk;

    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        let this = host.project();
        let mut transfer = Transfer::begin(*this.tracker);
        let result = F::poll_read_chunk(this.io, cx, maximum);
        transfer.moved =
            matches!(&result, Poll::Ready(Ok(Some(segment))) if segment.chunk.has_remaining());
        result
    }
}

impl<F: Skip, P: TrackProgress + ?Sized> Skip for Progressing<F, P>
where
    F::Count: Clone + Min<usize, Output = usize>,
{
    type Count = F::Count;

    fn poll_skip<'v, M: Min<Self::Count, Output = Self::Count> + Clone>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<Self::Count>, Self::Error>>
    where
        Self: 'v,
    {
        let this = host.project();
        let mut transfer = Transfer::begin(*this.tracker);
        let result = F::poll_skip(this.io, cx, maximum);
        transfer.moved = matches!(&result, Poll::Ready(Ok(Some(count))) if Min::<usize>::min(count.clone(), 1) != 0);
        result
    }
}

impl<F: AtEnd, P: TrackProgress + ?Sized> AtEnd for Progressing<F, P> {
    type RemainderError = F::RemainderError;

    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        F::poll_at_end(host.project().io, cx)
    }
}

impl<F: ExactLen, P: TrackProgress + ?Sized> ExactLen for Progressing<F, P> {
    type Length = F::Length;

    fn poll_remaining_len<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Length, Self::RemainderError>>
    where
        Self: 'v,
    {
        F::poll_remaining_len(host.project().io, cx)
    }
}

impl<F: Write<O>, O, P: TrackProgress + ?Sized> Write<O> for Progressing<F, P> {
    type Error = F::Error;
    type Report = F::Report;

    fn poll_write<'v, I: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut I,
        options: &O,
    ) -> Poll<WriteResult<Self, O>>
    where
        Self: 'v,
    {
        let this = host.project();
        let mut transfer = Transfer::begin(*this.tracker);
        let result = F::poll_write(this.io, cx, input, options);
        transfer.moved = matches!(result, Poll::Ready(Ok(Some(_))));
        result
    }
}

impl<F: WriteLent<O>, O, P: TrackProgress + ?Sized> WriteLent<O> for Progressing<F, P> {
    type Buffer<'l> = F::Buffer<'l>;

    fn poll_write_lent<'v, T, A, Fill>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<WriteLentResult<Self, O, T, A>>
    where
        Self: 'v,
        Fill: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<Filled<T, O>, A>,
    {
        let this = host.project();
        let mut transfer = Transfer::begin(*this.tracker);
        let result = F::poll_write_lent(this.io, cx, wanted, fill);
        transfer.moved = matches!(result, Poll::Ready(Ok(Some(LentOutcome::Kept(_)))));
        result
    }
}

#[cfg(test)]
mod tests;
