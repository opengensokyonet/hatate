//! A single value lent by the reader. The application can keep it until
//! it has made its decision, without blocking the writer.
use super::super::{
    SessionEnd,
    running::{Life, Task},
};
use super::{
    NextEventError, Outcome, ReadTurn, ReceiveErrorOf, SessionReader, TerminatedSessionError,
    WebTransportConnection,
};
use bytes::BufMut;
use core::{
    fmt,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, ready},
};
use hatate_connection::{ContentSource, HttpReceive, ReadRequestStreamError, RequestStreamRole};
use hatate_wire_web_transport::WT_SESSION_GONE;
use nitori_call::{Receiver, ReceiverFamily, Segmented};
use nitori_io::{
    AtEnd, ChunkResult, Min, Read, ReadChunk, ReadResult, Skip,
    adapters::{Limited, ReadLimit},
};
use nitori_sync::Synchronization;
use sakuya_var_int::VarInt;
use snafu::Snafu;

/// Why the reader could not advance the current capsule value.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadCapsuleValueError<E> {
    /// The session was terminated during application processing.
    #[snafu(transparent)]
    Terminated {
        /// How it ended.
        source: TerminatedSessionError,
    },
    /// The DATA stream failed.
    #[snafu(display("could not read the capsule value"))]
    Read {
        /// The original failure of the reader.
        source: ReadRequestStreamError<E>,
    },
}

/// The bytes of one uninterpreted capsule. The caller must finish the
/// enclosing capsule explicitly, including after reading its final byte.
/// The reader never sees payload from the next capsule. A FIN before
/// the declared end terminates the session with [`SessionEnd::ReadFailed`].
/// The read loop receives [`NextEventError::Truncated`] once.
pub struct CapsuleValue<
    'a,
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: Synchronization,
> {
    owner: Option<&'a mut SessionReader<S, R, Y>>,
}

type Source<S, R> = Limited<ContentSource<S, R>, VarInt>;
type Payload<'a, S, R> = <Source<S, R> as ReceiverFamily>::ReceiverView<'a>;

impl<'a, S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization>
    CapsuleValue<'a, S, R, Y>
{
    pub(super) fn new(reader: &'a mut SessionReader<S, R, Y>) -> Self {
        Self {
            owner: Some(reader),
        }
    }
    /// Explicitly returns a payload that was taken out of its capsule.
    /// The driver will skip the remainder before reading the next header.
    pub fn finish(mut self) {
        if let Some(reader) = self.owner.take() {
            let _ = reader.0.visit_only(|work| {
                work.read = ReadTurn::Driver;
                work.waits.forget(Task::AdvanceData);
                work.waits.forget(Task::Reading);
                work.waits.wake(Task::Resident);
            });
        }
    }
}

// A synchronous application poll can unwind. Return its direction before
// acting on cancellation so another task never waits for a lost reader.
struct Reading<'a, S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> {
    owner: &'a SessionReader<S, R, Y>,
    input: Option<HttpReceive<S, R>>,
    unread: VarInt,
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> Drop
    for Reading<'_, S, R, Y>
{
    fn drop(&mut self) {
        if let Some(input) = self.input.take() {
            let _ = self.owner.0.visit(|work| {
                work.reader.returned(input);
                if matches!(work.life, Life::Live) {
                    work.interrupt(Outcome::End(SessionEnd::ReadCancelled), WT_SESSION_GONE);
                } else {
                    work.waits.wake(Task::Resident);
                }
            });
        }
    }
}

/// A call borrows only this entry. Each IO operation obtains and releases
/// the session state inside its own synchronous poll, before control
/// returns to application code. No tree component is lent to a decoder.
pub struct CapsuleValueView<
    'v,
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: Synchronization,
> {
    reader: &'v SessionReader<S, R, Y>,
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization>
    CapsuleValueView<'_, S, R, Y>
{
    fn with_payload<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(
            &mut Payload<'_, S, R>,
            &mut Context<'_>,
        ) -> Poll<Result<T, ReadRequestStreamError<ReceiveErrorOf<S>>>>,
    ) -> Poll<Result<T, ReadCapsuleValueError<ReceiveErrorOf<S>>>> {
        let mut loan = ready!(self.reader.0.read_only(
            |work| {
                if work.end().is_some() {
                    // A closing write or an outstanding poll can still
                    // affect the final result.
                    work.waits.wait(Task::Reading, cx.waker());
                    return Poll::Pending;
                }
                let ReadTurn::Taken = work.read else {
                    unreachable!("an application value holds the read turn")
                };
                let mut content = work.reader.content();
                if work.unread != VarInt::ZERO
                    && (work.waits.waits(Task::AdvanceData)
                        || ContentSource::<S, R>::next_segment(Pin::new(&mut content).as_ref())
                            .is_some())
                {
                    if !work.waits.waits(Task::AdvanceData) {
                        work.waits.wake(Task::Resident);
                    }
                    work.waits.wait(Task::AdvanceData, cx.waker());
                    return Poll::Pending;
                }
                work.waits.forget(Task::Reading);
                Poll::Ready(Ok(Reading {
                    owner: self.reader,
                    input: Some(work.reader.take_for_poll()),
                    unread: work.unread,
                }))
            },
            |out| {
                // A failure while the resident read the next DATA header is
                // the failure of this application read. Give it to one caller.
                if matches!(out, Outcome::Failure(NextEventError::Read { .. })) {
                    let Outcome::Failure(NextEventError::Read { source }) = out.take() else {
                        unreachable!("matched the saved read error")
                    };
                    Poll::Ready(Err(ReadCapsuleValueError::Read { source }))
                } else {
                    Poll::Ready(Err(TerminatedSessionError { end: out.end() }.into()))
                }
            },
        ))?;
        // Run the buffer and bound methods outside the shared borrow.
        // Neither the reader nor a reference into the tree escapes this poll.
        let result = {
            let input = loan.input.as_mut().expect("the poll owns the reader");
            let mut value = ReadLimit::borrowing(input.content_view(), &mut loan.unread);
            poll(&mut value, cx)
        };
        let ended = self.reader.0.visit(|work| {
            work.reader
                .returned(loan.input.take().expect("the poll returns the reader once"));
            work.unread = loan.unread;
            if let Life::Done(out) = &work.life {
                work.waits.wake(Task::Resident);
                return Some(out.end());
            }
            match &result {
                Poll::Pending => {
                    work.waits.wait(Task::Reading, cx.waker());
                    work.waits.left_in_layer(cx.waker());
                }
                Poll::Ready(Err(_)) if matches!(work.life, Life::Live) => {
                    work.interrupt(Outcome::End(SessionEnd::ReadFailed), WT_SESSION_GONE);
                }
                Poll::Ready(_) => {}
            }
            None
        })?;
        if result.is_pending()
            && let Some(end) = ended
        {
            return Poll::Ready(Err(TerminatedSessionError { end }.into()));
        }
        result.map_err(|source| ReadCapsuleValueError::Read { source })
    }
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> fmt::Debug
    for CapsuleValue<'_, S, R, Y>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapsuleValue").finish_non_exhaustive()
    }
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> Drop
    for CapsuleValue<'_, S, R, Y>
{
    fn drop(&mut self) {
        if let Some(reader) = self.owner.take() {
            let _ = reader.0.visit(|work| {
                work.waits.forget(Task::AdvanceData);
                work.waits.forget(Task::Reading);
                if work.end().is_none() {
                    work.interrupt(Outcome::End(SessionEnd::ReadCancelled), WT_SESSION_GONE);
                }
            });
        }
    }
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> ReceiverFamily
    for CapsuleValue<'_, S, R, Y>
{
    type ReceiverView<'v>
        = CapsuleValueView<'v, S, R, Y>
    where
        Self: 'v;
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> Receiver
    for CapsuleValue<'_, S, R, Y>
{
    type Family = Self;
    fn view<'v>(self: Pin<&'v mut Self>) -> CapsuleValueView<'v, S, R, Y>
    where
        Self: 'v,
    {
        CapsuleValueView {
            reader: self
                .get_mut()
                .owner
                .as_deref()
                .expect("only finish consumes the loan"),
        }
    }
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> Read
    for CapsuleValue<'_, S, R, Y>
{
    type Error = ReadCapsuleValueError<ReceiveErrorOf<S>>;
    type Metadata = <Source<S, R> as Read>::Metadata;
    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut CapsuleValueView<'v, S, R, Y>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        view.get_mut().with_payload(cx, |value, cx| {
            Source::<S, R>::poll_read(Pin::new(value), cx, destination)
        })
    }
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> ReadChunk
    for CapsuleValue<'_, S, R, Y>
{
    type Chunk = <Source<S, R> as ReadChunk>::Chunk;
    fn poll_read_chunk<'v>(
        view: Pin<&mut CapsuleValueView<'v, S, R, Y>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        view.get_mut().with_payload(cx, |value, cx| {
            Source::<S, R>::poll_read_chunk(Pin::new(value), cx, maximum)
        })
    }
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> Skip
    for CapsuleValue<'_, S, R, Y>
{
    type Count = <Source<S, R> as Skip>::Count;
    fn poll_skip<'v, M>(
        view: Pin<&mut CapsuleValueView<'v, S, R, Y>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<Self::Count>, Self::Error>>
    where
        Self: 'v,
        M: Min<Self::Count, Output = Self::Count> + Clone,
    {
        view.get_mut().with_payload(cx, |value, cx| {
            if **value.quota() == VarInt::ZERO {
                return Poll::Ready(Ok(None));
            }
            // Evaluate a caller-defined bound before borrowing the transport.
            let bound = Min::min(maximum, usize::MAX);
            Source::<S, R>::poll_skip(Pin::new(value), cx, bound)
        })
    }
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> AtEnd
    for CapsuleValue<'_, S, R, Y>
{
    type RemainderError = ReadCapsuleValueError<ReceiveErrorOf<S>>;
    fn poll_at_end<'v>(
        view: Pin<&mut CapsuleValueView<'v, S, R, Y>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        view.get_mut().with_payload(cx, |value, cx| {
            Source::<S, R>::poll_at_end(Pin::new(value), cx)
        })
    }
}
