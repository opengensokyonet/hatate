//! The sending end of a stream.
use core::{
    future::Future as _,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use std::sync::{Arc, OnceLock};

use bytes::Buf;
use hatate_connection::quic::{
    Committed, CommittedEnd, FinishSending, LocalFinalSize, PeerStopCode, RequirePrefix,
    ResetStream, ResetStreamAt, StreamId, StreamIdentity,
};
use hatate_wire::error_code::ErrorCode;
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::{Filled, LentBuffer, Write, WriteLent, WriteLentResult, WriteSegment};
use nitori_sync::{IntoShared, IsExclusive, SatisfiesShare};
use sakuya_connection::{
    prelude::{self as sakuya, CloseStream, StreamSendOptions},
    v1::application_handles::stream::{AllAcknowledgedError, StreamWriter},
};
use sakuya_connection_reset_stream_at as reliable;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    send::{StreamResetError, finish::CloseError, write::WriteError},
    send_options::SendOptions,
    waker_registration::WakerRegistration,
};
use sakuya_var_int::VarInt;
use snafu::{ResultExt as _, Snafu};

use crate::codes::{application_code, http3_code, stream_id};

/// A stream's writer as the sending end an HTTP/3 connection writes.
pub struct SendAdapter<E: StreamSendOptions> {
    writer: StreamWriter<E>,
    /// The wait of `poll_committed`, which each clone has for itself.
    committed: Option<WakerRegistration>,
    /// The acknowledged end, once a handle was told it: sakuya can forget it
    /// with the layer. Handles have it in common from `into_shared` on.
    end: Option<Arc<OnceLock<CommittedEnd>>>,
}

impl<E: StreamSendOptions> SendAdapter<E> {
    pub(crate) const fn new(writer: StreamWriter<E>) -> Self {
        Self {
            writer,
            committed: None,
            end: None,
        }
    }
}

impl<E: StreamSendOptions> Clone for SendAdapter<E>
where
    StreamWriter<E>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            end: self.end.clone(),
            ..Self::new(self.writer.clone())
        }
    }
}

impl<E: StreamSendOptions> core::fmt::Debug for SendAdapter<E>
where
    StreamWriter<E>: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SendAdapter")
            .field("writer", &self.writer)
            .finish_non_exhaustive()
    }
}

/// The view is that of the writer of sakuya, for a whole poll: short writes
/// through it go to the stream together, when it is dropped at the latest. If
/// the stream ends before that, they are lost though they were reported as
/// written, and the next write or `finish` tells why.
impl<E: StreamSendOptions> ReceiverFamily for SendAdapter<E>
where
    StreamWriter<E>: ReceiverFamily,
{
    type ReceiverView<'visit>
        = <StreamWriter<E> as ReceiverFamily>::ReceiverView<'visit>
    where
        Self: 'visit;
}

impl<E: StreamSendOptions> Receiver for SendAdapter<E>
where
    StreamWriter<E>: Receiver<Family = StreamWriter<E>> + ReceiverFamily + Unpin,
{
    type Family = Self;

    fn view<'visit>(self: Pin<&'visit mut Self>) -> <Self as ReceiverFamily>::ReceiverView<'visit>
    where
        Self: 'visit,
    {
        Pin::new(&mut self.get_mut().writer).view()
    }
}

/// A write to a stream, or its end, fails.
///
/// `R` is the reason of a write limit, `C` this endpoint's reason for closing.
#[derive(Debug, Snafu)]
pub enum SendStreamError<R, C>
where
    WriteError<R, C>: core::error::Error + 'static,
    CloseError<C>: core::error::Error + 'static,
{
    /// The stream took no bytes.
    #[snafu(display("cannot write to the stream"))]
    Write {
        /// Why.
        source: WriteError<R, C>,
    },
    /// The stream could not be ended.
    #[snafu(display("cannot end the stream"))]
    Finish {
        /// Why.
        source: CloseError<C>,
    },
}

impl<R, C> SendStreamError<R, C>
where
    WriteError<R, C>: core::error::Error + 'static,
    CloseError<C>: core::error::Error + 'static,
{
    /// The code of the peer's first STOP_SENDING, if the stream was reset for
    /// it. `None` for every other failure, also a reset this endpoint asked
    /// for itself.
    pub fn stop_sending_code(&self) -> Option<ErrorCode> {
        let reset = match self {
            Self::Write {
                source: WriteError::Reset { source },
            }
            | Self::Finish {
                source: CloseError::AlreadyReset { source },
            } => source,
            _ => return None,
        };
        match reset {
            StreamResetError::ForStopSending {
                stop_sending_code, ..
            } => Some(http3_code(*stop_sending_code)),
            StreamResetError::Local { .. } => None,
        }
    }
}

impl<E, O, R, C> Write<O> for SendAdapter<E>
where
    E: StreamSendOptions,
    StreamWriter<E>: Write<O, Error = WriteError<R, C>>,
    WriteError<R, C>: core::error::Error + 'static,
    CloseError<C>: core::error::Error + 'static,
{
    type Error = SendStreamError<R, C>;
    type Report = <StreamWriter<E> as Write<O>>::Report;

    fn poll_write<'visit, Input: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        input: &mut Input,
        options: &O,
    ) -> Poll<Result<Option<WriteSegment<Self::Report>>, Self::Error>>
    where
        Self: 'visit,
    {
        <StreamWriter<E> as Write<O>>::poll_write(host, cx, input, options)
            .map(|written| written.context(WriteSnafu))
    }
}

/// The storage is that of the writer of sakuya.
impl<E, O, R, C> WriteLent<O> for SendAdapter<E>
where
    E: StreamSendOptions,
    StreamWriter<E>: WriteLent<O, Error = WriteError<R, C>>,
    WriteError<R, C>: core::error::Error + 'static,
    CloseError<C>: core::error::Error + 'static,
{
    type Buffer<'l> = <StreamWriter<E> as WriteLent<O>>::Buffer<'l>;

    fn poll_write_lent<'visit, T, A, Fill>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<WriteLentResult<Self, O, T, A>>
    where
        Self: 'visit,
        Fill: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<Filled<T, O>, A>,
    {
        <StreamWriter<E> as WriteLent<O>>::poll_write_lent(host, cx, wanted, fill)
            .map(|written| written.context(WriteSnafu))
    }
}

impl<E: StreamSendOptions + sakuya::StreamIdAccess> StreamIdentity for SendAdapter<E> {
    fn stream_id(&self) -> StreamId {
        stream_id(self.writer.stream_id())
    }
}

impl<E, R, C> FinishSending for SendAdapter<E>
where
    E: StreamSendOptions + CloseStream<CloseCause = C>,
    StreamWriter<E>: Write<(), Error = WriteError<R, C>>,
    WriteError<R, C>: core::error::Error + 'static,
    CloseError<C>: core::error::Error + 'static,
{
    type Error = SendStreamError<R, C>;

    fn finish(&mut self) -> Result<(), Self::Error> {
        self.writer.close().context(FinishSnafu)
    }
}

impl<E: StreamSendOptions + sakuya::ResetStream> ResetStream for SendAdapter<E> {
    fn reset(&mut self, code: ErrorCode) {
        // It fails when the stream is over, or when it was reset with another
        // code before, which stays. With the same code it takes the place of a
        // reset that keeps a prefix.
        let _ = sakuya::ResetStream::reset(&mut self.writer, application_code(code));
    }
}

impl<E, R, C> PeerStopCode<SendStreamError<R, C>> for SendAdapter<E>
where
    E: StreamSendOptions,
    WriteError<R, C>: core::error::Error + 'static,
    CloseError<C>: core::error::Error + 'static,
{
    fn stop_code(error: &SendStreamError<R, C>) -> Option<ErrorCode> {
        error.stop_sending_code()
    }
}

impl<E: StreamSendOptions + IsExclusive> IsExclusive for SendAdapter<E> {
    fn is_exclusive(&self) -> bool {
        self.writer.is_exclusive()
    }
}

impl<R, E, F> IntoShared<R> for SendAdapter<E>
where
    E: StreamSendOptions + IntoShared<R, Shared = F>,
    F: StreamSendOptions,
    StreamWriter<E>: IntoShared<R, Shared = StreamWriter<F>>,
    SendAdapter<F>: SatisfiesShare<R>,
{
    type Shared = SendAdapter<F>;

    fn into_shared(self) -> Self::Shared {
        SendAdapter {
            end: Some(self.end.unwrap_or_default()),
            ..SendAdapter::new(self.writer.into_shared())
        }
    }
}

// ---- reliable resets ----

impl<E> ResetStreamAt for SendAdapter<E>
where
    E: StreamSendOptions + reliable::ResetStreamAt,
    reliable::ResetAtError<E::CloseCause>: core::error::Error + 'static,
{
    type ResetError = reliable::ResetAtError<E::CloseCause>;

    fn reset_stream_at(
        &mut self,
        code: ErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), Self::ResetError> {
        reliable::ResetStreamAt::reset_at(&mut self.writer, application_code(code), reliable_size)
    }
}

impl<E> RequirePrefix for SendAdapter<E>
where
    E: StreamSendOptions + reliable::required_prefix::RequirePrefix,
    E::Parameters: Default + 'static,
    E::Destination: Default + 'static,
    reliable::required_prefix::PrefixRequirementError<E::CloseCause>: core::error::Error + 'static,
{
    type PrefixOptions = SendOptions<E::Parameters, E::Destination>;
    type PrefixError = reliable::required_prefix::PrefixRequirementError<E::CloseCause>;

    fn require_prefix(&mut self, end: VarInt) -> Result<(), Self::PrefixError> {
        reliable::required_prefix::RequirePrefix::require_prefix(&mut self.writer, end)
    }
}

impl<E, C> SendAdapter<E>
where
    E: StreamSendOptions + CloseStream<CloseCause = C> + reliable::ResetStreamAt,
{
    /// Asks sakuya, which knows the end only until the layer ends.
    fn poll_acknowledged_end(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<CommittedEnd, LayerEndedError<C>>> {
        let acknowledged = reliable::ResetStreamAt::poll_reliable_acknowledged(
            &mut self.writer,
            &mut self.committed,
            cx,
        );
        let Poll::Ready(reliable_size) = acknowledged? else {
            return Poll::Pending;
        };
        // The size alone does not tell a normal end from a reset. The wait
        // for the whole stream does, and is over for either end by now.
        let whole = core::pin::pin!(self.writer.all_acknowledged()).poll(cx);
        debug_assert!(whole.is_ready(), "the acknowledged stream is over");
        whole.map(|end| match end {
            Ok(()) => Ok(CommittedEnd::Fin),
            Err(AllAcknowledgedError::Reset { source }) => Ok(CommittedEnd::Reset {
                code: http3_code(reset_code(source)),
                reliable_size,
            }),
            Err(AllAcknowledgedError::LayerEnded { source }) => Err(source),
        })
    }
}

/// An end that a handle was told stays known to it, and to every clone of a
/// shared one, after the layer ended. One that nobody asked for before may be
/// lost with the layer.
impl<E, C> Committed for SendAdapter<E>
where
    E: StreamSendOptions + CloseStream<CloseCause = C> + reliable::ResetStreamAt,
    LayerEndedError<C>: core::error::Error + 'static,
{
    type Error = LayerEndedError<C>;

    fn poll_committed(&mut self, cx: &mut Context<'_>) -> Poll<Result<CommittedEnd, Self::Error>> {
        let known = Arc::clone(self.end.get_or_insert_default());
        if let Some(end) = known.get() {
            return Poll::Ready(Ok(*end));
        }
        self.poll_acknowledged_end(cx).map(|end| match end {
            Ok(end) => Ok(*known.get_or_init(|| end)),
            // Another handle may have been told the end in the meantime.
            Err(ended) => known.get().copied().ok_or(ended),
        })
    }
}

impl<E, C> LocalFinalSize for SendAdapter<E>
where
    E: StreamSendOptions + sakuya::LocalFinalSize<CloseCause = C>,
    LayerEndedError<C>: core::error::Error + 'static,
{
    type Error = LayerEndedError<C>;

    fn poll_final_size(&mut self, cx: &mut Context<'_>) -> Poll<Result<VarInt, Self::Error>> {
        sakuya::LocalFinalSize::poll_final_size(&mut self.writer, cx)
    }
}

fn reset_code(reset: StreamResetError) -> sakuya_wire_v1::application_error::ApplicationErrorCode {
    match reset {
        StreamResetError::Local { reset_code, .. }
        | StreamResetError::ForStopSending { reset_code, .. } => reset_code,
    }
}
