//! The sending end of a stream.
use core::{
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
    v1::application_handles::stream::{ConfirmedEnd, LocalSend, StreamWriter},
};
use sakuya_connection_reset_stream_at as reliable;
use sakuya_stream_reset_stream_at::send::ConfirmedResetAt;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    send::{StreamResetError, finish::CloseError, write::WriteError},
    send_options::SendOptions,
};
use sakuya_var_int::VarInt;
use snafu::{ResultExt as _, Snafu};

use crate::codes::{application_code, http3_code, stream_id};

/// A stream's writer as the sending end an HTTP/3 connection writes.
///
/// Only the result of `into_shared` is cloneable. An already shared input
/// remains ineligible for exclusive takeover, even after an upgrade.
pub struct SendAdapter<E: StreamSendOptions, const SHARED: bool = false> {
    admitted: bool,
    writer: StreamWriter<E>,
    /// Final size and confirmation share one wait in sakuya. Keep a separate
    /// share only while a final size observer is pending.
    size: Option<Box<StreamWriter<E>>>,
    /// The acknowledged end, once a handle was told it: sakuya can forget it
    /// with the layer. Handles have it in common from `into_shared` on.
    end: Option<Arc<OnceLock<CommittedEnd>>>,
}

impl<E: StreamSendOptions + IsExclusive> SendAdapter<E> {
    pub(crate) fn new(writer: StreamWriter<E>) -> Self {
        Self {
            admitted: writer.is_exclusive(),
            writer,
            size: None,
            end: None,
        }
    }
}

impl<E: StreamSendOptions> Clone for SendAdapter<E, true>
where
    StreamWriter<E>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            end: self.end.clone(),
            writer: self.writer.clone(),
            admitted: self.admitted,
            size: None,
        }
    }
}

impl<E: StreamSendOptions, const SHARED: bool> core::fmt::Debug for SendAdapter<E, SHARED>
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
impl<E: StreamSendOptions, const SHARED: bool> ReceiverFamily for SendAdapter<E, SHARED>
where
    StreamWriter<E>: ReceiverFamily,
{
    type ReceiverView<'visit>
        = <StreamWriter<E> as ReceiverFamily>::ReceiverView<'visit>
    where
        Self: 'visit;
}

impl<E: StreamSendOptions, const SHARED: bool> Receiver for SendAdapter<E, SHARED>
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

impl<E, O, R, C, const SHARED: bool> Write<O> for SendAdapter<E, SHARED>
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
impl<E, O, R, C, const SHARED: bool> WriteLent<O> for SendAdapter<E, SHARED>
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

impl<E: StreamSendOptions + sakuya::StreamIdAccess, const SHARED: bool> StreamIdentity
    for SendAdapter<E, SHARED>
{
    fn stream_id(&self) -> StreamId {
        stream_id(self.writer.stream_id())
    }
}

impl<E, R, C, const SHARED: bool> FinishSending for SendAdapter<E, SHARED>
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

impl<E: StreamSendOptions + sakuya::ResetStream, const SHARED: bool> ResetStream
    for SendAdapter<E, SHARED>
{
    fn reset(&mut self, code: ErrorCode) {
        // It fails when the stream is over, or when it was reset with another
        // code before, which stays. With the same code it takes the place of a
        // reset that keeps a prefix.
        let _ = sakuya::ResetStream::reset(&mut self.writer, application_code(code));
    }
}

impl<E, R, C, const SHARED: bool> PeerStopCode<SendStreamError<R, C>> for SendAdapter<E, SHARED>
where
    E: StreamSendOptions,
    WriteError<R, C>: core::error::Error + 'static,
    CloseError<C>: core::error::Error + 'static,
{
    fn stop_code(error: &SendStreamError<R, C>) -> Option<ErrorCode> {
        error.stop_sending_code()
    }
}

impl<E: StreamSendOptions, const SHARED: bool> IsExclusive for SendAdapter<E, SHARED> {
    fn is_exclusive(&self) -> bool {
        // Only application handles share the acknowledgement. The private
        // size observer cannot write or expose another handle.
        self.admitted
            && self
                .end
                .as_ref()
                .is_none_or(|end| Arc::strong_count(end) == 1)
    }
}

impl<R, E, F> IntoShared<R> for SendAdapter<E>
where
    E: StreamSendOptions + IntoShared<R, Shared = F>,
    F: StreamSendOptions,
    StreamWriter<E>: IntoShared<R, Shared = StreamWriter<F>>,
    SendAdapter<F, true>: SatisfiesShare<R>,
{
    type Shared = SendAdapter<F, true>;

    fn into_shared(self) -> Self::Shared {
        SendAdapter {
            end: Some(self.end.unwrap_or_default()),
            writer: self.writer.into_shared(),
            admitted: self.admitted,
            size: None,
        }
    }
}

// ---- reliable resets ----

impl<E, const SHARED: bool> ResetStreamAt for SendAdapter<E, SHARED>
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

impl<E, const SHARED: bool> RequirePrefix for SendAdapter<E, SHARED>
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

fn committed_end(end: ConfirmedEnd<ConfirmedResetAt>) -> CommittedEnd {
    match end {
        ConfirmedEnd::Fin => CommittedEnd::Fin,
        ConfirmedEnd::Reset(ConfirmedResetAt::Plain(code)) => CommittedEnd::Reset {
            code: http3_code(code),
            reliable_size: VarInt::ZERO,
        },
        ConfirmedEnd::Reset(ConfirmedResetAt::Reliable {
            code,
            reliable_size,
        }) => CommittedEnd::Reset {
            code: http3_code(code),
            reliable_size,
        },
    }
}

/// An end that a handle was told stays known to it, and to every clone of a
/// shared one, after the layer ended. One that nobody asked for before may be
/// lost with the layer.
impl<E, C, const SHARED: bool> Committed for SendAdapter<E, SHARED>
where
    E: StreamSendOptions + LocalSend<CloseCause = C, Reset = ConfirmedResetAt>,
    LayerEndedError<C>: core::error::Error + 'static,
{
    type Error = LayerEndedError<C>;

    fn poll_committed(&mut self, cx: &mut Context<'_>) -> Poll<Result<CommittedEnd, Self::Error>> {
        let known = self.end.get_or_insert_default();
        if let Some(end) = known.get() {
            return Poll::Ready(Ok(*end));
        }
        self.writer.poll_confirmed(cx).map(|end| match end {
            Ok(end) => Ok(*known.get_or_init(|| committed_end(end.end))),
            // Another handle may have been told the end in the meantime.
            Err(ended) => known.get().copied().ok_or(ended),
        })
    }
}

impl<E, C, const SHARED: bool> LocalFinalSize for SendAdapter<E, SHARED>
where
    E: StreamSendOptions + LocalSend<CloseCause = C>,
    StreamWriter<E>: Clone,
    LayerEndedError<C>: core::error::Error + 'static,
{
    type Error = LayerEndedError<C>;

    fn poll_final_size(&mut self, cx: &mut Context<'_>) -> Poll<Result<VarInt, Self::Error>> {
        let writer = self
            .size
            .get_or_insert_with(|| Box::new(self.writer.clone()));
        let result = writer.poll_final_size(cx);
        if result.is_ready() {
            self.size = None;
        }
        result
    }
}

impl<E: StreamSendOptions, const SHARED: bool> nitori_io::Flush for SendAdapter<E, SHARED>
where
    StreamWriter<E>: nitori_io::Flush,
{
    type Error = <StreamWriter<E> as nitori_io::Flush>::Error;
    fn poll_flush<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>>
    where
        Self: 'v,
    {
        <StreamWriter<E> as nitori_io::Flush>::poll_flush(host, cx)
    }
}
