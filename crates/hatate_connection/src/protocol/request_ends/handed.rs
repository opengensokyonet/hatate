//! The ends of a request stream that its reader and its writer give up, on a
//! connection that keeps a share of both.
//!
//! The QUIC layer ends a direction that was let go when its last share is
//! dropped, and the connection has one. So these ends can neither be cloned
//! nor taken apart: dropping one tells the connection, which drops its
//! share.
use core::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use hatate_wire::error_code::ErrorCode;
use nitori_call::{Receiver, ReceiverFamily};
use sakuya_var_int::VarInt;

use crate::{
    SharedConnection,
    message::CloseSideOnDrop,
    quic::{
        AbortReading, FinishSending, PeerResetCode, PeerStopCode, RequirePrefix, ResetReceived,
        ResetStream, ResetStreamAt, StopSending, StreamId, StreamIdentity,
    },
    state::{RequestReceiveEnd, RequestSendEnd},
};

/// The receiving end of a request stream that its reader gave up
/// ([`RequestStreamReader::into_stream`](crate::RequestStreamReader::into_stream)),
/// on a connection that aborts requests, such as one with HTTP Datagrams.
///
/// It reads as the receiving end of the QUIC layer does. The connection
/// keeps a share of the stream, to abort the request
/// when a datagram comes for one without datagram semantics ([RFC 9297 §2]):
/// the reads fail then. Dropping it has the connection drop its share, and
/// the layer does what it does for a receiving end that is dropped. So that
/// it does, the stream cannot be cloned or taken out.
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
pub struct RequestReceiveStream<S: SharedConnection> {
    stream: RequestReceiveEnd<S::Composition>,
    /// Dropped after the stream.
    side: CloseSideOnDrop<S>,
}

impl<S: SharedConnection> RequestReceiveStream<S> {
    pub(super) const fn new(
        stream: RequestReceiveEnd<S::Composition>,
        side: CloseSideOnDrop<S>,
    ) -> Self {
        Self { stream, side }
    }
}

impl<S: SharedConnection> Unpin for RequestReceiveStream<S> {}

impl<S: SharedConnection> fmt::Debug for RequestReceiveStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestReceiveStream")
            .field("id", &self.stream_id())
            .finish_non_exhaustive()
    }
}

impl<S: SharedConnection> Receiver for RequestReceiveStream<S> {
    type Family = <RequestReceiveEnd<S::Composition> as Receiver>::Family;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        Pin::new(&mut self.get_mut().stream).view()
    }
}

impl<S: SharedConnection> StreamIdentity for RequestReceiveStream<S> {
    fn stream_id(&self) -> StreamId {
        self.stream.stream_id()
    }
}

impl<S: SharedConnection> StopSending for RequestReceiveStream<S> {
    fn stop_sending(&mut self, code: ErrorCode) {
        self.stream.stop_sending(code);
    }
}

impl<S: SharedConnection> AbortReading for RequestReceiveStream<S> {
    fn abort_reading(&mut self, code: ErrorCode) {
        let Ok(()) = self.side.close_after(|| {
            self.stream.abort_reading(code);
            Ok::<_, !>(())
        });
    }

    fn reading_ended(&self) -> bool {
        self.stream.reading_ended()
    }
}

impl<S: SharedConnection> ResetReceived for RequestReceiveStream<S> {
    type Error = <RequestReceiveEnd<S::Composition> as ResetReceived>::Error;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<Self::Error> {
        self.stream.poll_reset_received(cx)
    }
}

impl<S: SharedConnection, E> PeerResetCode<E> for RequestReceiveStream<S>
where
    RequestReceiveEnd<S::Composition>: PeerResetCode<E>,
{
    fn reset_code(error: &E) -> Option<ErrorCode> {
        <RequestReceiveEnd<S::Composition> as PeerResetCode<E>>::reset_code(error)
    }
}

/// The sending end of a request stream that its writer gave up
/// ([`RequestStreamWriter::into_send_stream`](crate::RequestStreamWriter::into_send_stream)),
/// on a connection that aborts requests, such as one with HTTP Datagrams.
///
/// It writes as the sending end of the QUIC layer does. The connection keeps
/// a share of the stream, to abort the request when a datagram comes for one
/// without datagram semantics ([RFC 9297 §2]): the stream is reset then, and
/// the writes fail. Dropping it has the connection drop its share, and the
/// layer does what it does for a sending end that is dropped. So that it
/// does, the stream cannot be cloned or taken out.
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
pub struct RequestSendStream<S: SharedConnection> {
    stream: RequestSendEnd<S::Composition>,
    /// Dropped after the stream.
    side: CloseSideOnDrop<S>,
}

impl<S: SharedConnection> RequestSendStream<S> {
    pub(super) const fn new(
        stream: RequestSendEnd<S::Composition>,
        side: CloseSideOnDrop<S>,
    ) -> Self {
        Self { stream, side }
    }
}

impl<S: SharedConnection> Unpin for RequestSendStream<S> {}

impl<S: SharedConnection> fmt::Debug for RequestSendStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestSendStream")
            .field("id", &self.stream_id())
            .finish_non_exhaustive()
    }
}

impl<S: SharedConnection> Receiver for RequestSendStream<S> {
    type Family = <RequestSendEnd<S::Composition> as Receiver>::Family;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        Pin::new(&mut self.get_mut().stream).view()
    }
}

impl<S: SharedConnection> StreamIdentity for RequestSendStream<S> {
    fn stream_id(&self) -> StreamId {
        self.stream.stream_id()
    }
}

impl<S: SharedConnection> FinishSending for RequestSendStream<S> {
    type Error = <RequestSendEnd<S::Composition> as FinishSending>::Error;

    fn finish(&mut self) -> Result<(), Self::Error> {
        self.side.close_after(|| self.stream.finish())
    }
}

impl<S: SharedConnection> ResetStream for RequestSendStream<S> {
    fn reset(&mut self, code: ErrorCode) {
        let Ok(()) = self.side.close_after(|| {
            self.stream.reset(code);
            Ok::<_, !>(())
        });
    }
}

impl<S: SharedConnection> ResetStreamAt for RequestSendStream<S>
where
    RequestSendEnd<S::Composition>: ResetStreamAt,
{
    type ResetError = <RequestSendEnd<S::Composition> as ResetStreamAt>::ResetError;

    fn reset_stream_at(
        &mut self,
        code: ErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), Self::ResetError> {
        self.side
            .close_after(|| self.stream.reset_stream_at(code, reliable_size))
    }
}

impl<S: SharedConnection> RequirePrefix for RequestSendStream<S>
where
    RequestSendEnd<S::Composition>: RequirePrefix,
{
    type PrefixOptions = <RequestSendEnd<S::Composition> as RequirePrefix>::PrefixOptions;
    type PrefixError = <RequestSendEnd<S::Composition> as RequirePrefix>::PrefixError;

    fn require_prefix(&mut self, end: VarInt) -> Result<(), Self::PrefixError> {
        self.stream.require_prefix(end)
    }
}

impl<S: SharedConnection, E> PeerStopCode<E> for RequestSendStream<S>
where
    RequestSendEnd<S::Composition>: PeerStopCode<E>,
{
    fn stop_code(error: &E) -> Option<ErrorCode> {
        <RequestSendEnd<S::Composition> as PeerStopCode<E>>::stop_code(error)
    }
}
