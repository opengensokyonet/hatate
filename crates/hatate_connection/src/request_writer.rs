//! The sending end of a request stream, as the application holds it: the
//! frames of the message this endpoint sends on it, checked and encoded
//! ([`RequestStreamWriter`]).
//!
//! A writer takes HEADERS and DATA frames one at a time
//! ([`write_frame`](RequestStreamWriter::write_frame),
//! [`write_headers`](RequestStreamWriter::write_headers),
//! [`write_data`](RequestStreamWriter::write_data)). It writes what the
//! application cannot: it encodes the field section of a HEADERS frame with
//! QPACK, and holds what is written to the rules of HTTP/3 that its end of the
//! stream shows ([RFC 9114 §4.1], [RFC 9114 §4.2], [RFC 9114 §4.3]), so that
//! what it writes does not break those rules, or it writes nothing. The
//! rules that need more than the frames of the stream, the sizes that the
//! peer allows and the lengths of the content, are listed in
//! [`RequestStreamWriter`].
//!
//! - [`error`]: why a frame could not be written.
//! - `checks`: the rules a writer holds what it writes to.
//! - `data_frame_writer`: the sink a writer lends to write DATA frames from
//!   bytes the application buffers ([`DataFrameWriter`]).
//!
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
//! [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
//! [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
mod checks;
mod data;
mod data_frame_writer;
mod error;
pub mod frame;
mod headers;
#[cfg(test)]
mod tests;

use core::task::Context;

use hatate_wire::{
    error_code::ErrorCode,
    frame::codec::length_check::{FramePayloadSink, PayloadWriteLimit},
};
use nitori_call::{IntoReceiverAccess, ProvideAccess, ReceiverAccess, ReceiverSlot};
use nitori_codec::{EncodeInto, Widen};
use nitori_io::{AtEnd, ExactLen, calls::WriteAllError};
use sakuya_var_int::stream::WriteVarIntError;

use checks::Stage;
pub(crate) use checks::method_class;
pub use data_frame_writer::{DataFrameWriter, DataFramesSink, WriteDataFrame};
pub use error::{ConnectionSpecificFieldName, FinishRequestStreamError, WriteRequestStreamError};

use crate::{
    ConnectionHandle, Headers, LayerOf, PseudoHeaders, RequestStreamRole, Server, SharedConnection,
    error::{ConnectionEndedError, StreamWriteError},
    message::{Interrupted, SendEnd, SendFailure, SendFamily, SendStreamOf},
    protocol::{
        StreamSide,
        request_ends::{ReleasedSend, hand_send},
    },
    quic::{SendError, StreamId, StreamIdentity},
    request_record::{MethodClass, RequestRecord},
    waiting::Waiting,
};

/// Why writing an integer failed, as a failure of writing to the sending end.
fn var_int_failure<W>(error: WriteVarIntError<W>) -> SendFailure<W> {
    match error {
        WriteVarIntError::Receiver { source, .. } => SendFailure::Stream(source),
        // The sending end accepted nothing from a nonempty remainder, which a
        // sending end does not do: the frame is cut short, and nothing is
        // known of the stream.
        WriteVarIntError::WriteZero { .. } => SendFailure::Abandoned,
    }
}

/// What the payload of a DATA frame is written into: the sending end of the
/// stream of a writer, held to the length of the frame.
pub type DataPayloadSink<'s, 'a, S> =
    FramePayloadSink<&'a mut ReceiverSlot<'s, SendFamily<S>>, &'a mut PayloadWriteLimit>;

/// The sending end of a request stream: what this endpoint sends on it, as
/// frames ([RFC 9114 §4.1]).
///
/// It is the writing end of a client's request and of a server's response.
/// It writes the frames of the message in order, each an encoding of one
/// frame made convenient: [`write_headers`](Self::write_headers) encodes a
/// HEADERS frame, whose field section is encoded from [`Headers`], and
/// [`write_data`](Self::write_data) a DATA frame, whose payload is written
/// as it is. A client writes the head of the request, the DATA
/// frames, and the trailers; a server writes the informational responses, the
/// final response, the DATA frames and the trailers. [`finish`](Self::finish)
/// ends the message.
///
/// # Checks
///
/// A frame that breaks a rule is not written, and the writer is as it was:
///
/// - the order of the frames: the head first, the DATA frames after it, the
///   trailers last; only DATA frames follow the head of a CONNECT request,
///   and the successful response to one ([RFC 9114 §4.1],
///   [RFC 9114 §4.4]). The writer of a server
///   learns whether the request was a CONNECT from the reader of the same
///   stream, which tells it when it reads the head of the request;
/// - the pseudo-header fields are of the kind the position has: the head of a
///   request for a client, the head of a response for a server, the trailers
///   after the content, with none ([RFC 9114 §4.3]);
/// - no field that HTTP/3 does not carry: the connection-specific fields,
///   except `TE` with the only value `trailers` in a request ([RFC 9114
///   §4.2]). A head that was converted from one of `iku_semantics` has them
///   removed;
/// - no `:protocol` in a request, unless the peer enabled the extended
///   CONNECT ([RFC 8441 §3], [RFC 9220 §3]);
/// - no head of a request that a GOAWAY frame of the server turns away
///   ([RFC 9114 §5.2], [`WriteRequestStreamError::Goaway`]);
/// - no 101 response, which HTTP/3 does not have ([RFC 9114 §4.5]);
/// - the head makes a message that is not malformed by the rules that the
///   reader of the peer holds a head to, which are the rules that
///   [`RequestStreamReader`](crate::RequestStreamReader) applies to what it
///   reads, so far as they can be broken by the headers that [`Headers`]
///   holds: a Host field that is not valid, or that differs from
///   `:authority`; no `:authority` and no Host field in a request with the
///   scheme `http` or `https`; an empty Host field without `:authority`,
///   whatever the scheme; an empty `:path` in a request with the scheme
///   `http` or `https` or the method OPTIONS; a `:path` that starts with
///   `//` in a request without an authority ([RFC 3986 §3.3]); an authority without a port in
///   a CONNECT request ([RFC 9114 §4.3.1], [RFC 9114 §4.4]); a Content-Length field
///   that is not valid, in a request or a response ([RFC 9110 §8.6]); the
///   trailers do not have it checked, as the reader does not
///   ([`WriteRequestStreamError::Malformed`]).
///
/// The head is not checked against the size the peer allows with
/// SETTINGS_MAX_FIELD_SECTION_SIZE, which an endpoint SHOULD NOT exceed
/// ([RFC 9114 §4.2.2]); the octets of the DATA frames are not counted
/// against a Content-Length field of the head, and a response that has no
/// content (to a HEAD request, 204, 304) may be written with DATA frames:
/// what does not fit the Content-Length is malformed to the peer ([RFC 9114
/// §4.1.2]), and the rest is semantics of HTTP that the application keeps.
///
/// # Buffered DATA frames
///
/// [`data_frame_writer`](Self::data_frame_writer) lends a sink
/// ([`DataFrameWriter`]) that writes each payload lent to it as one DATA
/// frame, with the checks of [`write_data`](Self::write_data). The
/// application gives it to
/// [`UnitWriteBuffer::new`](nitori_io::adapters::UnitWriteBuffer::new) with
/// storage it owns, such as `[u8; N]`, whose length is the most a DATA frame
/// holds, and pins the buffer. The buffer copies what is written to it into
/// the storage, and writes the storage out as one DATA frame when it is full
/// and a write needs room, or when it is flushed and holds a byte; a flush of
/// an empty buffer writes no frame. It allocates nothing. Its writes and
/// flushes fail with [`WriteRequestStreamError`].
///
/// The bytes the buffer holds when it is dropped are not written: flush it
/// before. A buffer keeps its bytes when writing them out fails, and writes
/// them out again as a new frame on its next write or flush; the writer
/// refuses that frame with [`WriteRequestStreamError::Interrupted`] when the
/// failed one put out a part of itself, so that no frame follows the part
/// ([`WriteDataFrame`]). A buffer dropped while it was writing a frame out,
/// which a write or a flush that was dropped before it completed leaves,
/// abandons the writer as a dropped [`write_data`](Self::write_data) does
/// (see [Cancellation](#cancellation)). While the buffer lives it borrows the
/// writer; the frames written around it, by
/// [`write_frame`](Self::write_frame) and the others, follow the frames it
/// wrote out, in the order they were written.
///
/// # Malformed messages
///
/// The writer of a stream does not stop when the reader of the same stream
/// found the message of the peer malformed ([RFC 9114 §4.1.2]): that stops
/// reading only. What the application does then is its own: a server may
/// still write an error response ([RFC 9114 §4.1.2]), or
/// [`reset`](Self::reset) the stream.
///
/// # Dropping
///
/// Dropped before [`finish`](Self::finish), the writer resets the stream
/// with H3_REQUEST_CANCELLED: the message is not complete ([RFC 9114
/// §4.1.1]). [`reset`](Self::reset) does it with the code the application
/// chooses. A stream that a protocol part aborted for an HTTP datagram was
/// reset with H3_DATAGRAM_ERROR already, and neither changes that ([RFC 9297
/// §2]).
///
/// # Cancellation
///
/// A [`write_headers`](Self::write_headers) or
/// [`write_data`](Self::write_data) dropped before it completed may have
/// written part of a frame, and so may a [`WriteDataFrame`] dropped before it
/// completed: the writer is abandoned, and its later writes and flushes fail
/// with [`WriteRequestStreamError::Interrupted`]. It resets the stream when it
/// is dropped.
///
/// [RFC 3986 §3.3]: https://www.rfc-editor.org/rfc/rfc3986.html#section-3.3
/// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
/// [RFC 9110 §8.6]: https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
/// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
/// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
/// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
pub struct RequestStreamWriter<S: SharedConnection, R: RequestStreamRole> {
    stream: MessageWriter<S>,
    message: R::Outgoing,
}

/// DATA and finishing the stream depend on the message stage alone.
struct MessageWriter<S: SharedConnection> {
    connection: ConnectionHandle<S>,
    id: StreamId,
    /// The sending end of the stream, until the stream is given up.
    send: SendEnd<S>,
    stage: Stage,
}

/// Includes independent senders for this request, such as copies of
/// its HTTP datagram sender. The receiving side is independent.
impl<S: SharedConnection, R: RequestStreamRole> nitori_sync::IsExclusive
    for RequestStreamWriter<S, R>
{
    fn is_exclusive(&self) -> bool {
        crate::protocol::request_end_is_exclusive(
            self.stream.connection.shared(),
            self.stream.id,
            StreamSide::Send,
        )
    }
}

impl<S: SharedConnection, R: RequestStreamRole> RequestStreamWriter<S, R> {
    /// The writer of the stream `send` is the sending end of, for an
    /// endpoint in `role`.
    ///
    /// The two ends share the method of the request. A client's writer
    /// publishes it, and a server's writer reads it.
    pub(crate) fn new(shared: S, send: SendStreamOf<S>, _role: R, request: RequestRecord) -> Self {
        let id = send.stream_id();
        Self {
            message: R::Outgoing::default(),
            stream: MessageWriter {
                send: SendEnd::new(send, &shared, request),
                connection: ConnectionHandle::new(shared),
                id,
                stage: Stage::Head,
            },
        }
    }

    /// The identifier of the request stream ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    pub const fn id(&self) -> StreamId {
        self.stream.id
    }

    /// Whether this writer and `reader` were returned together by one call to
    /// [`ConnectionHandle::open_request`] or [`ConnectionHandle::accept_request`].
    ///
    /// The stream identifiers must match, and the ends must share the same
    /// request at this endpoint. Different connections can use the same
    /// stream identifier, even for requests with the same method.
    ///
    /// Ends from opposite roles cannot form a pair.
    ///
    /// ```compile_fail,E0308
    /// use hatate_connection::{
    ///     Client, RequestStreamReader, RequestStreamWriter, Server, SharedConnection,
    /// };
    /// fn pair<S: SharedConnection>(
    ///     writer: &RequestStreamWriter<S, Client>,
    ///     reader: &RequestStreamReader<S, Server>,
    /// ) -> bool {
    ///     writer.is_paired_with(reader)
    /// }
    /// ```
    pub fn is_paired_with(&self, reader: &crate::RequestStreamReader<S, R>) -> bool {
        self.stream.id == reader.id() && reader.shares_request(&self.stream.send.request)
    }

    /// Bind this request's notification channel to an installed protocol part.
    #[doc(hidden)]
    pub fn request_abort_handle<K>(
        &self,
        _: <K as crate::KeptOutside<S::Composition>>::Authority,
    ) -> crate::protocol::RequestAbortHandle
    where
        K: crate::RemainsOfPart + crate::KeptOutside<S::Composition>,
    {
        self.stream.send.request.abort_handle()
    }

    /// The connection handle of this request stream.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        &self.stream.connection
    }

    /// Whether the writer is past the head of its message: a server's
    /// writer wrote the final response, and a client's the head of the
    /// request. For a protocol part that acts only before. Not stable.
    #[doc(hidden)]
    pub fn past_head(&self) -> bool {
        self.stream.stage != Stage::Head
    }

    /// Whether the request of the stream is an extended CONNECT request
    /// ([RFC 9220 §3]), as far as the two ends of the stream know: `false`
    /// until a server's reader read the head of the request, or a client's
    /// writer wrote it. For a protocol part that serves only extended
    /// CONNECT requests. Not stable.
    ///
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    #[doc(hidden)]
    pub fn request_is_extended_connect(&self) -> bool {
        // A client publishes its method before the first write so that the
        // reader can handle an early response. An interrupted HEADERS write
        // leaves it published, but cannot start an extended CONNECT session.
        (R::ROLE == hatate_wire::Role::Server || self.past_head())
            && matches!(
                self.stream.send.request.get(),
                Some(MethodClass::ExtendedConnect { .. })
            )
    }

    /// Whether the `:scheme` of the extended CONNECT request is `https`.
    /// Only consult this after checking the request form and completion.
    #[doc(hidden)]
    pub fn request_scheme_is_https(&self) -> bool {
        matches!(
            self.stream.send.request.get(),
            Some(MethodClass::ExtendedConnect { https: true, .. })
        )
    }

    /// Whether the extended CONNECT request has an `:authority`: a Host field
    /// does not count. Only consult this after checking the request form and
    /// completion.
    #[doc(hidden)]
    pub fn request_has_authority(&self) -> bool {
        matches!(
            self.stream.send.request.get(),
            Some(MethodClass::ExtendedConnect {
                authority: true,
                ..
            })
        )
    }

    /// A content field of the extended CONNECT request, if present.
    /// Only consult this after checking the request form and completion.
    #[doc(hidden)]
    pub fn request_content_field(&self) -> Option<crate::protocol::ContentField> {
        match self.stream.send.request.get() {
            Some(MethodClass::ExtendedConnect { content, .. }) => content,
            _ => None,
        }
    }

    /// Writes one [`frame::Headers`] or [`frame::Data`] on this stream.
    ///
    /// The adapter selects the checks, encoding and error type. The input
    /// is consumed even on error. Pass a reference to keep the original
    /// headers available for a retry.
    ///
    /// # Errors
    ///
    /// See [`write_headers`](Self::write_headers) and
    /// [`write_data`](Self::write_data). Rejection by the frame checks
    /// leaves the writer ready to accept a different frame.
    pub async fn write_frame<F: frame::WriteFrame<S>>(&mut self, frame: F) -> Result<(), F::Error> {
        frame.write_to(self).await
    }

    /// Writes one DATA frame ([RFC 9114 §7.2.1]). Pass bytes directly, for
    /// example `write_data(bytes)` for a slice, array, `Vec<u8>`, `Bytes` or
    /// `BytesMut`. An existing access passes through unchanged. For a source,
    /// choose how to read it with [`Chunks`](nitori_codec::payload::Chunks),
    /// [`Fill`](nitori_codec::payload::Fill) or
    /// [`Buffered`](nitori_codec::payload::Buffered).
    ///
    /// As with `write_frame(frame::Data(payload))`, [`IntoReceiverAccess`]
    /// consumes the payload before the writer checks the message order.
    /// After the checks, the writer waits for the access's exact remaining
    /// length and uses it as the frame length. For an encodable value with
    /// [`KnownLen`](nitori_io::KnownLen), pass
    /// [`DirectAccess(value)`](nitori_call::DirectAccess) to use its encoded
    /// length.
    ///
    /// The writer does not count the octets against a Content-Length field
    /// of the head, nor refuse DATA in a response that has no content (to a
    /// HEAD request, 204, 304): keeping to both is the application's
    /// ([RFC 9114 §4.1.2], [RFC 9110 §9.3.2]).
    ///
    /// # Errors
    ///
    /// [`WriteRequestStreamError`], as for
    /// [`write_headers`](Self::write_headers). If the length query fails,
    /// the writer has written no bytes and can be used again. A failure
    /// while writing the payload cuts the frame short and abandons the writer.
    /// A write that waits for the payload, or for its length, fails when the
    /// connection ends. Once it has ended, a failure while writing the payload
    /// is reported as
    /// [`ConnectionEnded`](WriteRequestStreamError::ConnectionEnded).
    ///
    /// [RFC 9110 §9.3.2]: https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    ///
    /// [RFC 9114 §7.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1
    pub async fn write_data<P, O, E>(
        &mut self,
        payload: P,
    ) -> Result<
        (),
        WriteRequestStreamError<
            SendError<LayerOf<S::Choices>>,
            <<P::Access as ReceiverAccess>::Family as AtEnd>::RemainderError,
            E,
        >,
    >
    where
        P: IntoReceiverAccess,
        P::Access: ReceiverAccess<Family: ExactLen<Length: Widen<u64>>>,
        for<'s, 'a> P::Access: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
    {
        self.write_frame(frame::Data(payload)).await
    }

    /// Ends the message: the stream is finished, and the peer reads it to its
    /// end ([RFC 9114 §4.1]).
    ///
    /// It is synchronous for now, as [`FinishSending::finish`] is: it returns
    /// once the transport has taken the end of the stream, and not when the
    /// peer has read it.
    ///
    /// [`FinishSending::finish`]: crate::quic::FinishSending::finish
    ///
    /// # Errors
    ///
    /// [`FinishRequestStreamError`]: the message is not complete, which is
    /// the case for a client that wrote no request head and a server that
    /// wrote no final response ([RFC 9114 §4.1]), the stream cannot be
    /// written, or the writer was abandoned. The stream is then reset with
    /// H3_REQUEST_CANCELLED. Or the stream was aborted for an HTTP datagram
    /// ([`FinishRequestStreamError::DatagramWithoutSemantics`]), and is
    /// reset with H3_DATAGRAM_ERROR.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    pub fn finish(
        mut self,
    ) -> Result<(), FinishRequestStreamError<SendError<LayerOf<S::Choices>>>> {
        if let Some(reason) = self.stream.aborted() {
            return Err(FinishRequestStreamError::aborted(reason));
        }
        let MessageWriter {
            connection,
            mut send,
            stage,
            ..
        } = self.stream;
        if send.abandoned() {
            return Err(FinishRequestStreamError::Interrupted);
        }
        if stage == Stage::Head {
            return Err(FinishRequestStreamError::Incomplete);
        }
        if let Some(ended) = crate::message::connection_ended(connection.shared()) {
            return Err(ended.into());
        }
        send.finish().map_err(|failure| {
            // It may have failed because of an abort that came since. The end
            // is dropped after this, which would take the abort.
            match send
                .request
                .pending_abort(connection.shared(), StreamSide::Send)
            {
                Some(reason) => {
                    send.abort(reason);
                    FinishRequestStreamError::aborted(reason)
                }
                None => failure.into_error(connection.shared()),
            }
        })
    }

    /// Abandons the sending end of the stream with `code` ([RFC 9000 §3.5]),
    /// or with H3_DATAGRAM_ERROR when a protocol part aborted the stream for
    /// an HTTP datagram ([RFC 9297 §2]).
    ///
    /// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub fn reset(mut self, code: ErrorCode) {
        // An aborted end is reset already, and is not reset again.
        let _ = self.stream.aborted();
        self.stream.send.reset(code);
    }

    /// Gives the sending end up as it is, which the connection no longer
    /// checks: the rest is written to it as raw bytes, with the frames, and
    /// finished or reset by whoever holds it. What becomes of the stream when
    /// it is dropped is up to the QUIC layer.
    ///
    /// A writer that was abandoned gives the stream up inside a frame. A
    /// stream that a protocol part aborted for an HTTP datagram is given up
    /// reset with H3_DATAGRAM_ERROR ([RFC 9297 §2]).
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    ///
    /// It is the sending end of the QUIC layer, or a
    /// [`RequestSendStream`](crate::RequestSendStream) when the composition has
    /// a part that aborts requests, such as HTTP Datagrams.
    pub fn into_send_stream(mut self) -> ReleasedSend<S> {
        let _ = self.stream.aborted();
        let (stream, side) = self
            .stream
            .send
            .into_stream()
            // invariant: the stream is taken by the methods that consume the
            // writer, and this is another one.
            .expect("a writer that is not consumed has its stream");
        hand_send::<S>(stream, side)
    }
}

impl<S: SharedConnection> RequestStreamWriter<S, Server> {
    /// The final response status code accepted for writing, even when its
    /// HEADERS frame is not complete. For extensions; not stable.
    #[doc(hidden)]
    pub const fn final_response_status(&self) -> Option<iku_semantics::status::StatusCode> {
        self.message.final_response
    }
}

impl<S: SharedConnection> MessageWriter<S> {
    /// Execute an outstanding abort, or repeat the earlier failure
    /// without resetting this direction again.
    fn aborted(&mut self) -> Option<crate::protocol::RequestAbort> {
        if let Some(reason) = self.send.aborted() {
            return Some(reason);
        }
        let reason = self
            .send
            .request
            .pending_abort(self.connection.shared(), StreamSide::Send)?;
        self.send.abort(reason);
        Some(reason)
    }

    /// The error of a write that failed with `failure`, which may be that of
    /// an abort that came since the write looked for one.
    fn failed<E>(&mut self, failure: SendFailure<SendError<LayerOf<S::Choices>>>) -> E
    where
        E: From<ConnectionEndedError>
            + From<StreamWriteError<SendError<LayerOf<S::Choices>>>>
            + Interrupted,
    {
        match self.aborted() {
            Some(reason) => E::aborted(reason),
            None => failure.into_error(self.connection.shared()),
        }
    }

    /// A write waits for the stream: an abort wakes its task. This is the
    /// abort, carried out, if one came before.
    fn waits(
        &mut self,
        waiting: &mut Waiting<S>,
        cx: &Context<'_>,
    ) -> Option<crate::protocol::RequestAbort> {
        waiting.on(self.connection.shared(), self.id, StreamSide::Send, cx);
        self.aborted()
    }

    /// A write waits, maybe for the application and not for the stream: an
    /// abort and the end of the connection wake its task. This is the error
    /// of the write if one of them came before, the abort carried out.
    fn payload_waits<E>(&mut self, waiting: &mut Waiting<S>, cx: &Context<'_>) -> Option<E>
    where
        E: From<ConnectionEndedError> + Interrupted,
    {
        let ended = waiting.write_on(self.connection.shared(), self.id, cx);
        if let Some(reason) = self.aborted() {
            return Some(E::aborted(reason));
        }
        let ended = ended?;
        // The stream cannot be written any more, and later writes tell the
        // end as well.
        self.send.complete();
        Some(ended.into())
    }

    /// The error of a write whose payload failed with `failure`: that of an
    /// abort, or the end of the connection, that came since the write looked
    /// for one, which fails the payload as well.
    fn payload_failed<E>(&mut self, failure: E) -> E
    where
        E: From<ConnectionEndedError> + Interrupted,
    {
        if let Some(reason) = self.aborted() {
            return E::aborted(reason);
        }
        let Some(ended) = crate::message::connection_ended(self.connection.shared()) else {
            return failure;
        };
        // The stream cannot be written any more, and later writes tell the
        // end as well.
        self.send.complete();
        ended.into()
    }

    async fn send_data<P, O, E>(
        &mut self,
        payload: P,
    ) -> Result<
        (),
        WriteRequestStreamError<
            SendError<LayerOf<S::Choices>>,
            <P::AccessFamily as AtEnd>::RemainderError,
            E,
        >,
    >
    where
        P: ProvideAccess<AccessFamily: ExactLen<Length: Widen<u64>>>,
        for<'s, 'a> P: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
    {
        data::send_data(self, payload).await.map(drop)
    }
}
