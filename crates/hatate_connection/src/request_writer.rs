//! The sending end of a request stream, as the application holds it: the
//! frames of the message this endpoint sends on it, checked and encoded
//! ([`RequestStreamWriter`]).
//!
//! A writer takes HEADERS and DATA frames one at a time
//! ([`write_headers`](RequestStreamWriter::write_headers),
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
//!
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
//! [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
//! [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
mod checks;
mod error;
#[cfg(test)]
mod tests;

use hatate_qpack::section::EncodeFieldSectionError;
use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{
        Frame, Http3FrameType, NewFrameError,
        codec::{
            EncodeFrameError,
            length_check::{FramePayloadSink, PayloadWriteLimit},
        },
    },
};
use nitori_call::{Receiver, ReceiverSlot};
use nitori_codec::{EncodeInto, EncodedLen, Widen, host::EncodeHostExt as _};
use nitori_io::calls::WriteAllError;
use sakuya_var_int::stream::WriteVarIntError;

use checks::{Checks, Stage, method_class};
pub use error::{ConnectionSpecificFieldName, FinishRequestStreamError, WriteRequestStreamError};

use crate::{
    Headers, LayerOf, PseudoHeaders, SharedConnection,
    composition::EncodeHeadersError,
    error::ConnectionEndedError,
    message::{SendEnd, SendFailure},
    method_slot::MethodSlot,
    qpack_table::SectionToken,
    quic::{QuicLayer, SendError, SendStream, StreamId},
};

/// Rolls back an outstanding dynamic-table section if `write_headers` fails or
/// its future is dropped before completing the frame write.
struct RollbackHeadersOnDrop<'a, S: SharedConnection> {
    shared: &'a S,
    stream: StreamId,
    token: Option<SectionToken>,
}

impl<'a, S: SharedConnection> RollbackHeadersOnDrop<'a, S> {
    const fn new(shared: &'a S, stream: StreamId, token: Option<SectionToken>) -> Self {
        Self {
            shared,
            stream,
            token,
        }
    }

    fn disarm(&mut self) {
        self.token = None;
    }
}

impl<S: SharedConnection> Drop for RollbackHeadersOnDrop<'_, S> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.shared
                .with(|driver| driver.rollback_headers(self.stream, token));
        }
    }
}

/// Why encoding a HEADERS frame whose payload is a [`FieldSectionPayload`]
/// failed, as a failure of writing to the sending end: the failure of the
/// layer is kept.
fn send_failure<W>(error: EncodeFrameError<W, EncodeFieldSectionError<W>>) -> SendFailure<W> {
    match error {
        EncodeFrameError::Type { source } | EncodeFrameError::Length { source } => {
            var_int_failure(source)
        }
        EncodeFrameError::Payload {
            source:
                EncodeFieldSectionError::Prefix { source }
                | EncodeFieldSectionError::Line { source, .. },
        } => match source {
            WriteAllError::Receiver { source, .. } => SendFailure::Stream(source),
            // The sending end accepted nothing from a nonempty remainder, which a
            // sending end does not do: the frame is cut short, and nothing is
            // known of the stream.
            WriteAllError::WriteZero { .. } => SendFailure::Abandoned,
        },
        // invariant: the field section writes as many bytes as the length it told.
        EncodeFrameError::ShortPayload { .. } => {
            unreachable!("a field section writes as many bytes as it is long")
        }
    }
}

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
pub type DataPayloadSink<'s, 'a, S> = FramePayloadSink<
    &'a mut ReceiverSlot<
        's,
        <<LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::SendStream as Receiver>::Family,
    >,
    &'a mut PayloadWriteLimit,
>;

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
/// - no 101 response, which HTTP/3 does not have ([RFC 9114 §4.5]);
/// - the head makes a message that is not malformed by the rules that the
///   reader of the peer holds a head to, which are the rules that
///   [`RequestStreamReader`](crate::RequestStreamReader) applies to what it
///   reads, so far as they can be broken by the headers that [`Headers`]
///   holds: a Host field that is not valid, or that differs from
///   `:authority`; no `:authority` and no Host field in a request with the
///   scheme `http` or `https`; an authority without a port in a CONNECT
///   request ([RFC 9114 §4.3.1], [RFC 9114 §4.4]); a Content-Length field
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
/// chooses.
///
/// # Cancellation
///
/// A [`write_headers`](Self::write_headers) or
/// [`write_data`](Self::write_data) dropped before it completed may have
/// written part of a frame: the writer is abandoned, and its later writes
/// fail with [`WriteRequestStreamError::Interrupted`]. It resets the stream
/// when it is dropped.
///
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
pub struct RequestStreamWriter<S: SharedConnection> {
    shared: S,
    id: StreamId,
    role: Role,
    /// The sending end of the stream, until the stream is given up.
    send: SendEnd<LayerOf<S::Choices>>,
    checks: Checks,
    stage: Stage,
    /// Where the method of the request is noted: a client notes it for the
    /// reader of the response, and a server learns it from the reader of the
    /// request.
    method: Option<MethodSlot>,
}

impl<S: SharedConnection> RequestStreamWriter<S> {
    /// The writer of the stream `send` is the sending end of, for an
    /// endpoint in `role`.
    ///
    /// `method` is shared with the reader of the same stream, if it is
    /// built with one: a client's writer notes the method of the request in
    /// it, and a server's writer reads it.
    pub(crate) fn new(
        shared: S,
        send: <LayerOf<S::Choices> as QuicLayer>::SendStream,
        role: Role,
        method: Option<MethodSlot>,
    ) -> Self {
        Self {
            shared,
            id: send.stream_id(),
            role,
            send: SendEnd::new(send),
            checks: Checks::new(role),
            stage: Stage::Head,
            method,
        }
    }

    /// Whether the peer enabled the extended CONNECT with
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL, so that a request may have
    /// `:protocol` ([RFC 9220 §3]). The connection does not read the setting
    /// yet, so a writer is built with it disabled.
    ///
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    #[cfg(test)]
    pub(crate) const fn enable_extended_connect(&mut self) {
        self.checks.enable_extended_connect();
    }

    /// The identifier of the request stream ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// Writes a HEADERS frame: the head of the message, an informational
    /// response before it, or its trailers. The field section is encoded
    /// with QPACK against the connection's encoder dynamic table, streaming
    /// the section payload directly into the frame without buffering an
    /// intermediate byte vector.
    ///
    /// # Errors
    ///
    /// [`WriteRequestStreamError`]: the frame breaks a rule and is not
    /// written, the connection has ended, the stream cannot be written, or the
    /// writer was abandoned.
    pub async fn write_headers(
        &mut self,
        headers: &Headers,
    ) -> Result<(), WriteRequestStreamError<SendError<LayerOf<S::Choices>>>> {
        if self.send.abandoned() {
            return Err(WriteRequestStreamError::Interrupted);
        }
        let request = self.method.as_ref().and_then(MethodSlot::get);
        let next = self.checks.headers(self.stage, headers, request)?;
        let (frame, token) = self
            .shared
            .with(|driver| driver.encode_headers(self.id, headers))
            .map_err(|error| match error {
                EncodeHeadersError::ConnectionEnded(end) => ConnectionEndedError { end }.into(),
                EncodeHeadersError::PayloadTooLong(length) => {
                    WriteRequestStreamError::PayloadTooLong { length }
                }
            })?;
        let mut rollback = RollbackHeadersOnDrop::new(&self.shared, self.id, token);
        let stream = self
            .send
            .begin()
            .map_err(|failure| failure.into_error::<_, WriteRequestStreamError<_>>(&self.shared))?;
        if let (Role::Client, PseudoHeaders::Request(pseudo), Some(slot)) =
            (self.role, &headers.pseudo, &self.method)
        {
            // The reader of the response needs it as soon as the response
            // comes, which may be before this write completes.
            slot.set_class(method_class(pseudo));
        }
        match stream.encode_unpin(frame).await {
            Ok(_) => {
                rollback.disarm();
                // A section is written whole or not at all, as far as the
                // writer is concerned: a write that fails leaves the stream
                // unwritable, not the writer inside a frame.
                self.send.complete();
                self.stage = next;
                Ok(())
            }
            Err(error) => {
                let failure = send_failure(error);
                // Keep the writer abandoned when `WriteZero` cut the frame short.
                if !matches!(failure, SendFailure::Abandoned) {
                    self.send.complete();
                }
                Err(failure.into_error::<_, WriteRequestStreamError<_>>(&self.shared))
            }
        }
    }

    /// Writes a DATA frame with `payload`: the length of the frame is the
    /// length the payload tells, and the payload is written as it is ([RFC
    /// 9114 §7.2.1]).
    ///
    /// The writer does not count the octets against a Content-Length field
    /// of the head, nor refuse DATA in a response that has no content (to a
    /// HEAD request, 204, 304): keeping to both is the application's
    /// ([RFC 9114 §4.1.2], [RFC 9110 §9.3.2]).
    ///
    /// # Errors
    ///
    /// [`WriteRequestStreamError`], as for
    /// [`write_headers`](Self::write_headers); the payload may fail to tell
    /// its length, which nothing was written for, or to write, which leaves
    /// the frame cut short and the writer abandoned.
    ///
    /// [RFC 9110 §9.3.2]: https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    ///
    /// [RFC 9114 §7.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1
    pub async fn write_data<P, O, E>(
        &mut self,
        payload: P,
    ) -> Result<(), WriteRequestStreamError<SendError<LayerOf<S::Choices>>, P::LengthError, E>>
    where
        P: EncodedLen<Length: Widen<u64>>,
        for<'s, 'a> P: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
    {
        if self.send.abandoned() {
            return Err(WriteRequestStreamError::Interrupted);
        }
        self.checks.data(self.stage)?;
        let frame = Frame::new_async(Http3FrameType::Data, payload)
            .await
            .map_err(|error| match error {
                NewFrameError::Length { source } => {
                    WriteRequestStreamError::PayloadLengthUnknown { source }
                }
                NewFrameError::TooLong { length } => {
                    WriteRequestStreamError::PayloadTooLong { length }
                }
                // invariant: DATA is a type of HTTP/3, not of HTTP/2.
                NewFrameError::Http2Type { .. } => {
                    unreachable!("DATA is not a frame type of HTTP/2")
                }
            })?;
        let stream = self.send.begin().map_err(|failure| {
            failure.into_error::<_, WriteRequestStreamError<_, _, E>>(&self.shared)
        })?;
        match stream.encode_unpin(frame).await {
            Ok(_) => {
                self.send.complete();
                Ok(())
            }
            Err(EncodeFrameError::Type { source } | EncodeFrameError::Length { source }) => {
                // The stream cannot be written any more.
                self.send.complete();
                Err(var_int_failure(source)
                    .into_error::<_, WriteRequestStreamError<_, _, E>>(&self.shared))
            }
            Err(EncodeFrameError::ShortPayload { source }) => {
                Err(WriteRequestStreamError::PayloadLength { source })
            }
            Err(EncodeFrameError::Payload { source }) => {
                Err(WriteRequestStreamError::Payload { source })
            }
        }
    }

    /// Ends the message: the stream is finished, and the peer reads it to its
    /// end ([RFC 9114 §4.1]).
    ///
    /// It is synchronous for now, as [`SendStream::finish`] is: it returns
    /// once the transport has taken the end of the stream, and not when the
    /// peer has read it.
    ///
    /// # Errors
    ///
    /// [`FinishRequestStreamError`]: the message is not complete, which is
    /// the case for a client that wrote no request head and a server that
    /// wrote no final response ([RFC 9114 §4.1]), the stream cannot be
    /// written, or the writer was abandoned. The stream is then reset with
    /// H3_REQUEST_CANCELLED.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    pub fn finish(self) -> Result<(), FinishRequestStreamError<SendError<LayerOf<S::Choices>>>> {
        let Self {
            shared,
            send,
            stage,
            ..
        } = self;
        if send.abandoned() {
            return Err(FinishRequestStreamError::Interrupted);
        }
        if stage == Stage::Head {
            return Err(FinishRequestStreamError::Incomplete);
        }
        send.finish().map_err(|failure| failure.into_error(&shared))
    }

    /// Abandons the sending end of the stream with `code` ([RFC 9000 §3.5]).
    ///
    /// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
    pub fn reset(self, code: ErrorCode) {
        self.send.reset(code);
    }

    /// Gives the sending end up as it is, which the connection no longer
    /// checks: the rest is written to it as raw bytes, with the frames, and
    /// finished or reset by whoever holds it. The stream is not reset when
    /// it is dropped.
    ///
    /// A writer that was abandoned gives the stream up inside a frame.
    pub fn into_send_stream(self) -> <LayerOf<S::Choices> as QuicLayer>::SendStream {
        self.send
            .into_stream()
            // invariant: the stream is taken by the methods that consume the
            // writer, and this is another one.
            .expect("a writer that is not consumed has its stream")
    }
}
