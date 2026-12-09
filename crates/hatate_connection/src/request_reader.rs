//! The receiving end of a request stream, as the application holds it: the
//! frames of the message the peer sends on it, checked and decoded
//! ([`RequestStreamReader`]).
//!
//! A reader gives HEADERS and DATA frames one at a time ([`next_frame`]).
//! It tells the peer what the application cannot: it skips the frames that
//! no part of the connection has ([RFC 9114 §9]), decodes the field sections
//! against the dynamic table of the connection and acknowledges them
//! ([RFC 9204 §4.4.1]), and checks the message against the rules of HTTP/3
//! that its stream shows ([RFC 9114 §4.1], [RFC 9114 §4.1.2]), so that what
//! the application reads is a valid message or an error.
//!
//! - [`error`]: why a frame could not be read.
//! - [`frame`]: the frames, and the payload of a DATA frame.
//! - `section`: reading the field section of a HEADERS frame, prefix first.
//!
//! [`next_frame`]: RequestStreamReader::next_frame
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
//! [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
//! [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
//! [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
mod error;
mod frame;
mod section;
#[cfg(test)]
pub(crate) mod tests;

use bytes::Bytes;
use frunk_core::coproduct::Coproduct;
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{FrameType, RequestFrameType},
    stream::{FrameStream, FrameStreamParts, kind::RequestStreamKind},
};
use iku_semantics::{head::ResponseHead, method::Method, status::StatusClass};
use nitori_call::OnReceiver;

pub use error::ReadRequestStreamError;
pub use frame::{Data, DataPayload, ReceivedRequestFrame, RequestStreamFrame};

use crate::{
    SharedConnection,
    body::Content,
    client::response_content,
    codeless::StopOnDrop,
    error::{ConnectionError, MalformedMessageError},
    head::{self, MalformedError},
    headers::{Headers, request_headers, response_headers, trailer_headers},
    message::{CancelOnDrop, maximum_section_size, stream_read_failure},
    method_slot::{MethodClass, MethodSlot},
    peer::Parts,
    quic::{QuicLayer, StreamId},
    server::request_content,
    state::RequestFrames,
};
use section::{SectionFault, read_section};

/// Where a reader is in the frames of the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Before the head of the message: the HEADERS frame of a request, or the
    /// informational responses and the final one.
    Head,
    /// After the head: DATA frames, and then the trailers.
    Content,
    /// After the trailers: only the end of the stream may follow.
    Trailers,
    /// The stream ended, and all was well.
    Ended,
    /// A read failed, or the reader was stopped.
    Failed,
}

/// What the next frame of a stream is, of the types this endpoint knows.
enum Head {
    /// A DATA frame of that length.
    Data { length: u64 },
    /// A HEADERS frame.
    Headers,
    /// A PUSH_PROMISE frame.
    PushPromise,
    /// The stream ended at a frame boundary.
    End,
}

/// Why the head of the next frame could not be read.
enum HeadFailure {
    /// The stream ended inside a frame, or the head of a frame is not valid:
    /// the code of the failure, which fails the connection.
    Code(ErrorCode),
    /// The stream failed.
    Stream,
    /// An earlier read began the head of a frame and did not complete it.
    Interrupted,
}

/// What reading one step of the stream gave.
enum Step {
    Headers(Headers),
    Data { length: u64 },
    End,
}

/// The receiving end of a request stream: what the peer sends on it, as
/// frames ([RFC 9114 §4.1]).
///
/// It is the reading end of a server's request and of a client's response.
/// [`next_frame`](Self::next_frame) gives the frames of the message in
/// order, as [`RequestStreamFrame`]s: the HEADERS frames, whose field
/// sections are decoded into [`Headers`], and the DATA frames, whose payloads
/// are read from the reader. A server reads the head of the request, the
/// DATA frames, and the trailers; a client reads the informational
/// responses, the final response, the DATA frames and the trailers. The
/// stream ending at a frame boundary is `None`.
///
/// # Checks
///
/// What the reader gives is a valid message ([RFC 9114 §4.1],
/// [RFC 9114 §4.1.2]), or it fails with an error that has told the peer:
///
/// - the frames of a type that no part of the connection has, and the
///   reserved ones, are skipped ([RFC 9114 §9]);
/// - the order of the frames: the head first, the DATA frames after it, the
///   trailers last; only DATA frames in the tunnel of a CONNECT request that
///   was accepted ([RFC 9114 §4.4]); a violation fails the connection with
///   H3_FRAME_UNEXPECTED. A PUSH_PROMISE frame fails it with H3_ID_ERROR,
///   since this endpoint allows no push ([RFC 9114 §4.6]);
/// - a head or the trailers that break a rule of HTTP/3 ([RFC 9114 §4.2],
///   [RFC 9114 §4.3]), a `:protocol` that this endpoint did not enable
///   ([RFC 9220 §3]), a section over the size this endpoint takes
///   ([RFC 9114 §4.2.2]), and DATA frames whose lengths together are not the
///   Content-Length of the head ([RFC 9114 §4.1.2]; the frames count, and not
///   the bytes the application read) make the message malformed: the peer is
///   stopped with H3_MESSAGE_ERROR;
/// - a field section that QPACK cannot decompress, or that blocks more
///   streams than the peer's encoder may leave, fails the connection
///   ([RFC 9204 §2.2.3], [RFC 9204 §2.1.2]).
///
/// # Malformed messages
///
/// A malformed message stops the receiving end only: the reader reads no more,
/// and the sending end of the same stream, the
/// [`RequestStreamWriter`](crate::RequestStreamWriter), is not touched. What
/// the application does after [`ReadRequestStreamError::Malformed`] is its
/// own: a server may still write an error response ([RFC 9114 §4.1.2]), or
/// reset the stream.
///
/// # QPACK
///
/// A field section that refers to entries of the dynamic table that the
/// peer's encoder has not sent yet is read as far as its prefix, which says
/// what it needs, and then waits for the table in the read, with the rest of
/// its payload still in the stream ([RFC 9204 §2.2.1]). The section is
/// acknowledged to the peer's encoder once it is read ([RFC 9204 §4.4.1]).
///
/// # Dropping
///
/// Dropped before the stream ended, the reader stops the peer from sending
/// the rest, with H3_NO_ERROR for a server (the application has the request
/// it needs, or has answered it; [RFC 9114 §4.1]) and with
/// H3_REQUEST_CANCELLED for a client ([RFC 9114 §4.1.1]), and tells the
/// peer's QPACK encoder that the stream is no longer read ([RFC 9204
/// §4.4.2]). [`stop_sending`](Self::stop_sending) does it with the code the
/// application chooses.
///
/// # Cancellation
///
/// A [`next_frame`](Self::next_frame) dropped before it completes loses
/// nothing while it waits for a frame to begin, and may be called again.
/// Dropped in the middle of a field section or of the head of a frame, it
/// leaves the reader abandoned: later reads fail with
/// [`ReadRequestStreamError::Interrupted`], and the stream is given up as
/// above.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
/// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
/// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §2.2.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3
/// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
/// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
pub struct RequestStreamReader<S: SharedConnection> {
    shared: S,
    id: StreamId,
    role: Role,
    /// The frames of the stream, until the stream is given up.
    frames: Option<RequestFrames<S::Layer>>,
    stage: Stage,
    /// Whether the frame the stream is at, which dispatch read, was not
    /// looked at yet.
    at_first_frame: bool,
    /// What the content of the message is, once its head was read.
    content: Content,
    /// The octets of the DATA frames so far, as their lengths say.
    received: u64,
    /// The method of the request a client sent, which says whether the
    /// response has content. Unknown while the writing end has not written
    /// the request head.
    request_method: Option<Method>,
    /// Where the method of the request is noted: the reader of a server notes
    /// it for the writer of the response, and the reader of a client learns
    /// it from the writer of the request.
    method_slot: Option<MethodSlot>,
    /// Whether this endpoint sent SETTINGS_ENABLE_CONNECT_PROTOCOL, which
    /// lets a request have `:protocol`.
    extended_connect: bool,
    /// A field section is being read: set while a read waits in one, so that
    /// a read dropped there is found.
    reading_section: bool,
    /// Tells the peer's QPACK encoder, when dropped, that the stream is no
    /// longer read; disarmed when the stream ended or the connection fails.
    cancellation: CancelOnDrop<S>,
}

impl<S: SharedConnection> RequestStreamReader<S> {
    /// What stops the peer when a request stream's receiving end held by a
    /// reader of an endpoint in `role` is dropped before the stream ended.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the dispatch of requests builds readers with it")
    )]
    pub(crate) const fn stop_on_drop(role: Role) -> StopOnDrop {
        StopOnDrop::With(match role {
            Role::Server => ErrorCode::H3_NO_ERROR,
            Role::Client => ErrorCode::H3_REQUEST_CANCELLED,
        })
    }

    /// The reader of the stream `id`, whose `frames` are at the first frame
    /// that dispatch read, and whose receiving end stops the peer with
    /// [`stop_on_drop`](Self::stop_on_drop) when dropped.
    ///
    /// `request_method` is the method of the request a client sent, if the
    /// reader of a client is told it.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the dispatch of requests builds readers with it")
    )]
    pub(crate) fn new(
        shared: S,
        id: StreamId,
        role: Role,
        frames: RequestFrames<S::Layer>,
        request_method: Option<Method>,
    ) -> Self {
        Self {
            cancellation: CancelOnDrop::new(shared.clone(), id),
            shared,
            id,
            role,
            frames: Some(frames),
            stage: Stage::Head,
            at_first_frame: true,
            content: Content::Message { announced: None },
            received: 0,
            request_method,
            method_slot: None,
            extended_connect: false,
            reading_section: false,
        }
    }

    /// The reader that shares the method of the request with the writer of
    /// the same stream, through `slot`: a server's reader notes it when it
    /// reads the head of the request, and a client's reader takes it when it
    /// reads the final response, unless it was built with the method.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the dispatch of requests builds readers with it")
    )]
    pub(crate) fn with_method_slot(mut self, slot: MethodSlot) -> Self {
        self.method_slot = Some(slot);
        self
    }

    /// The identifier of the request stream ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// The next frame of the message, or `None` when the stream ended at a
    /// frame boundary, which it does for good ([RFC 9114 §4.1]).
    ///
    /// A HEADERS frame is given decoded; a DATA frame is given with its
    /// payload, which borrows the reader and is read from it. What is left of
    /// a payload that was not read to its end is skipped by the next call.
    ///
    /// # Errors
    ///
    /// [`ReadRequestStreamError`]: the stream failed, the peer broke a rule,
    /// or the reader was abandoned or failed before.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    pub async fn next_frame(
        &mut self,
    ) -> Result<Option<ReceivedRequestFrame<'_, S>>, ReadRequestStreamError> {
        match self.step().await? {
            Step::Headers(headers) => Ok(Some(RequestStreamFrame::Headers(headers))),
            Step::Data { length } => {
                let frames = self
                    .frames
                    .as_mut()
                    // invariant: a DATA frame was just given, which only a
                    // reader that has its frames does.
                    .expect("a reader that read a DATA frame has its frames");
                let payload = frames.frame().into_payload();
                Ok(Some(RequestStreamFrame::Data(Data(DataPayload::new(
                    payload, length,
                )))))
            }
            Step::End => Ok(None),
        }
    }

    /// Stops the peer from sending on the stream with `code` ([RFC 9000
    /// §3.5]), and tells the peer's QPACK encoder that the stream is no
    /// longer read. The reader reads no more.
    ///
    /// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
    pub fn stop_sending(&mut self, code: ErrorCode) {
        self.stage = Stage::Failed;
        if let Some(frames) = self.frames.take() {
            frames.into_io().stop(code);
        }
        self.cancellation.cancel_now();
    }

    /// Gives the frames of the stream up for the raw stream, which the
    /// connection no longer reads: the stream at the frame the reader is at,
    /// with what is left of its payload. The peer's QPACK encoder is told
    /// that this endpoint no longer reads the stream, and so is not the one
    /// to acknowledge what comes on it.
    ///
    /// It is `None` when the reader has no stream any more: it was stopped,
    /// or it failed, or the stream ended.
    pub fn into_frame_stream(
        mut self,
    ) -> Option<FrameStream<Parts, RequestStreamKind, <S::Layer as QuicLayer>::ReceiveStream, ()>>
    {
        self.cancellation.cancel_now();
        let frames = self.frames.take()?;
        let FrameStreamParts { io, state } = frames.into_parts();
        Some(FrameStream::from_parts(FrameStreamParts {
            io: io.into_stream(),
            state,
        }))
    }

    /// Whether this endpoint sent SETTINGS_ENABLE_CONNECT_PROTOCOL, so that
    /// a request may have `:protocol` ([RFC 9220 §3]).
    ///
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    #[cfg(test)]
    pub(crate) const fn enable_extended_connect(&mut self) {
        self.extended_connect = true;
    }

    /// The reader of a client learns the method of the request, which says
    /// whether the response has content.
    #[cfg(test)]
    pub(crate) fn set_request_method(&mut self, method: Method) {
        self.request_method = Some(method);
    }

    async fn step(&mut self) -> Result<Step, ReadRequestStreamError> {
        match self.stage {
            Stage::Ended => return Ok(Step::End),
            Stage::Failed => return Err(ReadRequestStreamError::Failed),
            _ => {}
        }
        if self.reading_section {
            // A read was dropped in the middle of a field section.
            return Err(self.interrupted());
        }
        let Some(frames) = self.frames.as_mut() else {
            return Err(ReadRequestStreamError::Failed);
        };
        let head = next_head::<S::Layer>(frames, self.at_first_frame).await;
        self.at_first_frame = false;
        match head {
            Ok(Head::Data { length }) => self.data(length),
            Ok(Head::Headers) => self.headers().await,
            Ok(Head::PushPromise) => Err(self.fail_connection(ConnectionError::PushNotAllowed)),
            Ok(Head::End) => self.end(),
            Err(HeadFailure::Code(code)) => {
                Err(self.fail_connection(ConnectionError::RequestStream { code }))
            }
            Err(HeadFailure::Stream) => Err(self.stream_failed()),
            Err(HeadFailure::Interrupted) => Err(self.interrupted()),
        }
    }

    /// A DATA frame of `length` octets came.
    fn data(&mut self, length: u64) -> Result<Step, ReadRequestStreamError> {
        match self.stage {
            Stage::Head => Err(self.fail_connection(match self.role {
                Role::Server => ConnectionError::RequestWithoutHeaders,
                Role::Client => ConnectionError::ResponseWithoutHeaders,
            })),
            Stage::Trailers => Err(self.fail_connection(ConnectionError::FrameAfterTrailers)),
            _ => {
                let received = self.received.saturating_add(length);
                if let Content::Message {
                    announced: Some(announced),
                } = self.content
                    && received > announced
                {
                    return Err(self.stop_stream(MalformedError::ContentLengthMismatch {
                        announced,
                        received,
                    }));
                }
                self.received = received;
                Ok(Step::Data { length })
            }
        }
    }

    /// A HEADERS frame came: the head of the request or of a response, or
    /// trailers.
    async fn headers(&mut self) -> Result<Step, ReadRequestStreamError> {
        match self.stage {
            Stage::Trailers => Err(self.fail_connection(ConnectionError::FrameAfterTrailers)),
            Stage::Content if self.content == Content::Tunnel => {
                Err(self.fail_connection(ConnectionError::FrameInTunnel))
            }
            Stage::Content => self.trailers().await,
            _ => match self.role {
                Role::Server => self.request_head().await,
                Role::Client => self.response_head().await,
            },
        }
    }

    /// Reads the field section of the frame the stream is at, as `decode`
    /// reads it.
    async fn read_section<T>(
        &mut self,
        decode: impl Fn(
            hatate_qpack::section::SectionPrefix,
            Bytes,
            &crate::qpack_table::DecoderTable,
        ) -> Result<crate::head::Decoded<T>, crate::head::DecodeHeadError>,
    ) -> Result<T, ReadRequestStreamError> {
        let Some(frames) = self.frames.as_mut() else {
            return Err(ReadRequestStreamError::Failed);
        };
        self.reading_section = true;
        let read = read_section(&self.shared, self.id, frames, decode).await;
        self.reading_section = false;
        read.map_err(|fault| self.section_failed(fault))
    }

    async fn request_head(&mut self) -> Result<Step, ReadRequestStreamError> {
        let head = self
            .read_section(|prefix, lines, table| {
                head::decode_request_head_after_prefix(prefix, lines, maximum_section_size(), table)
            })
            .await?;
        // A request with `:protocol` is an extended CONNECT, which a server
        // that did not send SETTINGS_ENABLE_CONNECT_PROTOCOL refuses ([RFC
        // 8441 §4], [RFC 9220 §3]).
        //
        // [RFC 8441 §4]: https://www.rfc-editor.org/rfc/rfc8441.html#section-4
        // [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
        if head.protocol().is_some() && !self.extended_connect {
            return Err(self.stop_stream(MalformedError::ProtocolNotEnabled));
        }
        if let Some(slot) = &self.method_slot {
            slot.set(head.method());
        }
        self.content = request_content(&head);
        self.stage = Stage::Content;
        Ok(Step::Headers(request_headers(head)))
    }

    async fn response_head(&mut self) -> Result<Step, ReadRequestStreamError> {
        let head: ResponseHead = self
            .read_section(|prefix, lines, table| {
                head::decode_response_head_after_prefix(
                    prefix,
                    lines,
                    maximum_section_size(),
                    table,
                )
            })
            .await?;
        let status = head.status();
        if status.class() == StatusClass::Informational {
            // HTTP/3 has no 101 response ([RFC 9114 §4.5]); the other
            // informational responses come before the final one.
            //
            // [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
            if status.get() == 101 {
                return Err(self.stop_stream(MalformedError::SwitchingProtocols));
            }
            return Ok(Step::Headers(response_headers(head)));
        }
        let sent = self
            .method_slot
            .as_ref()
            .and_then(MethodSlot::get)
            .map(MethodClass::representative);
        self.content = match self.request_method.as_ref().or(sent.as_ref()) {
            Some(method) => response_content(method, &head),
            None => response_content(&Method::GET, &head),
        };
        self.stage = Stage::Content;
        Ok(Step::Headers(response_headers(head)))
    }

    async fn trailers(&mut self) -> Result<Step, ReadRequestStreamError> {
        let fields = self
            .read_section(|prefix, lines, table| {
                head::decode_trailers_after_prefix(prefix, lines, maximum_section_size(), table)
            })
            .await?;
        self.stage = Stage::Trailers;
        Ok(Step::Headers(trailer_headers(fields)))
    }

    /// The stream ended at a frame boundary.
    fn end(&mut self) -> Result<Step, ReadRequestStreamError> {
        self.cancellation.disarm();
        if let Some(frames) = self.frames.take() {
            frames.into_io().done();
        }
        let content = self.content;
        let received = self.received;
        let was = self.stage;
        self.stage = Stage::Ended;
        match content {
            Content::Message {
                announced: Some(announced),
            } if was != Stage::Head && announced != received => {
                self.stage = Stage::Failed;
                Err(ReadRequestStreamError::Malformed {
                    source: MalformedMessageError::new(MalformedError::ContentLengthMismatch {
                        announced,
                        received,
                    }),
                })
            }
            _ => Ok(Step::End),
        }
    }

    /// What reading a field section failed with.
    fn section_failed(&mut self, fault: SectionFault) -> ReadRequestStreamError {
        match fault {
            SectionFault::Read(Some(code)) => {
                self.fail_connection(ConnectionError::RequestStream { code })
            }
            SectionFault::Read(None) | SectionFault::Ended => self.stream_failed(),
            SectionFault::Connection(error) => self.fail_connection(error),
            SectionFault::Malformed(malformed) => self.stop_stream(malformed),
        }
    }

    /// The peer broke a rule that ends the connection: fails it.
    fn fail_connection(&mut self, error: ConnectionError) -> ReadRequestStreamError {
        self.stage = Stage::Failed;
        self.cancellation.disarm();
        // The connection closes, and with it the stream.
        if let Some(frames) = self.frames.take() {
            frames.into_io().done();
        }
        self.shared.with(|driver| driver.fail(error.clone()));
        match error {
            ConnectionError::RequestStream { code } => ReadRequestStreamError::Frame { code },
            ConnectionError::PushNotAllowed => ReadRequestStreamError::PushNotAllowed,
            ConnectionError::FieldSectionDecompression { source } => {
                ReadRequestStreamError::Decompression { source }
            }
            ConnectionError::TooManyBlockedStreams { .. } => {
                ReadRequestStreamError::TooManyBlockedStreams
            }
            other => ReadRequestStreamError::UnexpectedFrame { source: other },
        }
    }

    /// The message is not valid: stops the peer with H3_MESSAGE_ERROR.
    fn stop_stream(&mut self, malformed: MalformedError) -> ReadRequestStreamError {
        self.stage = Stage::Failed;
        if let Some(frames) = self.frames.take() {
            frames.into_io().stop(ErrorCode::H3_MESSAGE_ERROR);
        }
        // This endpoint reads the stream no more, whether the application
        // drops the reader or not.
        self.cancellation.cancel_now();
        ReadRequestStreamError::Malformed {
            source: MalformedMessageError::new(malformed),
        }
    }

    /// The stream itself failed, or the connection ended.
    fn stream_failed(&mut self) -> ReadRequestStreamError {
        self.stage = Stage::Failed;
        if let Some(frames) = self.frames.take() {
            frames.into_io().done();
        }
        // The peer reset the stream, which its encoder is told of ([RFC 9204
        // §2.2.2.2]), whether the application drops the reader or not.
        //
        // [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
        self.cancellation.cancel_now();
        stream_read_failure(&self.shared)
    }

    /// An earlier read was dropped before it completed: the stream is given
    /// up, as a reader that is dropped gives it up.
    fn interrupted(&mut self) -> ReadRequestStreamError {
        self.stage = Stage::Failed;
        self.reading_section = false;
        // Dropped, the receiving end stops the peer with the code of its
        // role.
        drop(self.frames.take());
        self.cancellation.cancel_now();
        ReadRequestStreamError::Interrupted
    }
}

/// Reads the head of the next frame of a type this endpoint knows, skipping
/// the reserved and unknown frames. With `current`, the frame the stream is
/// at is the one if it is of a type this endpoint knows.
async fn next_head<Y: QuicLayer>(
    frames: &mut RequestFrames<Y>,
    current: bool,
) -> Result<Head, HeadFailure> {
    let current = if current {
        let frame = frames.frame();
        match frame.frame_type() {
            FrameType::Known(frame_type) => Some((frame_type, frame.length().get().get())),
            FrameType::Reserved(_) | FrameType::Unknown(_) => None,
        }
    } else {
        None
    };
    let (frame_type, length) = match current {
        Some(current) => current,
        None => match frames.next_known_frame::<OnReceiver, _>().await {
            Ok(Some(frame)) => match frame.frame_type() {
                FrameType::Known(frame_type) => (frame_type, frame.length().get().get()),
                // invariant: the frame is one of a type the parts know.
                FrameType::Reserved(_) | FrameType::Unknown(_) => {
                    unreachable!("a known frame has a known type")
                }
            },
            Ok(None) => return Ok(Head::End),
            Err(hatate_wire::stream::NextFrameError::Interrupted) => {
                return Err(HeadFailure::Interrupted);
            }
            Err(error) => {
                return Err(match error.error_code() {
                    Some(code) => HeadFailure::Code(code),
                    None => HeadFailure::Stream,
                });
            }
        },
    };
    Ok(match frame_type {
        Coproduct::Inl(RequestFrameType::Data) => Head::Data { length },
        Coproduct::Inl(RequestFrameType::Headers) => Head::Headers,
        Coproduct::Inl(RequestFrameType::PushPromise) => Head::PushPromise,
        Coproduct::Inr(none) => match none {},
    })
}
