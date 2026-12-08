//! The content of a message on a request stream: reading it as DATA frames
//! with the trailers after them, and writing it.
//!
//! The content is not buffered here: [`BodyReader`] hands out the chunks
//! the receiving end of the stream gives, and [`BodyWriter`] writes the frame
//! head and the bytes it is given to the sending end. Both are async methods
//! on the end, not implementations of the capabilities of `nitori_io`, for
//! reading the head of a frame borrows the frame stream across an `await`.
use core::num::NonZeroUsize;

use bytes::Buf;
use bytes::Bytes;
use frunk_core::coproduct::Coproduct;
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{FrameType, Http3FrameType, RequestFrameType},
};
use iku_semantics::field::FieldSection;
use nitori_call::OnReceiver;
use nitori_io::ReadChunkHostExt as _;
use snafu::Snafu;

use crate::{
    SharedConnection,
    codeless::Answered,
    error::{
        AbandonedError, ConnectionEndedError, ConnectionError, MalformedMessageError,
        StreamReadError, StreamWriteError,
    },
    head,
    message::{
        CancelOnDrop, SectionRead, SendEnd, decode_section, frame_head, headers_frame,
        maximum_section_size, read_section, remove_what_http3_does_not_carry, stream_read_failure,
    },
    qpack_table::DecodeFailure,
    quic::{Chunk, QuicLayer},
    state::RequestFrames,
};

/// Why the content of a message could not be read.
///
/// What is wrong with the message or with the connection is that of the
/// peer; the operation that found it has told the peer: the connection
/// failed with a code, or the receiving end of the stream was stopped with
/// one (H3_MESSAGE_ERROR), and the reader reads no more.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum BodyReadError {
    /// The connection ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// The peer broke a rule of HTTP/3 that ends the connection, and the
    /// connection fails with it ([RFC 9114 §8]).
    ///
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    #[snafu(display("the peer broke a rule that ends the connection"))]
    Connection {
        /// The failure of the connection.
        source: ConnectionError,
    },
    /// The receiving end of the stream failed, and the connection has not
    /// ended.
    #[snafu(transparent)]
    Stream {
        /// What failed.
        source: StreamReadError,
    },
    /// The DATA frames carry another number of octets than the
    /// Content-Length field of the message says ([RFC 9114 §4.1.2]): the
    /// stream is stopped with H3_MESSAGE_ERROR.
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    #[snafu(display("the content has {received} octets, and its Content-Length says {announced}"))]
    ContentLengthMismatch {
        /// The length the field gives.
        announced: u64,
        /// The octets the DATA frames carry, counting, when they carry more
        /// than announced, the whole of the frame that went over.
        received: u64,
    },
    /// The trailers are not a valid field section ([RFC 9114 §4.1.2]): the
    /// stream is stopped with H3_MESSAGE_ERROR.
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    #[snafu(display("the trailers are malformed"))]
    MalformedTrailers {
        /// The rule they break.
        source: MalformedMessageError,
    },
    /// The trailers are larger than the field sections this endpoint takes
    /// ([RFC 9114 §4.2.2]), which makes them malformed ([RFC 9114
    /// §10.5.1]): the stream is stopped with H3_MESSAGE_ERROR.
    ///
    /// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
    /// [RFC 9114 §10.5.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-10.5.1
    #[snafu(display("the trailers are larger than allowed"))]
    TrailersTooLarge,
    /// An earlier read was dropped before it completed, and the reader is
    /// abandoned: it may have read part of a frame.
    #[snafu(transparent)]
    Abandoned {
        /// What happened.
        source: AbandonedError,
    },
    /// An earlier read failed, and the reader reads no more.
    #[snafu(display("an earlier read failed"))]
    Failed,
}

/// What the content of the stream a [`BodyReader`] reads is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Content {
    /// The content of a message: DATA frames, with the trailers after them.
    /// The octets of the DATA frames are counted against `announced`, the
    /// length the head announces, if there is one and the message is defined
    /// to have content ([RFC 9114 §4.1.2]).
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    Message {
        /// The length the head announces, if the octets are to be counted.
        announced: Option<u64>,
    },
    /// The tunnel of a CONNECT request, once the method has completed: only
    /// DATA frames are permitted, and any other known frame fails the
    /// connection ([RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    Tunnel,
}

/// Where a reader is in the frames of the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// At the HEADERS frame of the head, which was read.
    Head,
    /// In a DATA frame, which may have more to read.
    Data,
    /// Between the frames, after a DATA frame.
    Between,
    /// After the trailers: only the end of the stream may follow.
    Trailers,
    /// The stream ended, and all was well.
    Ended,
    /// A read failed.
    Failed,
}

/// The content of the message on a request stream, read from its receiving
/// end: the payloads of the DATA frames as the chunks the end gives
/// ([RFC 9114 §4.1]), and the trailers after them.
///
/// It is the request body of a server and the response body of a client. The
/// frames that are not DATA or the trailers are skipped if they are of a type
/// this endpoint does not know ([RFC 9114 §9]).
///
/// # Checks
///
/// The octets of the DATA frames are counted against the Content-Length
/// field of the head when there is one and the message is defined to have
/// content ([RFC 9114 §4.1.2]); a response to HEAD, a 204 or 304 response and
/// a tunnel are not. A HEADERS frame after the content is the trailer
/// section; a DATA or HEADERS frame after the trailers fails the connection
/// with H3_FRAME_UNEXPECTED ([RFC 9114 §4.1]), as does a HEADERS frame in
/// a tunnel, which carries DATA frames only ([RFC 9114 §4.4]). The trailers, which
/// [`trailers`](Self::trailers) gives, are read before the first read that
/// returns `None`, and that read waits for the end of the stream after them.
///
/// # Trailers and the dynamic table
///
/// A trailer section that refers to entries of the QPACK dynamic table that
/// the peer's encoder has not yet sent waits for them, in the read that
/// reads it ([RFC 9204 §2.2.1]). The connection fails if more streams wait
/// than this endpoint allows ([RFC 9204 §2.1.2]).
///
/// # Dropping
///
/// Dropped before the stream ended, the reader stops the peer from sending
/// the rest. The request body of a server stops the client with H3_NO_ERROR
/// if the final response was sent whole, for it answered without reading all
/// of the request ([RFC 9114 §4.1]), and with H3_REQUEST_CANCELLED if it was
/// not, for the request is abandoned ([RFC 9114 §4.1.1]). The response body of
/// a client stops the server with H3_REQUEST_CANCELLED, for the client does
/// not want it any more ([RFC 9114 §4.1.1]). It also tells the peer's QPACK
/// encoder that the stream is no longer read ([RFC 9204 §4.4.2]); a reader
/// that stops reading by itself, because the stream failed or the peer
/// reset it, or because the message is not valid, tells it then and not when
/// it is dropped.
///
/// # Cancellation
///
/// A [`read_chunk`](Self::read_chunk) dropped before it completes may have
/// read part of a frame: the reader is abandoned, and its later reads fail
/// with [`BodyReadError::Abandoned`]. It is dropped, as above, to stop the
/// peer.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
/// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
pub struct BodyReader<S: SharedConnection> {
    shared: S,
    /// The frames of the stream, until the stream is done with.
    frames: Option<RequestFrames<S::Layer>>,
    stage: Stage,
    /// A read was begun and has not completed.
    busy: bool,
    content: Content,
    /// The octets of the DATA frames so far.
    received: u64,
    /// The trailers, once read.
    trailers: Option<FieldSection>,
    /// Tells the peer's QPACK encoder, when dropped, that the stream is no
    /// longer read; disarmed when the stream ended or the connection fails.
    cancellation: CancelOnDrop<S>,
}

impl<S: SharedConnection> BodyReader<S> {
    /// The content of the message whose head is the HEADERS frame `frames`
    /// is at.
    pub(crate) const fn new(
        shared: S,
        frames: RequestFrames<S::Layer>,
        content: Content,
        cancellation: CancelOnDrop<S>,
    ) -> Self {
        Self {
            shared,
            frames: Some(frames),
            stage: Stage::Head,
            busy: false,
            content,
            received: 0,
            trailers: None,
            cancellation,
        }
    }

    /// The trailers of the message, if they were read: they are read before
    /// [`read_chunk`](Self::read_chunk) returns `None`.
    pub const fn trailers(&self) -> Option<&FieldSection> {
        self.trailers.as_ref()
    }

    /// Reads the next chunk of the content, of at most `maximum` octets, or
    /// `None` once the message ended ([RFC 9114 §4.1]).
    ///
    /// # Errors
    ///
    /// [`BodyReadError`]: the stream failed, the peer broke a rule, or the
    /// reader was abandoned or failed before.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    pub async fn read_chunk(
        &mut self,
        maximum: NonZeroUsize,
    ) -> Result<Option<Chunk<S::Layer>>, BodyReadError> {
        match self.stage {
            Stage::Ended => return Ok(None),
            Stage::Failed => return Err(BodyReadError::Failed),
            _ => {}
        }
        if self.busy {
            return Err(AbandonedError.into());
        }
        self.busy = true;
        let result = self.advance(maximum).await;
        self.busy = false;
        result
    }

    async fn advance(
        &mut self,
        maximum: NonZeroUsize,
    ) -> Result<Option<Chunk<S::Layer>>, BodyReadError> {
        loop {
            let Some(frames) = self.frames.as_mut() else {
                return Err(BodyReadError::Failed);
            };
            if self.stage == Stage::Data {
                match read_data::<S::Layer>(frames, maximum).await {
                    Read::Chunk(chunk) => {
                        self.received += u64::try_from(Buf::remaining(&chunk)).unwrap_or(u64::MAX);
                        return Ok(Some(chunk));
                    }
                    Read::Done => self.stage = Stage::Between,
                    Read::Failed(code) => return Err(self.read_failed(code)),
                }
                continue;
            }
            match next_frame::<S::Layer>(frames, false).await {
                Next::Data { length } => {
                    if self.stage == Stage::Trailers {
                        return Err(self.fail_connection(ConnectionError::FrameAfterTrailers));
                    }
                    let received = self.received.saturating_add(length);
                    if let Content::Message {
                        announced: Some(announced),
                    } = self.content
                        && received > announced
                    {
                        return Err(self.stop_stream(
                            ErrorCode::H3_MESSAGE_ERROR,
                            BodyReadError::ContentLengthMismatch {
                                announced,
                                received,
                            },
                        ));
                    }
                    self.stage = Stage::Data;
                }
                Next::Headers(read) => {
                    if self.content == Content::Tunnel {
                        return Err(self.fail_connection(ConnectionError::FrameInTunnel));
                    }
                    if self.stage == Stage::Trailers {
                        return Err(self.fail_connection(ConnectionError::FrameAfterTrailers));
                    }
                    self.take_trailers(read).await?;
                    self.stage = Stage::Trailers;
                }
                Next::PushPromise => {
                    return Err(self.fail_connection(ConnectionError::PushNotAllowed));
                }
                Next::End => return self.end(),
                Next::Failed(code) => return Err(self.read_failed(code)),
            }
        }
    }

    /// Reading failed with the code of the failure, if it has one.
    fn read_failed(&mut self, code: Option<ErrorCode>) -> BodyReadError {
        match code {
            Some(code) => self.fail_connection(ConnectionError::RequestStream { code }),
            None => self.stream_failed(),
        }
    }

    /// The message ended with the stream: whether the content has the length
    /// announced.
    fn end(&mut self) -> Result<Option<Chunk<S::Layer>>, BodyReadError> {
        self.cancellation.disarm();
        if let Some(frames) = self.frames.take() {
            frames.into_io().done();
        }
        self.stage = Stage::Ended;
        match self.content {
            Content::Message {
                announced: Some(announced),
            } if announced != self.received => {
                self.stage = Stage::Failed;
                Err(BodyReadError::ContentLengthMismatch {
                    announced,
                    received: self.received,
                })
            }
            _ => Ok(None),
        }
    }

    /// Reads the trailers from the section the stream gave, against the
    /// dynamic table, which it waits for if it must.
    async fn take_trailers(&mut self, read: SectionRead) -> Result<(), BodyReadError> {
        let bytes = match read {
            SectionRead::TooLarge => {
                return Err(
                    self.stop_stream(ErrorCode::H3_MESSAGE_ERROR, BodyReadError::TrailersTooLarge)
                );
            }
            SectionRead::Failed(code) => return Err(self.read_failed(code)),
            SectionRead::Section(bytes) => bytes,
        };
        let decoded = decode_section(&self.shared, self.cancellation.stream(), |table| {
            head::decode_trailers(bytes.clone(), maximum_section_size(), table)
        })
        .await;
        match decoded {
            Ok(Ok(trailers)) => {
                self.trailers = Some(trailers);
                Ok(())
            }
            Ok(Err(DecodeFailure::Connection(error))) => Err(self.fail_connection(error)),
            // Trailers over the limit are malformed, as the payload over
            // the limit is ([RFC 9114 §10.5.1]).
            //
            // [RFC 9114 §10.5.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-10.5.1
            Ok(Err(failure)) => {
                let failure = match failure {
                    DecodeFailure::Malformed(source) => BodyReadError::MalformedTrailers {
                        source: MalformedMessageError::new(source),
                    },
                    DecodeFailure::Connection(_) | DecodeFailure::TooLarge => {
                        BodyReadError::TrailersTooLarge
                    }
                };
                Err(self.stop_stream(ErrorCode::H3_MESSAGE_ERROR, failure))
            }
            // The connection ended while the trailers waited for the table:
            // the stream failed because of that.
            Err(_) => Err(self.stream_failed()),
        }
    }

    /// The peer broke a rule that ends the connection: fails it.
    fn fail_connection(&mut self, error: ConnectionError) -> BodyReadError {
        self.stage = Stage::Failed;
        self.cancellation.disarm();
        // The connection closes, and with it the stream.
        if let Some(frames) = self.frames.take() {
            frames.into_io().done();
        }
        self.shared.with(|driver| driver.fail(error.clone()));
        BodyReadError::Connection { source: error }
    }

    /// The message is not valid: stops the peer with `code`.
    fn stop_stream(&mut self, code: ErrorCode, failure: BodyReadError) -> BodyReadError {
        self.stage = Stage::Failed;
        if let Some(frames) = self.frames.take() {
            frames.into_io().stop(code);
        }
        // This endpoint reads the stream no more, whether the application
        // drops the reader or not.
        self.cancellation.cancel_now();
        failure
    }

    /// The stream itself failed.
    fn stream_failed(&mut self) -> BodyReadError {
        self.stage = Stage::Failed;
        if let Some(frames) = self.frames.take() {
            frames.into_io().done();
        }
        // The peer reset the stream, which its encoder is told of
        // ([RFC 9204 §2.2.2.2]), whether the application drops the reader or
        // not.
        //
        // [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
        self.cancellation.cancel_now();
        stream_read_failure(&self.shared)
    }

    /// Turns the request away as one that was not processed: stops the
    /// client with H3_REQUEST_REJECTED ([RFC 9114 §4.1.1]).
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    pub(crate) fn reject(mut self) {
        if let Some(frames) = self.frames.take() {
            frames.into_io().stop(ErrorCode::H3_REQUEST_REJECTED);
        }
    }
}

/// What reading the DATA frame a stream is at gave.
enum Read<C> {
    /// A chunk.
    Chunk(C),
    /// The frame has no more.
    Done,
    /// The stream failed or ended inside the frame; the code of the failure,
    /// if it has one.
    Failed(Option<ErrorCode>),
}

/// Reads a chunk of the DATA frame `frames` is at.
async fn read_data<Y: QuicLayer>(
    frames: &mut RequestFrames<Y>,
    maximum: NonZeroUsize,
) -> Read<Chunk<Y>> {
    let mut payload = frames.frame().into_payload();
    match payload.read_chunk_unpin(maximum).await {
        Ok(Some(segment)) => Read::Chunk(segment.chunk),
        Ok(None) => Read::Done,
        Err(error) => Read::Failed(error.error_code()),
    }
}

/// What the next frame of a request stream is.
pub(crate) enum Next {
    /// A DATA frame of that length.
    Data {
        /// The length of its payload.
        length: u64,
    },
    /// A HEADERS frame, whose section was read.
    Headers(SectionRead),
    /// A PUSH_PROMISE frame.
    PushPromise,
    /// The stream ended at a frame boundary.
    End,
    /// The stream failed or ended inside a frame, or a frame head is not
    /// valid; the code of the failure, if it has one.
    Failed(Option<ErrorCode>),
}

/// Reads the next frame of a type this endpoint knows, and what it needs at
/// once of it: the length of a DATA frame, the section of a HEADERS frame.
/// With `current`, the frame the stream is at is the one if it is of a type
/// this endpoint knows.
pub(crate) async fn next_frame<Y: QuicLayer>(frames: &mut RequestFrames<Y>, current: bool) -> Next {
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
            Ok(None) => return Next::End,
            Err(error) => return Next::Failed(error.error_code()),
        },
    };
    match frame_type {
        Coproduct::Inl(RequestFrameType::Data) => Next::Data { length },
        Coproduct::Inl(RequestFrameType::Headers) => Next::Headers(read_section::<Y>(frames).await),
        Coproduct::Inl(RequestFrameType::PushPromise) => Next::PushPromise,
        Coproduct::Inr(none) => match none {},
    }
}

/// Why the content of a message could not be written.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
pub enum BodyWriteError {
    /// The connection ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// The sending end of the stream cannot be written any more, and the
    /// connection has not ended.
    #[snafu(transparent)]
    Stream {
        /// What failed.
        source: StreamWriteError,
    },
    /// An earlier write was dropped before it completed, and the writer is
    /// abandoned: it may have written part of a frame.
    #[snafu(transparent)]
    Abandoned {
        /// What happened.
        source: AbandonedError,
    },
}

/// The content of the message on a request stream, written to its sending
/// end: each [`send_data`](Self::send_data) is a DATA frame ([RFC 9114
/// §7.2.1]), and [`finish`](Self::finish) ends the message, with trailers if
/// there are any ([RFC 9114 §4.1]).
///
/// It is the response body of a server and the request body of a client.
/// The octets are not counted against a Content-Length field of the head
/// that was written: what does not fit it is malformed to the peer
/// ([RFC 9114 §4.1.2]).
///
/// # Dropping
///
/// Dropped before [`finish`](Self::finish), the writer resets the stream
/// with H3_REQUEST_CANCELLED: the message is not complete ([RFC 9114
/// §4.1.1]).
///
/// # Cancellation
///
/// A [`send_data`](Self::send_data) or [`finish`](Self::finish) dropped before
/// it completed may have written part of a frame: the writer is abandoned,
/// and its later writes fail with [`BodyWriteError::Abandoned`]. It resets
/// the stream when it is dropped.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §7.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1
pub struct BodyWriter<S: SharedConnection> {
    shared: S,
    send: SendEnd<S::Layer>,
    /// Marked when the message that is the final response of a server is
    /// complete: the request stream of that server then stops its peer with
    /// another code when it is dropped.
    answered: Option<Answered>,
}

impl<S: SharedConnection> BodyWriter<S> {
    pub(crate) const fn new(
        shared: S,
        send: SendEnd<S::Layer>,
        answered: Option<Answered>,
    ) -> Self {
        Self {
            shared,
            send,
            answered,
        }
    }

    /// Writes the HEADERS frame of the head of the message.
    pub(crate) async fn send_head(
        &mut self,
        section: bytes::BytesMut,
    ) -> Result<(), BodyWriteError> {
        self.send
            .write(headers_frame(section))
            .await
            .map_err(|failure| failure.into_error(&self.shared))
    }

    /// Writes `data` as one DATA frame. Empty `data` writes no frame.
    ///
    /// # Errors
    ///
    /// [`BodyWriteError`]: the stream cannot be written, or the writer was
    /// abandoned.
    pub async fn send_data(&mut self, data: Bytes) -> Result<(), BodyWriteError> {
        if data.is_empty() {
            return Ok(());
        }
        let head = frame_head(Http3FrameType::Data, data.len());
        self.send
            .write(head.chain(data))
            .await
            .map_err(|failure| failure.into_error(&self.shared))
    }

    /// Ends the message: writes the trailers, if there are any, as a HEADERS
    /// frame, and then ends the stream ([RFC 9114 §4.1]).
    ///
    /// The connection-specific fields of the trailers are not written
    /// ([RFC 9114 §4.2]).
    ///
    /// # Errors
    ///
    /// [`BodyWriteError`]: as for [`send_data`](Self::send_data); the stream
    /// is reset, since the message is not complete.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    pub async fn finish(mut self, trailers: Option<FieldSection>) -> Result<(), BodyWriteError> {
        if let Some(mut trailers) = trailers {
            remove_what_http3_does_not_carry(&mut trailers, false);
            let mut section = bytes::BytesMut::new();
            head::encode_trailers(&trailers, &mut section);
            self.send
                .write(headers_frame(section))
                .await
                .map_err(|failure| failure.into_error::<_, BodyWriteError>(&self.shared))?;
        }
        let Self {
            shared,
            send,
            answered,
        } = self;
        send.finish()
            .map_err(|failure| failure.into_error::<_, BodyWriteError>(&shared))?;
        if let Some(answered) = answered {
            answered.mark();
        }
        Ok(())
    }
}
