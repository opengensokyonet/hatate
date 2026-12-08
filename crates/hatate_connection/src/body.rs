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
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::Http3FrameType,
};
use iku_semantics::field::FieldSection;
use nitori_call::OnReceiver;
use nitori_io::ReadChunkHostExt as _;
use snafu::Snafu;

use crate::{
    SharedConnection,
    error::{ConnectionEnd, ConnectionError, MalformedMessageError},
    head,
    message::{
        SectionRead, SendEnd, SendFailure, frame_head, headers_frame, maximum_section_size,
        read_section, remove_what_http3_does_not_carry,
    },
    quic::{Chunk, QuicLayer},
    state::RequestFrames,
};

/// Why the content of a message could not be read.
///
/// What is wrong with the message or with the connection is that of the
/// peer; the operation that found it has told the peer: the connection
/// failed with a code, or the receiving end of the stream was stopped with
/// one (H3_MESSAGE_ERROR, H3_EXCESSIVE_LOAD), and the reader reads no more.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum BodyReadError {
    /// The connection ended.
    #[snafu(display("the connection ended"))]
    ConnectionEnded {
        /// How it ended.
        end: ConnectionEnd,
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
    /// The receiving end of the stream failed: the peer reset the stream
    /// ([RFC 9000 §3.2]), or the transport failed it, and the connection
    /// has not ended.
    ///
    /// [RFC 9000 §3.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2
    #[snafu(display("the stream was reset or failed"))]
    Stream,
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
    /// ([RFC 9114 §4.2.2]): the stream is stopped with H3_EXCESSIVE_LOAD.
    ///
    /// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
    #[snafu(display("the trailers are larger than allowed"))]
    TrailersTooLarge,
    /// An earlier read was dropped before it completed, and the reader is
    /// abandoned: it may have read part of a frame.
    #[snafu(display("an earlier read was dropped before it completed"))]
    Abandoned,
    /// An earlier read failed, and the reader reads no more.
    #[snafu(display("an earlier read failed"))]
    Failed,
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
/// with H3_FRAME_UNEXPECTED ([RFC 9114 §4.1]). The trailers, which
/// [`trailers`](Self::trailers) gives, are read before the first read that
/// returns `None`, and that read waits for the end of the stream after them.
///
/// # Dropping
///
/// Dropped before the stream ended, the reader stops the peer from sending
/// the rest: with H3_NO_ERROR for the request body of a server, which
/// answers without reading all of it ([RFC 9114 §4.1]), with
/// H3_REQUEST_CANCELLED for the response body of a client, which does not
/// want it any more ([RFC 9114 §4.1.1]).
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
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
pub struct BodyReader<S: SharedConnection> {
    shared: S,
    /// The frames of the stream, until the stream is done with.
    frames: Option<RequestFrames<S::Layer>>,
    stage: Stage,
    /// A read was begun and has not completed.
    busy: bool,
    /// The length the head announces, if the octets are to be counted.
    announced: Option<u64>,
    /// The octets of the DATA frames so far.
    received: u64,
    /// The trailers, once read.
    trailers: Option<FieldSection>,
}

impl<S: SharedConnection> BodyReader<S> {
    /// The content of the message whose head is the HEADERS frame `frames`
    /// is at, `announced` being the length its head gives, if to be counted.
    pub(crate) const fn new(
        shared: S,
        frames: RequestFrames<S::Layer>,
        announced: Option<u64>,
    ) -> Self {
        Self {
            shared,
            frames: Some(frames),
            stage: Stage::Head,
            busy: false,
            announced,
            received: 0,
            trailers: None,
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
            return Err(BodyReadError::Abandoned);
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
                    if let Some(announced) = self.announced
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
                    if self.stage == Stage::Trailers {
                        return Err(self.fail_connection(ConnectionError::FrameAfterTrailers));
                    }
                    self.take_trailers(read)?;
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
        if let Some(frames) = self.frames.take() {
            frames.into_io().done();
        }
        self.stage = Stage::Ended;
        match self.announced {
            Some(announced) if announced != self.received => {
                self.stage = Stage::Failed;
                Err(BodyReadError::ContentLengthMismatch {
                    announced,
                    received: self.received,
                })
            }
            _ => Ok(None),
        }
    }

    /// Reads the trailers from the section the stream gave.
    fn take_trailers(&mut self, read: SectionRead) -> Result<(), BodyReadError> {
        let bytes = match read {
            SectionRead::TooLarge => {
                return Err(self.stop_stream(
                    ErrorCode::H3_EXCESSIVE_LOAD,
                    BodyReadError::TrailersTooLarge,
                ));
            }
            SectionRead::Failed(code) => return Err(self.read_failed(code)),
            SectionRead::Section(bytes) => bytes,
        };
        match head::decode_trailers(bytes, maximum_section_size()) {
            Ok(trailers) => {
                self.trailers = Some(trailers);
                Ok(())
            }
            Err(error) if error.fails_connection() => {
                Err(self.fail_connection(ConnectionError::FieldSectionDecompression))
            }
            Err(error) => {
                let code = error.error_code().unwrap_or(ErrorCode::H3_EXCESSIVE_LOAD);
                let failure = match error {
                    head::DecodeHeadError::Malformed { source } => {
                        BodyReadError::MalformedTrailers {
                            source: MalformedMessageError::new(source),
                        }
                    }
                    _ => BodyReadError::TrailersTooLarge,
                };
                Err(self.stop_stream(code, failure))
            }
        }
    }

    /// The peer broke a rule that ends the connection: fails it.
    fn fail_connection(&mut self, error: ConnectionError) -> BodyReadError {
        self.stage = Stage::Failed;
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
        failure
    }

    /// The stream itself failed.
    fn stream_failed(&mut self) -> BodyReadError {
        self.stage = Stage::Failed;
        if let Some(frames) = self.frames.take() {
            frames.into_io().done();
        }
        match self.shared.with(|driver| driver.end().cloned()) {
            Some(end) => BodyReadError::ConnectionEnded { end },
            None => BodyReadError::Stream,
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
/// With `current`, the frame the stream is at is the one, which is of a type
/// this endpoint knows.
pub(crate) async fn next_frame<Y: QuicLayer>(frames: &mut RequestFrames<Y>, current: bool) -> Next {
    let (frame_type, length) = if current {
        let frame = frames.frame();
        (frame.frame_type().value(), frame.length().get().get())
    } else {
        match frames.next_known_frame::<OnReceiver, _>().await {
            Ok(Some(frame)) => (frame.frame_type().value(), frame.length().get().get()),
            Ok(None) => return Next::End,
            Err(error) => return Next::Failed(error.error_code()),
        }
    };
    if frame_type == Http3FrameType::Data.value() {
        Next::Data { length }
    } else if frame_type == Http3FrameType::Headers.value() {
        Next::Headers(read_section::<Y>(frames).await)
    } else {
        // The frames this endpoint knows on a request stream are these two
        // and PUSH_PROMISE.
        Next::PushPromise
    }
}

/// Why the content of a message could not be written.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum BodyWriteError {
    /// The connection ended.
    #[snafu(display("the connection ended"))]
    ConnectionEnded {
        /// How it ended.
        end: ConnectionEnd,
    },
    /// The sending end of the stream cannot be written any more: the peer
    /// stopped it ([RFC 9000 §3.5]), or the transport failed it, and the
    /// connection has not ended.
    ///
    /// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
    #[snafu(display("the stream cannot be written any more"))]
    Stream,
    /// An earlier write was dropped before it completed, and the writer is
    /// abandoned: it may have written part of a frame.
    #[snafu(display("an earlier write was dropped before it completed"))]
    Abandoned,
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
}

impl<S: SharedConnection> BodyWriter<S> {
    pub(crate) const fn new(shared: S, send: SendEnd<S::Layer>) -> Self {
        Self { shared, send }
    }

    /// Writes the HEADERS frame of the head of the message.
    pub(crate) async fn send_head(
        &mut self,
        section: bytes::BytesMut,
    ) -> Result<(), BodyWriteError> {
        self.send
            .write(headers_frame(section))
            .await
            .map_err(|failure| self.failed(failure))
    }

    fn failed(&self, failure: SendFailure) -> BodyWriteError {
        match failure {
            SendFailure::Abandoned => BodyWriteError::Abandoned,
            SendFailure::Stream => match self.shared.with(|driver| driver.end().cloned()) {
                Some(end) => BodyWriteError::ConnectionEnded { end },
                None => BodyWriteError::Stream,
            },
        }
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
            .map_err(|failure| self.failed(failure))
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
                .map_err(|failure| self.failed(failure))?;
        }
        let Self { shared, send } = self;
        send.finish().map_err(|failure| match failure {
            SendFailure::Abandoned => BodyWriteError::Abandoned,
            SendFailure::Stream => match shared.with(|driver| driver.end().cloned()) {
                Some(end) => BodyWriteError::ConnectionEnded { end },
                None => BodyWriteError::Stream,
            },
        })
    }
}
