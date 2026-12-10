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
//! - `fault`: what a read of the stream found wrong, before the reader decides.
//! - [`frame`]: the frames, and the payload of a DATA frame.
//! - `content`: what the content of a message is, as its head says.
//! - `input`: what a reader has of its stream, and the heads of its frames.
//! - `released`: the receiving end a reader gives up.
//! - `section`: reading the field section of a HEADERS frame, prefix first.
//! - `stages`: the steps of a reader through the stages of a message.
//!
//! [`next_frame`]: RequestStreamReader::next_frame
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
//! [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
//! [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
//! [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
mod content;
mod error;
mod fault;
mod frame;
mod input;
mod released;
mod section;
mod stages;
#[cfg(test)]
pub(crate) mod tests;

use hatate_wire::{
    Role,
    error_code::ErrorCode,
    poisonable::Poisonable,
    stream::{FrameStream, FrameStreamParts},
};
use iku_semantics::method::Method;
use nitori_codec::staged::MapIo;

pub use error::ReadRequestStreamError;
pub use frame::{Data, DataPayload, ReceivedRequestFrame, RequestStreamFrame};
pub use released::ReleasedReceiveStream;

use crate::{
    LayerOf, SharedConnection,
    codeless::{CodelessReceiveStream, StoppedOnDrop},
    error::StreamReadError,
    head::MalformedMessageError,
    headers::Headers,
    message::{CancelOnDrop, connection_ended},
    method_slot::MethodSlot,
    quic::{QuicLayer, ReceiveError, StreamId},
    state::RequestFrames,
};
use content::{Content, request_content, response_content};
use fault::{Breach, Fault, StreamFault};
use input::{Head, Input, next_head};
use section::{SectionFault, read_section};

/// The error of a reader of the connection `S`.
type ReaderError<S> =
    ReadRequestStreamError<ReceiveError<LayerOf<<S as SharedConnection>::Choices>>>;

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

/// What reading one step of the stream gave.
enum Step {
    Headers(Headers),
    Data { length: u64 },
    End,
}

/// What stops the peer when the receiving end of a request stream, held by a
/// reader of an endpoint in `role` or by the dispatch of the stream, is dropped
/// before the stream ended: H3_NO_ERROR for a server, which has the request
/// it needs or has answered it ([RFC 9114 §4.1]), and H3_REQUEST_CANCELLED for
/// a client, which does not want the response any more ([RFC 9114 §4.1.1]).
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
pub(crate) const fn stop_on_drop(role: Role) -> ErrorCode {
    match role {
        Role::Server => ErrorCode::H3_NO_ERROR,
        Role::Client => ErrorCode::H3_REQUEST_CANCELLED,
    }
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
/// stream ending at a frame boundary after the head is `None`; before it, in
/// a request that has no frame or a response that has no final one, it is
/// [`ReadRequestStreamError::Incomplete`].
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
///   H3_FRAME_UNEXPECTED. A PUSH_PROMISE frame fails it with
///   H3_FRAME_UNEXPECTED on a server, which receives none ([RFC 9114
///   §7.2.5]), and with H3_ID_ERROR on a client, since this endpoint allows
///   no push ([RFC 9114 §4.6]);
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
/// above. The first [`next_frame`](Self::next_frame) of a client's reader,
/// which reads the first frame of the response from a stream that was not
/// read at all, is no exception: dropped while it waits for the first byte,
/// it loses nothing, and dropped after it, in the head, it abandons the
/// reader.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
/// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
/// [RFC 9114 §7.2.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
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
    /// What the reader has of the stream.
    input: Input<LayerOf<S::Choices>>,
    stage: Stage,
    /// What the content of the message is, once its head was read.
    content: Content,
    /// The octets of the DATA frames so far, as their lengths say.
    received: u64,
    /// The method of the request a client sent, which says whether the
    /// response has content, when it is not learned from `method_slot`.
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

/// A reader dropped after the application read a DATA payload to the end of a
/// stream that ended inside it fails the connection ([RFC 9114 §7.1]).
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
impl<S: SharedConnection> Drop for RequestStreamReader<S> {
    fn drop(&mut self) {
        if self.payload_truncated() {
            drop(self.fail_connection(Breach::Truncated));
        }
    }
}

impl<S: SharedConnection> RequestStreamReader<S> {
    /// The reader of the stream `id` for an endpoint in `role`, whose `frames`
    /// are at the first frame that the dispatch of the stream read, and
    /// whose receiving end stops the peer with [`stop_on_drop`] when dropped.
    pub(crate) fn new(
        shared: S,
        id: StreamId,
        role: Role,
        frames: RequestFrames<LayerOf<S::Choices>>,
    ) -> Self {
        Self::with_input(shared, id, role, Input::First(frames))
    }

    /// The reader of the stream `id` for an endpoint in `role`, which has
    /// read nothing of the stream `receive`: its first read reads the first
    /// frame. The receiving end stops the peer with [`stop_on_drop`] when
    /// dropped.
    pub(crate) fn unread(
        shared: S,
        id: StreamId,
        role: Role,
        receive: <LayerOf<S::Choices> as QuicLayer>::ReceiveStream,
    ) -> Self {
        let io = StoppedOnDrop::new(CodelessReceiveStream::new(receive), stop_on_drop(role));
        Self::with_input(shared, id, role, Input::Unread(Poisonable::new(io)))
    }

    fn with_input(shared: S, id: StreamId, role: Role, input: Input<LayerOf<S::Choices>>) -> Self {
        Self {
            cancellation: CancelOnDrop::new(shared.clone(), id),
            shared,
            id,
            role,
            input,
            stage: Stage::Head,
            content: Content::Message { announced: None },
            received: 0,
            request_method: None,
            method_slot: None,
            extended_connect: false,
            reading_section: false,
        }
    }

    /// The reader that shares the method of the request with the writer of
    /// the same stream, through `slot`: a server's reader notes it when it
    /// reads the head of the request, and a client's reader takes it when it
    /// reads the final response.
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
    /// frame boundary after the head, which it does for good ([RFC 9114
    /// §4.1]). A stream that ended before the head is complete is an error
    /// ([`ReadRequestStreamError::Incomplete`]), and the reader reads no
    /// more; the sending end of the stream is not touched.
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
    ) -> Result<
        Option<ReceivedRequestFrame<'_, S>>,
        ReadRequestStreamError<ReceiveError<LayerOf<S::Choices>>>,
    > {
        match self.step().await? {
            Step::Headers(headers) => Ok(Some(RequestStreamFrame::Headers(headers))),
            Step::Data { length } => {
                let frames = self
                    .input
                    .frames_mut()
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
        if let Some(io) = self.input.take_io() {
            io.stop(code);
        }
        self.cancellation.cancel_now();
    }

    /// Gives the receiving end of the stream up, which the connection no
    /// longer reads: the raw stream if the reader has read nothing of it, and
    /// the stream at the frame the reader is at, with what is left of its
    /// payload, if it has ([`ReleasedReceiveStream`]). The peer's QPACK encoder is
    /// told that this endpoint no longer reads the stream, and so is not the
    /// one to acknowledge what comes on it. The peer is not stopped.
    ///
    /// It is `None` when the reader has no stream any more: it was stopped,
    /// or it failed, or the stream ended. It is `None` as well when the
    /// application read the payload of a DATA frame to the end of a stream that
    /// ended inside it, which fails the connection with H3_FRAME_ERROR
    /// ([RFC 9114 §7.1]), and when a read of the first frame was dropped in
    /// the middle of its head: the stream is inside a frame head, and is
    /// given up as when the reader is dropped, which stops the peer.
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    pub fn into_stream(
        mut self,
    ) -> Option<ReleasedReceiveStream<<LayerOf<S::Choices> as QuicLayer>::ReceiveStream>> {
        if self.payload_truncated() {
            // The frame was cut short: the connection fails, and the stream
            // is not given.
            drop(self.fail_connection(Breach::Truncated));
            return None;
        }
        self.cancellation.cancel_now();
        match core::mem::replace(&mut self.input, Input::Gone) {
            Input::Unread(io) if io.check().is_err() => None,
            Input::Unread(io) => Some(ReleasedReceiveStream::Unread(io.into_inner().into_stream())),
            Input::First(frames) | Input::Frames(frames) => {
                let FrameStreamParts { io, state } = frames.into_parts();
                Some(ReleasedReceiveStream::Frames(FrameStream::from_parts(
                    FrameStreamParts {
                        io: io.map_io(StoppedOnDrop::into_stream),
                        state,
                    },
                )))
            }
            Input::Gone => None,
        }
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

    /// What reading a field section failed with.
    fn section_failed(
        &mut self,
        fault: SectionFault<StreamReadError<ReceiveError<LayerOf<S::Choices>>>>,
    ) -> ReaderError<S> {
        match fault {
            SectionFault::Read(fault) => self.read_failed(fault),
            SectionFault::Ended => self.stream_failed(None),
            SectionFault::Malformed(malformed) => self.stop_stream(malformed),
        }
    }

    /// What a read of the frames of the stream failed with.
    fn read_failed(&mut self, fault: StreamFault<LayerOf<S::Choices>>) -> ReaderError<S> {
        match fault {
            Fault::Breach(breach) => self.fail_connection(breach),
            Fault::Stream(source) => self.stream_failed(Some(source)),
            Fault::Interrupted => self.interrupted(),
            Fault::Failed => self.stream_failed(None),
        }
    }

    /// The peer broke a rule that ends the connection: fails it.
    fn fail_connection(&mut self, breach: Breach) -> ReaderError<S> {
        self.stage = Stage::Failed;
        self.cancellation.disarm();
        // The connection closes, and with it the stream.
        if let Some(io) = self.input.take_io() {
            io.done();
        }
        let error = breach.connection_error();
        self.shared.with(|driver| driver.fail(error));
        breach.into_error()
    }

    /// The message is not valid: stops the peer with H3_MESSAGE_ERROR.
    fn stop_stream(&mut self, malformed: MalformedMessageError) -> ReaderError<S> {
        self.stage = Stage::Failed;
        if let Some(io) = self.input.take_io() {
            io.stop(ErrorCode::H3_MESSAGE_ERROR);
        }
        // This endpoint reads the stream no more, whether the application
        // drops the reader or not.
        self.cancellation.cancel_now();
        ReadRequestStreamError::Malformed { source: malformed }
    }

    /// The stream itself failed, or the connection ended: `source` is the
    /// failure of the stream, if the read that met it has one. The connection
    /// having ended is what the stream failed because of, if it has.
    fn stream_failed(
        &mut self,
        source: Option<StreamReadError<ReceiveError<LayerOf<S::Choices>>>>,
    ) -> ReaderError<S> {
        self.stage = Stage::Failed;
        if let Some(io) = self.input.take_io() {
            io.done();
        }
        // The peer reset the stream, which its encoder is told of ([RFC 9204
        // §2.2.2.2]), whether the application drops the reader or not.
        //
        // [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
        self.cancellation.cancel_now();
        match (connection_ended(&self.shared), source) {
            (Some(ended), _) => ended.into(),
            (None, Some(source)) => source.into(),
            // The failure was reported by an earlier read.
            (None, None) => ReadRequestStreamError::Failed,
        }
    }

    /// An earlier read was dropped before it completed: the stream is given
    /// up, as a reader that is dropped gives it up.
    fn interrupted(&mut self) -> ReaderError<S> {
        self.stage = Stage::Failed;
        self.reading_section = false;
        // Dropped, the receiving end stops the peer with the code of its
        // role.
        drop(self.input.take_io());
        self.cancellation.cancel_now();
        ReadRequestStreamError::Interrupted
    }
}
