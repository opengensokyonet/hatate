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
//! - `advance`: reading up to the head of the next frame.
//! - `content`: what the content of a message is, as its head says.
//! - `data_input`: reading a borrowed DATA frame on behalf of the request.
//! - `data_stream`: the DATA frames of a reader read as one stream
//!   ([`DataStreamReader`]).
//! - `input`: what a reader has of its stream, and the heads of its frames.
//! - `received`: inputs to the conversions chosen by a header builder.
//! - `released`: the receiving end a reader gives up.
//! - `section`: reading the field section of a HEADERS frame, prefix first.
//! - `stages`: the steps of a reader through the stages of a message.
//!
//! [`next_frame`]: RequestStreamReader::next_frame
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
//! [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
//! [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
//! [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
mod advance;
mod content;
mod data_input;
mod data_stream;
mod error;
mod fault;
mod frame;
mod input;
mod received;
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
use nitori_codec::staged::MapIo;

pub use data_stream::{DataFrames, DataFramesSource, DataStream, DataStreamReader, NextDataFrame};
pub use error::ReadRequestStreamError;
pub use frame::{
    BuildHeaders, Data, DataPayload, FrameHeader, ReceiveFrame, ReceivedRequestFrame,
    RequestStreamFrame,
};
pub use received::{PseudoHeaderSource, ReceivedFieldLine, ReceivedStart};
pub(crate) use received::{ReceivedLineOf, StartOf};
pub use released::ReleasedReceiveStream;

use crate::{
    Client, ConnectionHandle, LayerOf, RequestStreamRole, SharedConnection,
    codeless::{CodelessReceiveStream, StoppedOnDrop},
    error::StreamReadError,
    head::MalformedMessageError,
    message::{CancelOnDrop, connection_ended},
    protocol::{
        ReadRequest, Selected, StreamSide,
        request_ends::{HandedReceiveOf, Released, hand_receive},
    },
    quic::{ReceiveError, StreamId},
    request_record::RequestRecord,
    state::{RequestFrames, RequestReceiveEnd},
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
enum Step<T> {
    Headers(T),
    Data,
    End,
}

/// What stops the peer when the receiving end of a request stream, held by a
/// reader of an endpoint in `role` or by the dispatch of the stream, is dropped
/// before the stream ended: H3_NO_ERROR for a server, which has the request
/// it needs or has answered it ([RFC 9114 §4.1]), unless its
/// [`ReservedValuePolicy`](crate::ReservedValuePolicy) gives another code to
/// the dispatch, and H3_REQUEST_CANCELLED for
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
/// order using the selected [`ReceiveFrame`] implementation. For example,
/// [`RequestStreamFrame`] holds decoded [`Headers`](crate::Headers) or DATA frames whose payloads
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
///   stopped with H3_MESSAGE_ERROR. A response to HEAD, and one with status 204
///   or 304, has no content, whatever its Content-Length says ([RFC 9110
///   §6.4.1]): any octet in DATA frames makes it malformed;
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
/// its payload still in the stream ([RFC 9204 §2.2.1]). If the peer resets the
/// stream meanwhile, the read fails with it. The section is acknowledged to the
/// peer's encoder once it is read ([RFC 9204 §4.4.1]).
///
/// # Dropping
///
/// Dropped before the stream ended, the reader stops the peer from sending
/// the rest, with H3_NO_ERROR for a server (the application has the request
/// it needs, or has answered it; [RFC 9114 §4.1]), or the reserved code that
/// [`ReservedValuePolicy::no_error_code`](crate::ReservedValuePolicy::no_error_code)
/// gives in its place, and with
/// H3_REQUEST_CANCELLED for a client ([RFC 9114 §4.1.1]), and tells the
/// peer's QPACK encoder that the stream is no longer read ([RFC 9204
/// §4.4.2]). [`stop_sending`](Self::stop_sending) does it with the code the
/// application chooses. A stream that a protocol part aborted for an HTTP
/// datagram was stopped with H3_DATAGRAM_ERROR already, and neither changes
/// that ([RFC 9297 §2]).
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
/// [RFC 9110 §6.4.1]: https://www.rfc-editor.org/rfc/rfc9110.html#section-6.4.1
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
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
pub struct RequestStreamReader<S: SharedConnection, R: RequestStreamRole> {
    stream: MessageReader<S>,
    message: R::Incoming,
}

/// Stream state used by both roles, including the shared request record.
struct MessageReader<S: SharedConnection> {
    request: RequestRecord,
    connection: ConnectionHandle<S>,
    id: StreamId,
    /// What the reader has of the stream.
    input: Input<S::Composition>,
    stage: Stage,
    /// What the content of the message is, once its head was read.
    content: Content,
    /// The octets of the DATA frames so far, as their lengths say.
    received: u64,
    /// A field section is being read: set while a read waits in one, so that
    /// a read dropped there is found.
    reading_section: bool,
    /// Tells the peer's QPACK encoder, when dropped, that the stream is no
    /// longer read; disarmed when the stream ended or the connection fails.
    cancellation: CancelOnDrop<S>,
}

/// A reader dropped with an abort for an HTTP datagram to carry out stops the
/// peer with H3_DATAGRAM_ERROR ([RFC 9297 §2]).
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
impl<S: SharedConnection> Drop for MessageReader<S> {
    fn drop(&mut self) {
        let _ = self.aborted();
    }
}

/// Includes independent receivers for this request, such as copies of
/// its HTTP datagram receiver. The sending side is independent.
impl<S: SharedConnection, R: RequestStreamRole> nitori_sync::IsExclusive
    for RequestStreamReader<S, R>
{
    fn is_exclusive(&self) -> bool {
        crate::protocol::request_end_is_exclusive(
            self.stream.connection.shared(),
            self.stream.id,
            StreamSide::Receive,
        )
    }
}

impl<S: SharedConnection, R: RequestStreamRole> RequestStreamReader<S, R> {
    /// The reader of the stream `id` for an endpoint in `role`, whose `frames`
    /// are at the first frame that the dispatch of the stream read, and
    /// whose receiving end stops the peer when dropped, with the code that the
    /// dispatch gave it.
    pub(crate) fn new(
        shared: S,
        id: StreamId,
        _role: R,
        frames: RequestFrames<S::Composition>,
        request: RequestRecord,
    ) -> Self {
        Self::with_input(shared, id, request, Input::First(frames))
    }

    /// The reader of the stream `id` for an endpoint in `role`, which has
    /// read nothing of the stream `receive`: its first read reads the first
    /// frame. The receiving end stops the peer with [`stop_on_drop`] when
    /// dropped.
    pub(crate) fn unread(
        shared: S,
        id: StreamId,
        _role: R,
        receive: RequestReceiveEnd<S::Composition>,
        request: RequestRecord,
    ) -> Self {
        let io = StoppedOnDrop::new(CodelessReceiveStream::new(receive), stop_on_drop(R::ROLE));
        Self::with_input(shared, id, request, Input::Unread(Poisonable::new(io)))
    }

    fn with_input(
        shared: S,
        id: StreamId,
        request: RequestRecord,
        input: Input<S::Composition>,
    ) -> Self {
        Self {
            message: R::Incoming::default(),
            stream: MessageReader {
                request,
                cancellation: CancelOnDrop::new(shared.clone(), id),
                connection: ConnectionHandle::new(shared),
                id,
                input,
                stage: Stage::Head,
                content: Content::Message { announced: None },
                received: 0,
                reading_section: false,
            },
        }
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
        self.stream.request.abort_handle()
    }

    pub(crate) fn shares_request(&self, slot: &RequestRecord) -> bool {
        self.stream.request.same_request(slot)
    }

    /// The identifier of the request stream ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    pub const fn id(&self) -> StreamId {
        self.stream.id
    }

    /// The connection handle of this request stream.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        &self.stream.connection
    }

    /// Whether the reader is past the head of its message: a client's
    /// reader read the final response, and a server's the head of the
    /// request; or the reader failed or was stopped before. For a protocol
    /// part that acts only before. Not stable.
    #[doc(hidden)]
    pub const fn past_head(&self) -> bool {
        !matches!(self.stream.stage, Stage::Head)
    }

    /// The next frame of the message, or `None` when the stream ended at a
    /// frame boundary after the head, which it does for good ([RFC 9114
    /// §4.1]). A stream that ended before the head is complete is an error
    /// ([`ReadRequestStreamError::Incomplete`]), and the reader reads no
    /// more; the sending end of the stream is not touched.
    ///
    /// Choose a [`ReceiveFrame`] implementation at the call site, for example
    /// `reader.next_frame::<RequestStreamFrame<_>>().await`. A builder error
    /// is delivered with the HEADERS frame. The reader has consumed that
    /// frame and can read the next one. A DATA frame is given with its
    /// payload, which borrows the reader and is read from it. What is left of
    /// a payload that was not read to its end is skipped by the next call,
    /// which gives it up: dropping that call gives back none of what it
    /// skipped.
    ///
    /// # Errors
    ///
    /// [`ReadRequestStreamError`]: the stream failed, the peer broke a rule,
    /// or the reader was abandoned or failed before.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    pub fn next_frame<'a, F>(
        &'a mut self,
    ) -> impl core::future::Future<Output = Result<Option<F>, ReaderError<S>>>
    where
        F: ReceiveFrame<DataPayload<'a, S>>,
        <F::Builder as BuildHeaders>::Start:
            for<'m> From<StartOf<'m, <F::Builder as BuildHeaders>::Request, S::Choices>>,
        <F::Builder as BuildHeaders>::Line: From<ReceivedLineOf<S::Choices>>,
        Selected<S::Composition>: ReadRequest<
                <F::Builder as BuildHeaders>::Storage,
                Request = <F::Builder as BuildHeaders>::Request,
            >,
    {
        self.receive_frame::<F, F::Builder>()
    }

    // Give the builder its own type parameter so the future checking Send
    // need not project it through a payload borrowing this reader.
    async fn receive_frame<'a, F, B>(&'a mut self) -> Result<Option<F>, ReaderError<S>>
    where
        B: BuildHeaders,
        F: ReceiveFrame<DataPayload<'a, S>, Builder = B>,
        B::Start: for<'m> From<StartOf<'m, B::Request, S::Choices>>,
        B::Line: From<ReceivedLineOf<S::Choices>>,
        Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
    {
        match self.step::<B>(|_, _, _| {}).await? {
            Step::Headers(result) => Ok(Some(F::headers(result))),
            Step::Data => {
                let frames = self
                    .stream
                    .input
                    .frames_mut()
                    // invariant: a DATA frame was just given, which only a
                    // reader that has its frames does.
                    .expect("a reader that read a DATA frame has its frames");
                Ok(Some(F::data(Data(DataPayload::new(
                    frames.frame_ref(),
                    &mut self.stream.stage,
                    &self.stream.request,
                    &mut self.stream.cancellation,
                )))))
            }
            Step::End => Ok(None),
        }
    }

    /// Stops the peer from sending on the stream with `code` ([RFC 9000
    /// §3.5]), and tells the peer's QPACK encoder that the stream is no
    /// longer read. The reader reads no more. A stream that a protocol part
    /// aborted for an HTTP datagram is stopped with H3_DATAGRAM_ERROR
    /// instead ([RFC 9297 §2]).
    ///
    /// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub fn stop_sending(&mut self, code: ErrorCode) {
        if self.stream.aborted().is_none() {
            self.stream.stop(code);
        }
    }

    /// Gives the receiving end of the stream up, which the connection no
    /// longer reads: the raw stream if the reader has read nothing of it, and
    /// the stream at the frame the reader is at, with what is left of its
    /// payload, if it has ([`ReleasedReceiveStream`]). The peer's QPACK encoder is
    /// told that this endpoint no longer reads the stream, and so is not the
    /// one to acknowledge what comes on it. The peer is not stopped.
    ///
    /// The stream is the one of the QUIC layer, or a
    /// [`RequestReceiveStream`](crate::RequestReceiveStream) when the
    /// composition has a part that aborts requests, such as HTTP Datagrams.
    ///
    /// It is `None` when the reader has no stream any more: it was stopped,
    /// or it failed, or the stream ended. It is `None` as well when a read of
    /// a frame was dropped in the middle of its head: the stream is
    /// inside a frame head, and is given up as when the reader is dropped,
    /// which stops the peer.
    ///
    /// A stream that a protocol part aborted for an HTTP datagram is stopped
    /// with H3_DATAGRAM_ERROR ([RFC 9297 §2]), and `None`.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub fn into_stream(mut self) -> Option<Released<S>> {
        self.stream.take_stream()
    }

    /// Gives the receiving end up as [`into_stream`](Self::into_stream) does, but
    /// wherever the reader is in it, even in the middle of a frame head.
    ///
    /// Only for WebTransport: a session that this endpoint closed drops all that
    /// still comes and waits for the end of the stream, so where a frame begins
    /// makes no difference to it. Not stable.
    #[doc(hidden)]
    pub fn into_unframed_stream(mut self) -> Option<HandedReceiveOf<S>> {
        let reader = &mut self.stream;
        if reader.stage == Stage::Failed || reader.aborted().is_some() {
            return None;
        }
        let io = reader.input.take_io()?;
        let side = reader.cancellation.hand_over();
        Some(hand_receive::<S>(io.into_stream(), side))
    }
}

impl<S: SharedConnection> MessageReader<S> {
    /// Stops the peer from sending on the stream with `code`, as
    /// [`RequestStreamReader::stop_sending`] does.
    fn stop(&mut self, code: ErrorCode) {
        self.stage = Stage::Failed;
        if let Some(io) = self.input.take_io() {
            io.stop(code);
        }
        self.cancellation.cancel_now();
    }

    /// Gives the receiving end of the stream up, as
    /// [`RequestStreamReader::into_stream`] does, and keeps the reader, which
    /// has no stream after it.
    fn take_stream(&mut self) -> Option<Released<S>> {
        // An abort, or the end of the stream, during a DATA loan leaves the
        // stream in place.
        if self.stage == Stage::Failed {
            return None;
        }
        if self.aborted().is_some() {
            return None;
        }
        match core::mem::replace(&mut self.input, Input::Gone) {
            Input::Unread(io) if io.check().is_ok() => {
                let side = self.cancellation.hand_over();
                let stream = hand_receive::<S>(io.into_inner().into_stream(), side);
                Some(ReleasedReceiveStream::Unread(stream))
            }
            Input::First(frames) | Input::Frames(frames) => {
                let FrameStreamParts { io, state } = frames.into_parts();
                // A read was dropped in the middle of a head.
                if io.check().is_err() {
                    drop(io);
                    self.cancellation.cancel_now();
                    return None;
                }
                let side = self.cancellation.hand_over();
                Some(ReleasedReceiveStream::Frames(FrameStream::from_parts(
                    FrameStreamParts {
                        io: io.map_io(|io| hand_receive::<S>(io.into_stream(), side)),
                        state,
                    },
                )))
            }
            Input::Unread(_) | Input::Gone => {
                self.cancellation.cancel_now();
                None
            }
        }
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
            // An abort that came since the read looked for one fails it.
            Fault::Stream(source) => match self.cancellation.pending_abort(&self.request) {
                Some(reason) => self.abort(reason),
                None => self.stream_failed(Some(source)),
            },
            Fault::Interrupted => self.interrupted(),
            Fault::Failed => self.stream_failed(None),
        }
    }

    /// The peer broke a rule that ends the connection: fails it.
    fn fail_connection(&mut self, breach: Breach) -> ReaderError<S> {
        self.stage = Stage::Failed;
        // The connection closes, and with it the stream.
        if let Some(io) = self.input.take_io() {
            io.done();
        }
        self.cancellation.fail_connection(breach.connection_error());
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
        match (connection_ended(self.connection.shared()), source) {
            (Some(ended), _) => ended.into(),
            (None, Some(source)) => source.into(),
            // The failure was reported by an earlier read.
            (None, None) => ReadRequestStreamError::Failed,
        }
    }

    /// Stop this direction once and let the requesting read report why.
    fn aborted(&mut self) -> Option<crate::protocol::RequestAbort> {
        let reason = self.cancellation.pending_abort(&self.request)?;
        self.stop(reason.code());
        Some(reason)
    }

    /// Carries out `reason`, taken while a read waited.
    fn abort(&mut self, reason: crate::protocol::RequestAbort) -> ReaderError<S> {
        self.stop(reason.code());
        ReadRequestStreamError::aborted(reason)
    }

    /// An earlier read was dropped before it completed: the stream is given
    /// up, as a reader that is dropped gives it up.
    fn interrupted(&mut self) -> ReaderError<S> {
        self.stage = Stage::Failed;
        self.reading_section = false;
        // Dropped, the receiving end stops the peer with the code it was
        // given.
        drop(self.input.take_io());
        self.cancellation.cancel_now();
        ReadRequestStreamError::Interrupted
    }
}

impl<S: SharedConnection> RequestStreamReader<S, Client> {
    /// The final response status code, once received. Informational responses
    /// do not count. For extensions; not stable.
    #[doc(hidden)]
    pub const fn final_response_status(&self) -> Option<iku_semantics::status::StatusCode> {
        self.message.final_response
    }
}

/// An extension owning its response stream can publish the final status
/// during the same connection entry that decoded it. The reader checks
/// the whole section first, including when the local builder failed.
/// This entry does not expose the driver or its other components.
#[doc(hidden)]
pub async fn read_response_with<S, B, N>(
    reader: &mut RequestStreamReader<S, Client>,
    proof: N::Proof,
    mut settled: impl for<'a> FnMut(
        nitori_driver::driver::Lent<
            'a,
            <S::Composition as crate::ConnectionComposition>::Driver,
            nitori_driver::call::RootOf<<S::Composition as crate::ConnectionComposition>::Driver>,
            N,
        >,
        iku_semantics::status::StatusCode,
        Option<crate::protocol::ContentField>,
    ),
) -> Result<Result<B::Output, B::Error>, ReaderError<S>>
where
    S: SharedConnection,
    B: BuildHeaders,
    B::Start: for<'m> From<StartOf<'m, B::Request, S::Choices>>,
    B::Line: From<ReceivedLineOf<S::Choices>>,
    Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
    N: nitori_driver::driver::AuthorizedNeed,
    <S::Composition as crate::ConnectionComposition>::Driver: nitori_driver::driver::Lend<
            nitori_driver::call::RootOf<<S::Composition as crate::ConnectionComposition>::Driver>,
            N,
        >,
{
    if reader.past_head() {
        return Err(ReadRequestStreamError::Failed);
    }
    N::authorize(proof);
    let response = reader
        .step::<B>(|driver, status, content| {
            // A successful decode still holds this connection. No other
            // entry can remove the live tree between these component loans.
            driver
                .lend::<N, _>(|needs| settled(needs, status, content))
                .expect("the response was just decoded on this live connection");
        })
        .await?;
    let Step::Headers(result) = response else {
        unreachable!("the head stage rejects DATA and FIN before a response")
    };
    Ok(result)
}
