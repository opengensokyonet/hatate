//! The WebTransport session the application declares on a request stream
//! ([`Session`]), and why a declaration failed ([`DeclareSessionError`]).
use core::pin::Pin;

use hatate_connection::{
    ConnectionHandle, ConnectionLoan, FinishRequestStreamError, HttpReceive, HttpSend, LayerOf,
    ReceiveEnd, RequestStreamRole, SendEnd, SharedConnection,
    error::ConnectionEnd,
    quic::{BidirectionalStream, Metadata, ReceiveError, SendError, StreamId},
};
use hatate_wire::error_code::ErrorCode;
use snafu::{ResultExt as _, Snafu};

use crate::connection::{WebTransportConnection, lend_sessions};

mod capsule_type;
mod write_capsule;
use capsule_type::SessionCapsuleType;
pub use write_capsule::WriteCapsuleError;
mod close;
mod connect_stream;
mod datagrams;
mod declare;
mod event;
mod response;
mod running;
#[cfg(test)]
mod tests;
pub use response::{
    ForbiddenSessionStatusError, Handshake, ReadResponse, ReadResponseError, ResponseError,
    ResponseHeaders, WriteResponseError,
};
use running::WriterEnd;
pub use running::{
    LocalSession, RunningSession, SessionClaimError, SessionCore, SessionDriver, SessionReader,
    SessionStorage, SessionWriter,
};

pub use close::{CloseSessionError, RequestDrainError, WriteCloseSessionCapsuleError};
pub use connect_stream::{ConnectStreamReader, ConnectStreamWriter};
pub use datagrams::{WtDatagramReceiver, WtDatagramSender};
pub use declare::{
    ClientRequirement, DeclareDatagramError, DeclareSessionError, ServerRequirement,
};
pub use event::{
    CapsuleValue, NextEventError, ReadCapsuleValueError, ReceivedClose, SessionEvent,
    UninterpretedCapsule,
};

/// The two ends of a request stream, as the connection hands them out.
type Request<S, R> = BidirectionalStream<ReceiveEnd<S, R>, SendEnd<S, R>>;

pin_project_lite::pin_project! {
    /// An extended CONNECT request declared as a WebTransport session
    /// by [`Session::declare`] ([draft §3.2]).
    ///
    /// # Handshake
    ///
    /// The session owns both ends of the CONNECT stream. Each operation owns
    /// it until it returns a [handshake outcome](Handshake). A server calls
    /// [`Session::write_response`] and a client calls [`Session::read_response`].
    /// [`Handshake::Informational`] returns the session for the next response.
    /// A client can use [`ResponseHeaders`] or a custom builder whose output
    /// implements [`iku_semantics::head::ResponseControl`]. The checked final
    /// status settles the handshake even if the builder fails.
    ///
    /// A valid 2xx response other than 204, 205 or 206 establishes the
    /// session only while both CONNECT directions remain open.
    /// The request and the accepting response must omit
    /// Content-Length and Content-Type (RFC 9297 §3.2).
    /// The client receives [`Handshake::Established`] on reading the
    /// successful head. The server receives it when local QUIC accepts the
    /// last byte of the HEADERS frame, without waiting for acknowledgment.
    /// Dropping a response future abandons CONNECT, even before the first
    /// byte. A failed exchange may leave only a [ClosingSession].
    ///
    /// Once the final response can no longer be exchanged, establishment
    /// waits end immediately, even while the application holds a
    /// [`ClosingSession`].
    ///
    /// Other final responses reject the session. A server rejects as soon
    /// as its writer accepts the final status, before encoding the frame.
    /// The Capsule Protocol forbids 204, 205 and 206 (RFC 9297 §3.2).
    /// The session writer refuses to send these statuses. A client receiving
    /// one must treat the response as malformed and abort with H3_MESSAGE_ERROR.
    /// Only [`RejectedSession::connect_stream`] lends the HTTP exchange.
    ///
    /// # Data streams and datagrams
    ///
    /// [`Self::share`] shares the data streams and datagrams with other
    /// tasks, including while this session is performing the handshake.
    /// All senders may send from declaration. All receivers wait until local
    /// establishment, then share one queue in arrival order. Rejection or
    /// termination before establishment discards early datagrams. If a side of
    /// the CONNECT stream closed before the declaration, the session has no
    /// datagrams at all ([`Self::declare`]).
    ///
    /// Termination stops new datagrams in both directions, even while a
    /// closing capsule is still being written or the reader awaits FIN.
    /// After establishment, receivers can drain the queue on termination
    /// or normal connection shutdown. Each datagram is delivered once.
    ///
    /// # Running the session
    ///
    /// A successful handshake returns a [`SessionCore`]. Use [`SessionCore::run_with`]
    /// to choose storage, or claim a reader, driver and writers directly.
    /// Keep polling [`SessionDriver`]
    /// alongside the connection driver. The reader and writer can run in
    /// separate tasks, each handling one capsule at a time.
    ///
    /// Call [`SessionReader::next_event`] in a loop. The driver waits for
    /// the reader to take each drain request before proceeding. For a
    /// capsule it leaves to the application, the driver stops at the start
    /// of the value. The event gives the original header and a bounded
    /// [`CapsuleValue`] on which the application can run a parser. The
    /// driver handles DATA frame boundaries while that parser reads. The
    /// writer can send a capsule between reads of the current value.
    ///
    /// The driver skips any unread bytes before reading the next header.
    ///
    /// Use [`SessionWriter::request_drain`] or [`SessionWriter::close`] for
    /// the session's notifications. [`SessionWriter::write_capsule`] takes
    /// an `iku_capsule::Capsule` and returns `iku_capsule::TlvOutput`
    /// with the combined header report and the payload encoder's output.
    /// It consumes the input even on error. A type handled by the session
    /// or a capsule too large for DATA is rejected before writing and
    /// leaves the session usable. The session checks the numeric type,
    /// regardless of its width or the application's type representation.
    ///
    /// WebTransport flow control depends on both endpoints’ [`crate::Settings`] ([draft §5.1]). The driver
    /// skips flow-control capsules when disabled. It always rejects WT_MAX_STREAM_DATA and
    /// WT_STREAM_DATA_BLOCKED, which are prohibited ([draft §5.4]).
    ///
    /// # Cancellation and termination
    ///
    /// Until a read or write takes its turn, cancelling the wait preserves
    /// the driver's progress. A capsule offered to the reader stays available
    /// for the next call. While holding a payload, the application can cancel
    /// an individual read and resume later. Dropping the payload skips the
    /// remainder. A write may be cancelled up to the first DATA byte. After
    /// that byte cancellation aborts CONNECT with [`SessionEnd::WriteCancelled`].
    ///
    /// After startup, [`SessionWriter::finish`] sends FIN without a close
    /// capsule and [`SessionWriter::abort`] aborts both directions.
    /// A peer close capsule ends the session immediately. The driver
    /// checks the tail for FIN before delivering [`SessionEvent::Closed`].
    /// A FIN alone gives [`ReceivedClose::Fin`] ([draft §6]). In either
    /// case the reader can take the close details once.
    /// The driver can complete before the reader takes the details.
    /// The operation that failed reports its error. The driver returns
    /// [`SessionEnd`], also available through [`TerminatedSessionError`].
    /// Dropping the driver before the session ends gives
    /// [`SessionEnd::DriverDropped`]. After a peer close the cause remains
    /// [`SessionEnd::PeerClosed`], even if the tail check fails or is abandoned.
    /// A failed check gives the reader the stream error instead of a close event.
    ///
    /// Rejection, termination or dropping the session before startup
    /// releases the connection's session slot.
    ///
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    /// [draft §5.4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.4
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    #[must_use = "complete the handshake or explicitly end CONNECT"]
    pub struct Session<S: WebTransportConnection, R: RequestStreamRole> {
        id: StreamId,
        resets: crate::streams::StreamResets,
        connection: ConnectionHandle<S>,
        #[pin]
        reader: ConnectReader<S, R>,
        writer: ConnectWriter<S, R>,
        end: Option<SessionEnd>,
        signal: crate::flow::Signal,
        datagram_sender: WtDatagramSender<S>,
        datagram_receiver: WtDatagramReceiver<S>,
        phase: SessionState,
    }
}

/// The sending end of the CONNECT stream, as a [`Session`] holds it.
enum ConnectWriter<S: WebTransportConnection, R: RequestStreamRole> {
    /// The application writes the final response with it, and the session
    /// writes its capsules once established.
    Open(HttpSend<S, R>),
    /// One poll of an application encoder owns the writer. If the other
    /// task terminates the session, apply its action on return from that poll.
    Polling(AfterPoll),
    /// The session is done with it. The operation that borrows the session
    /// ends the stream when it no longer does.
    Ending(HttpSend<S, R>, WriterEnd),
    /// The session finished the stream: after its WT_CLOSE_SESSION capsule,
    /// in response to the end of the session that the peer sent, or for the
    /// application ([`Session::finish`]).
    Finished,
    /// The stream was reset: the session found the CONNECT stream
    /// malformed, reading it failed, writing a capsule failed or was
    /// dropped, the session could not finish it, or the application aborted
    /// it ([`Session::abort`]).
    Reset,
}

enum AfterPoll {
    Return,
    Finish,
    Reset(ErrorCode),
}

impl<S: WebTransportConnection, R: RequestStreamRole> ConnectWriter<S, R> {
    fn polling(&self) -> bool {
        matches!(self, Self::Polling(_))
    }

    fn take_for_poll(&mut self) -> HttpSend<S, R> {
        let Self::Open(writer) = core::mem::replace(self, Self::Polling(AfterPoll::Return)) else {
            unreachable!("an active write owns the open sending end")
        };
        writer
    }

    /// Takes the sending end back after a poll, to be ended if the session
    /// ended meanwhile.
    fn returned(&mut self, writer: HttpSend<S, R>) {
        let Self::Polling(after) = core::mem::replace(self, Self::Open(writer)) else {
            unreachable!("only the current poll can return the sending end")
        };
        match after {
            AfterPoll::Return => {}
            AfterPoll::Finish => self.finish_later(),
            AfterPoll::Reset(code) => self.reset_later(code),
        }
    }

    /// Has the operation finish the stream when it no longer borrows the
    /// session, if it is open.
    fn finish_later(&mut self) {
        *self = match core::mem::replace(self, Self::Finished) {
            Self::Open(writer) => Self::Ending(writer, WriterEnd::Finish),
            Self::Polling(AfterPoll::Return) => Self::Polling(AfterPoll::Finish),
            done => done,
        }
    }

    /// Has the operation reset the stream with `code` when it no longer
    /// borrows the session, if it is open.
    fn reset_later(&mut self, code: ErrorCode) {
        *self = match core::mem::replace(self, Self::Reset) {
            Self::Open(writer) => Self::Ending(writer, WriterEnd::Reset(code)),
            Self::Polling(_) => Self::Polling(AfterPoll::Reset(code)),
            done => done,
        }
    }

    /// Finishes the stream, if it is open.
    ///
    /// # Errors
    ///
    /// [`FinishRequestStreamError`]: the stream could not be finished, and
    /// the writer reset it.
    fn finish(&mut self) -> Result<(), FinishRequestStreamError<SendErrorOf<S>>> {
        match core::mem::replace(self, Self::Finished) {
            Self::Open(writer) => writer.finish().inspect_err(|_| *self = Self::Reset),
            Self::Polling(AfterPoll::Return) => {
                *self = Self::Polling(AfterPoll::Finish);
                Ok(())
            }
            done => {
                *self = done;
                Ok(())
            }
        }
    }

    /// Resets the stream with `code`, if it is open.
    fn reset(&mut self, code: ErrorCode) {
        match core::mem::replace(self, Self::Reset) {
            Self::Open(writer) => writer.reset(code),
            Self::Polling(_) => *self = Self::Polling(AfterPoll::Reset(code)),
            done => *self = done,
        }
    }
}

struct ConnectReader<S: WebTransportConnection, R: RequestStreamRole> {
    reader: Option<HttpReceive<S, R>>,
}
impl<S: WebTransportConnection, R: RequestStreamRole> ConnectReader<S, R> {
    fn stop(self: Pin<&mut Self>, code: ErrorCode) {
        if let Some(reader) = self.get_mut().reader.take() {
            reader.stop_sending(code)
        }
    }
}

/// The two ends of a rejected session's CONNECT stream, borrowed from
/// [`RejectedSession::connect_stream`] for the remainder of the HTTP exchange.
///
/// Each operation borrows its handle again. The two handles can be used
/// independently. Neither can replace or take the end the session owns.
pub struct ConnectStream<'a, S: WebTransportConnection, R: RequestStreamRole> {
    /// The reader, which reads the frames of the stream and the data stream
    /// of its DATA frames.
    pub reader: ConnectStreamReader<'a, S, R>,
    /// The writer.
    pub writer: ConnectStreamWriter<'a, S, R>,
}

/// A rejected CONNECT request. The session slot is already free.
///
/// ```compile_fail,E0599
/// use hatate_connection::Server;
/// use hatate_connection_web_transport::{RunningSession, WebTransportConnection};
///
/// fn borrow<S: WebTransportConnection + 'static>(mut live: RunningSession<S,Server,hatate_connection_web_transport::LocalSession<S,Server>>) {
///     live.connect_stream();
/// }
/// ```
///
/// ```compile_fail,E0599
/// use hatate_connection::Client;
/// use hatate_connection_web_transport::{Session, WebTransportConnection};
/// fn borrow<S: WebTransportConnection>(mut pending: Session<S, Client>) {
///     pending.connect_stream();
/// }
/// ```
///
/// ```compile_fail,E0308
/// use hatate_connection::{HttpSend, Server};
/// use hatate_connection_web_transport::{RejectedSession, WebTransportConnection};
/// fn replace<S: WebTransportConnection>(mut rejected: RejectedSession<S, Server>, other: HttpSend<S, Server>) {
///     let mut stream = rejected.connect_stream().unwrap();
///     core::mem::replace(&mut stream.writer, other);
/// }
/// ```
#[must_use = "complete the remaining HTTP exchange"]
pub struct RejectedSession<S: WebTransportConnection, R: RequestStreamRole>(Session<S, R>);

impl<S: WebTransportConnection, R: RequestStreamRole> RejectedSession<S, R> {
    /// Borrows both ends of the CONNECT stream for the rest of the
    /// response to a rejected request. Use [`finish`](Self::finish) or
    /// [`abort`](Self::abort) to end the stream.
    ///
    /// Returns `None` if the connection panicked or no longer permits the loan.
    pub fn connect_stream(&mut self) -> Option<ConnectStream<'_, S, R>> {
        let session = Pin::new(&mut self.0);
        if session.end.is_some() || session.phase != SessionState::Rejected {
            return None;
        }
        let stream = session.id;
        let unavailable = lend_sessions(&session.connection, |loan| match loan {
            ConnectionLoan::Live(sessions) => sessions.state(stream) != SessionState::Rejected,
            ConnectionLoan::Ended(ended) => {
                ended.end == ConnectionEnd::Panicked
                    || ended.kept.state(stream) != SessionState::Rejected
            }
        });
        if unavailable {
            return None;
        }
        let this = session.project();
        let ConnectWriter::Open(writer) = this.writer else {
            return None;
        };
        Some(ConnectStream {
            reader: ConnectStreamReader::new(
                this.reader.get_mut().reader.as_mut()?,
                stream,
                this.connection,
            ),
            writer: ConnectStreamWriter::new(writer, stream, this.connection),
        })
    }

    /// Submits FIN and ends access to both HTTP components. The receive
    /// handle stays alive until drop so the peer can still finish its side.
    /// An incomplete message may prevent a clean finish.
    pub fn finish(&mut self) -> Result<(), FinishSessionError<SendErrorOf<S>>> {
        Pin::new(&mut self.0).finish()
    }

    /// Stops and resets the remaining CONNECT directions with `code`.
    pub fn abort(mut self, code: ErrorCode) -> Result<(), TerminatedSessionError> {
        Pin::new(&mut self.0).abort(code)
    }
}

/// A failed exchange that still owns the CONNECT ends. Establishment waits
/// have ended. Finishing, aborting or dropping this value releases the slot
/// if a rejection did not already release it.
///
/// ```compile_fail,E0599
/// use hatate_connection::Client;
/// use hatate_connection_web_transport::{ClosingSession, ResponseHeaders, WebTransportConnection};
/// fn retry<S: WebTransportConnection + 'static>(closing: ClosingSession<S, Client>) {
///     closing.read_response::<ResponseHeaders>();
/// }
/// ```
#[must_use = "finish or abort the CONNECT stream"]
pub struct ClosingSession<S: WebTransportConnection, R: RequestStreamRole>(Session<S, R>);

impl<S: WebTransportConnection, R: RequestStreamRole> ClosingSession<S, R> {
    /// Attempts FIN. An incomplete message may prevent a clean finish.
    pub fn finish(mut self) -> Result<(), FinishSessionError<SendErrorOf<S>>> {
        Pin::new(&mut self.0).finish()
    }

    /// Stops and resets the remaining CONNECT directions with `code`.
    pub fn abort(mut self, code: ErrorCode) -> Result<(), TerminatedSessionError> {
        Pin::new(&mut self.0).abort(code)
    }
}

/// How the session ended, independently of the handshake state.
/// The reader receives the details of a peer close once. A failing
/// operation keeps its original error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionEnd {
    /// A session flow control violation aborted CONNECT.
    FlowControl {
        /// The particular rule the peer violated.
        source: crate::FlowControlError,
    },
    /// A CONNECT direction was already closed before establishment.
    /// The connection tracks the closure independently of its cause.
    ConnectClosed,
    /// The peer sent WT_CLOSE_SESSION or ended its CONNECT stream with FIN.
    /// A subsequent error reading the tail does not change this cause.
    PeerClosed,
    /// This endpoint closed or finished the CONNECT stream.
    LocallyClosed,
    /// This endpoint aborted the CONNECT stream.
    Aborted {
        /// The HTTP/3 error code supplied by the application.
        code: ErrorCode,
    },
    /// A read failed or the CONNECT stream was malformed.
    ReadFailed,
    /// A write or its final FIN failed.
    WriteFailed,
    /// An application poll unwound while reading a capsule value.
    ReadCancelled,
    /// The application abandoned a capsule write it had taken over.
    WriteCancelled,
    /// The resident session driver was dropped before the session ended.
    DriverDropped,
}

/// An operation could not proceed because the session has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Snafu)]
#[snafu(display("the WebTransport session was terminated"))]
pub struct TerminatedSessionError {
    /// How it ended.
    pub end: SessionEnd,
}

/// Why [`Session::finish`] or [`SessionWriter::finish`] could not finish
/// the CONNECT stream. `W` is the error of its sending end.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum FinishSessionError<W> {
    /// Another handle is writing a capsule. Retry at the next boundary.
    #[snafu(display("a capsule write is in progress"))]
    Writing,
    /// The session was terminated, and its CONNECT stream was ended
    /// already.
    #[snafu(transparent)]
    Terminated {
        /// That it was.
        source: TerminatedSessionError,
    },
    /// [`HttpSend::finish`] failed and reset the stream.
    /// The session has ended.
    ///
    /// [`HttpSend::finish`]: hatate_connection::HttpSend::finish
    #[snafu(display("could not finish the CONNECT stream"))]
    Finish {
        /// Why.
        source: FinishRequestStreamError<W>,
    },
}

/// Where a [`Session`] is in its establishment ([draft §3.2]).
///
/// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SessionState {
    /// The session is waiting for the final response. This includes the
    /// time a server is writing a successful response, until the entire
    /// HEADERS frame has been handed to QUIC.
    ///
    /// If a failed exchange leaves only a [`ClosingSession`], the session
    /// keeps its slot until cleanup. Cancelling the exchange releases it.
    Declared,
    /// The server finished writing or the client read a valid 2xx response
    /// other than 204, 205 or 206.
    Established,
    /// The final status rejected the session. This includes 204, 205 and
    /// 206, which the Capsule Protocol forbids (RFC 9297 §3.2).
    Rejected,
}

impl<S: WebTransportConnection, R: RequestStreamRole> Session<S, R> {
    pub(crate) fn address(&self) -> crate::streams::SessionAddress<S> {
        crate::streams::SessionAddress {
            connection: self.connection.clone(),
            session: self.id,
            resets: self.resets,
        }
    }

    /// The session ID: the identifier of the CONNECT stream ([draft §4]).
    ///
    /// [draft §4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// Ends the CONNECT stream before the handshake completes.
    ///
    /// # Errors
    ///
    /// Returns [`FinishSessionError`] if the session already ended or
    /// [`HttpSend::finish`] failed, including when a server has
    /// sent no final response. A failed finish also ends the session.
    pub fn finish(self: Pin<&mut Self>) -> Result<(), FinishSessionError<SendErrorOf<S>>> {
        self.check_not_terminated()?;
        forget(&self.datagram_receiver, self.id);
        let this = self.project();
        let finished = this.writer.finish();
        *this.end = Some(if finished.is_ok() {
            SessionEnd::LocallyClosed
        } else {
            SessionEnd::WriteFailed
        });
        finished.context(finish_session_error::FinishSnafu)
    }

    /// Aborts the CONNECT stream during the handshake ([draft §6]).
    /// Resets this endpoint's side and requests that the peer stop sending
    /// with the same HTTP/3 error code. No capsule is written.
    ///
    /// A server may reject a session with H3_REQUEST_REJECTED instead of
    /// sending a response. After establishment, a client that requires
    /// protocol negotiation should use [`SessionWriter::abort`] with
    /// [`WT_ALPN_ERROR`] if the server selected no protocol or one the
    /// client did not offer ([draft §3.3]).
    ///
    /// # Errors
    ///
    /// Returns [`TerminatedSessionError`] if the session already ended.
    ///
    /// [draft §3.3]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.3
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    /// [`WT_ALPN_ERROR`]: hatate_wire_web_transport::WT_ALPN_ERROR
    pub fn abort(self: Pin<&mut Self>, code: ErrorCode) -> Result<(), TerminatedSessionError> {
        self.check_not_terminated()?;
        forget(&self.datagram_receiver, self.id);
        let this = self.project();
        *this.end = Some(SessionEnd::Aborted { code });
        this.reader.stop(code);
        this.writer.reset(code);
        Ok(())
    }

    /// Terminates CONNECT with `WT_FLOW_CONTROL_ERROR` when a flow control
    /// violation occurs after the final response settled but before the
    /// session was handed to a [`SessionDriver`].
    fn abort_for_flow_control(mut self, source: crate::FlowControlError) -> TerminatedSessionError {
        forget(&self.datagram_receiver, self.id);
        let this = core::pin::Pin::new(&mut self).project();
        let end = SessionEnd::FlowControl { source };
        *this.end = Some(end);
        this.reader
            .stop(hatate_wire_web_transport::WT_FLOW_CONTROL_ERROR);
        this.writer
            .reset(hatate_wire_web_transport::WT_FLOW_CONTROL_ERROR);
        TerminatedSessionError { end }
    }

    /// Whether the session was not terminated.
    ///
    /// # Errors
    ///
    /// [`TerminatedSessionError`]: it was.
    fn check_not_terminated(&self) -> Result<(), TerminatedSessionError> {
        match self
            .signal
            .error()
            .map(|source| SessionEnd::FlowControl { source })
            .or(self.end)
        {
            Some(end) => Err(TerminatedSessionError { end }),
            None => Ok(()),
        }
    }

    /// Sends HTTP datagrams for this session. All clones can send as soon
    /// as the session is declared and stop on rejection or termination. They
    /// cannot send at all if a side of the CONNECT stream closed before the
    /// declaration ([`Self::declare`]).
    /// Sending borrows the handle mutably, so each task has a clone.
    pub const fn datagram_sender(&self) -> &WtDatagramSender<S> {
        &self.datagram_sender
    }

    /// Receives HTTP datagrams from the queue shared by all clones. Each
    /// datagram is delivered once. Receivers wait for local establishment.
    /// If the session ends before then, including by rejection, the queue
    /// is discarded. Otherwise receivers can drain the datagrams already
    /// queued when the session terminates or the connection ends normally.
    /// If a side of the CONNECT stream closed before the declaration, there
    /// are no datagrams from the start ([`Self::declare`]).
    /// Receiving borrows the handle mutably, so each task has a clone.
    pub const fn datagram_receiver(&self) -> &WtDatagramReceiver<S> {
        &self.datagram_receiver
    }
}

/// Closes both directions of datagrams and has the connection forget the
/// session on `stream`, in one operation of the connection. A CONNECT writer can
/// still have a final frame to send. What came for a session that was not
/// established is dropped.
fn forget<S: WebTransportConnection>(receiver: &WtDatagramReceiver<S>, stream: StreamId) {
    receiver.with_session(|loan| match loan {
        Ok(mut loan) => {
            let declared = loan.owner.state(stream) == SessionState::Declared;
            loan.owner.terminated(stream);
            loan.datagrams.close_datagrams_for_protocol(declared);
        }
        Err(ended) => ended.kept.terminated(stream),
    });
}

/// Ends what waits for the establishment of the declared session on `stream`,
/// which its final response can no longer give. The session itself goes on until
/// the application ends it.
fn unanswered<S: WebTransportConnection>(receiver: &WtDatagramReceiver<S>, stream: StreamId) {
    receiver.with_session(|loan| {
        // The end of the connection ended the waits.
        if let Ok(mut loan) = loan
            && loan.owner.unanswered(stream)
        {
            loan.datagrams.close_datagrams_for_protocol(true);
        }
    });
}

/// The failure of the sending end of a stream of the connection `S`.
type SendErrorOf<S> = SendError<LayerOf<<S as SharedConnection>::Choices>>;

/// The failure of the receiving end of a stream of the connection `S`.
type ReceiveErrorOf<S> = ReceiveError<LayerOf<<S as SharedConnection>::Choices>>;

/// The metadata of bytes read from the CONNECT stream.
type MetadataOf<S> = Metadata<LayerOf<<S as SharedConnection>::Choices>>;
