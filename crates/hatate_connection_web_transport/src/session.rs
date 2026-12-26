//! The WebTransport session the application declares on a request stream
//! ([`Session`]), and why a declaration failed ([`DeclareSessionError`]).
use core::pin::Pin;

use hatate_connection::{
    ConnectionHandle, ConnectionLoan, DataStreamReader, FinishRequestStreamError, HttpReceive,
    HttpSend, LayerOf, ReceiveEnd, RequestStreamReader, RequestStreamRole, RequestStreamWriter,
    SendEnd, SharedConnection,
    error::ConnectionEnd,
    quic::{BidirectionalStream, Metadata, ReceiveError, SendError, StreamId},
};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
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
    ForbiddenSessionStatusError, HandshakeError, ReadResponseError, ResponseHeaders,
    WriteResponseError,
};
use running::WriterEnd;
pub use running::{RunningSession, SessionDriver, SessionReader, SessionWriter, StartSessionError};

pub use close::{CloseSessionError, RequestDrainError, WriteCloseSessionCapsuleError};
pub use connect_stream::{ConnectStreamReader, ConnectStreamWriter};
pub use datagrams::{WtDatagramReceiver, WtDatagramSender};
pub use declare::{
    ClientRequirement, DeclareDatagramError, DeclareSessionError, ServerRequirement,
};
pub use event::{
    CapsuleValue, FinishCapsule, NextEventError, ReadCapsuleValueError, ReceivedClose,
    SessionEvent, UninterpretedCapsule,
};

/// The two ends of a request stream, as the connection hands them out.
type Request<S, R> =
    BidirectionalStream<RequestStreamReader<ReceiveEnd<S, R>>, RequestStreamWriter<SendEnd<S, R>>>;

pin_project_lite::pin_project! {
    /// An extended CONNECT request declared as a WebTransport session
    /// by [`Session::declare`] ([draft §3.2]).
    ///
    /// # Handshake
    ///
    /// The session owns both ends of the CONNECT stream. Keep it by value
    /// and borrow it mutably for each response. A server calls
    /// [`Session::write_response`] and a client calls [`Session::read_response`].
    /// Informational responses leave the session [`SessionState::Declared`].
    /// A client can use [`ResponseHeaders`] or a custom builder whose output
    /// implements [`iku_semantics::head::ResponseControl`]. The checked final
    /// status settles the handshake even if the builder fails.
    ///
    /// A valid 2xx response other than 204, 205 or 206 establishes the
    /// session. The request and the accepting response must omit
    /// Content-Length and Content-Type (RFC 9297 §3.2).
    /// The client reaches [`SessionState::Established`] on reading the
    /// successful head. The server reaches it when local QUIC accepts the
    /// last byte of the HEADERS frame, without waiting for acknowledgment.
    /// An interrupted write before that point leaves the session declared.
    /// Use [`Self::abort`] to end an interrupted exchange.
    ///
    /// What waits for establishment ends as on rejection once the final
    /// response can no longer be exchanged ([`SessionState::Declared`]).
    ///
    /// Other final responses reject the session. A server rejects as soon
    /// as its writer accepts the final status, before encoding the frame.
    /// The Capsule Protocol forbids 204, 205 and 206 (RFC 9297 §3.2).
    /// The session writer refuses to send these statuses. A client receiving
    /// one must treat the response as malformed and abort with H3_MESSAGE_ERROR.
    /// Only after rejection can the application borrow [`Self::connect_stream`]
    /// to complete the HTTP exchange. Pin the session for this borrow or
    /// to call [`Self::finish`] or [`Self::abort`] before startup.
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
    /// Pass the established session by value to [`Self::start`], choosing
    /// a [`nitori_sync::Synchronization`]. On failure [`StartSessionError`]
    /// returns the original session. On success [`RunningSession`] supplies
    /// a [`crate::SharedSession`] plus one driver, one reader and one writer
    /// for CONNECT. Keep polling [`SessionDriver`]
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
    /// Import [`FinishCapsule`] and call `capsule.finish()` even after a
    /// type conversion or a complete read, including an empty value.
    /// If you move out the payload, call [`CapsuleValue::finish`] on it.
    /// The driver skips any unread bytes before reading the next header.
    ///
    /// Use [`SessionWriter::request_drain`] or [`SessionWriter::close`] for
    /// the session's notifications. [`SessionWriter::write_capsule`] takes
    /// an [`iku_capsule::Capsule`] and returns [`iku_capsule::CapsuleOutput`]
    /// with the combined header report and the payload encoder's output.
    /// It consumes the input even on error. A type handled by the session
    /// or a capsule too large for DATA is rejected before writing and
    /// leaves the session usable. The session checks the numeric type,
    /// regardless of its width or the application's type representation.
    ///
    /// WebTransport flow control is disabled ([draft §5.1]). The driver
    /// skips its flow-control capsules except WT_MAX_STREAM_DATA and
    /// WT_STREAM_DATA_BLOCKED, which are prohibited ([draft §5.4]).
    ///
    /// # Cancellation and termination
    ///
    /// Until a read or write takes its turn, cancelling the wait preserves
    /// the driver's progress. A capsule offered to the reader stays available
    /// for the next call. While holding a payload, the application can cancel
    /// an individual read and resume later. Dropping the payload without
    /// returning it ends the session with [`SessionEnd::ReadCancelled`].
    /// Cancelling a write after taking the write turn ends it with
    /// [`SessionEnd::WriteCancelled`]. Both reset the CONNECT stream and
    /// request that the peer stop sending with WT_SESSION_GONE.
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
    pub struct Session<S: WebTransportConnection, R: RequestStreamRole> {
        id: StreamId,
        connection: ConnectionHandle<S>,
        #[pin]
        reader: ConnectReader<S, R>,
        writer: ConnectWriter<S, R>,
        end: Option<SessionEnd>,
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
            Self::Open(writer) => RequestStreamWriter::new(writer)
                .finish()
                .inspect_err(|_| *self = Self::Reset),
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
            Self::Open(writer) => RequestStreamWriter::new(writer).reset(code),
            Self::Polling(_) => *self = Self::Polling(AfterPoll::Reset(code)),
            done => *self = done,
        }
    }
}

pin_project_lite::pin_project! {
    #[project = ProjectReader]
    enum ConnectReader<S: WebTransportConnection, R: RequestStreamRole> {
        Handshake { reader: Option<HttpReceive<S, R>> },
        Body { #[pin] reader: DataStreamReader<HttpReceive<S, R>> },
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> ConnectReader<S, R> {
    // Only a rejected session ever lends the CONNECT stream. Install its
    // pinned next-frame call on first use, and retain it across later loans.
    fn body(mut self: Pin<&mut Self>) -> Pin<&mut DataStreamReader<HttpReceive<S, R>>> {
        if let ProjectReader::Handshake { reader } = self.as_mut().project() {
            let reader = reader.take().expect("the conversion runs once");
            let reader = DataStreamReader::new(RequestStreamReader::new(reader));
            self.set(Self::Body { reader });
        }
        let ProjectReader::Body { reader } = self.project() else {
            unreachable!("converted above")
        };
        reader
    }
    fn stop(self: Pin<&mut Self>, code: ErrorCode) {
        match self.project() {
            ProjectReader::Handshake { reader } => {
                let reader = reader.as_mut().expect("handshake owns the reader");
                RequestStreamReader::new(reader).stop_sending(code);
            }
            ProjectReader::Body { reader } => reader.stop_sending(code),
        }
    }
}

/// The two ends of a rejected session's CONNECT stream, borrowed from
/// [`Session::connect_stream`] for the remainder of the HTTP exchange.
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

/// Why a session cannot start or continue exchanging capsules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Snafu)]
pub enum InactiveSessionError {
    /// The final response is incomplete or rejected the session
    /// ([`SessionState`]). Only established sessions can start exchanging
    /// capsules ([draft §3.2]).
    ///
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    #[snafu(display("the WebTransport session is not established"))]
    NotEstablished,
    /// The session was terminated.
    #[snafu(transparent)]
    Terminated {
        /// That it was.
        source: TerminatedSessionError,
    },
}

/// How the session ended, independently of the handshake state.
/// The reader receives the details of a peer close once. A failing
/// operation keeps its original error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionEnd {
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
    /// The application abandoned a capsule it had taken for reading.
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
    /// The session was terminated, and its CONNECT stream was ended
    /// already.
    #[snafu(transparent)]
    Terminated {
        /// That it was.
        source: TerminatedSessionError,
    },
    /// [`RequestStreamWriter::finish`] failed and reset the stream.
    /// The session has ended.
    ///
    /// [`RequestStreamWriter::finish`]: hatate_connection::RequestStreamWriter::finish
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
pub enum SessionState {
    /// The session is waiting for the final response. This includes the
    /// time a server is writing a successful response, until the entire
    /// HEADERS frame has been handed to QUIC. It stays so when that failed or
    /// was cancelled.
    ///
    /// The session is never established once the write of a head failed on the
    /// stream or was cancelled after QUIC took part of it, or once a read was
    /// cancelled inside a frame. What waits for establishment ends then. The
    /// session keeps its slot until it is aborted, finished or dropped, or until
    /// another write rejects it. A peer that stops or resets the stream is
    /// noticed by the next read or write of a head only.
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
        }
    }

    /// The session ID: the identifier of the CONNECT stream ([draft §4]).
    ///
    /// [draft §4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// The local handshake state. Termination and the end of the connection
    /// driver leave this state unchanged.
    pub const fn state(&self) -> SessionState {
        self.phase
    }

    /// Borrows both ends of the CONNECT stream for the rest of the
    /// response to a rejected request. Use [`finish`](Self::finish) or
    /// [`abort`](Self::abort) to end the stream.
    ///
    /// Returns `None` during the handshake, after establishment, after
    /// termination and if the connection panicked.
    pub fn connect_stream(self: Pin<&mut Self>) -> Option<ConnectStream<'_, S, R>> {
        if self.end.is_some() || self.phase != SessionState::Rejected {
            return None;
        }
        let stream = self.id;
        let unavailable = lend_sessions(&self.connection, |loan| match loan {
            ConnectionLoan::Live(sessions) => sessions.state(stream) != SessionState::Rejected,
            ConnectionLoan::Ended(ended) => {
                ended.end == ConnectionEnd::Panicked
                    || ended.kept.state(stream) != SessionState::Rejected
            }
        });
        if unavailable {
            return None;
        }
        let this = self.project();
        let ConnectWriter::Open(writer) = this.writer else {
            return None;
        };
        Some(ConnectStream {
            reader: ConnectStreamReader::new(this.reader.body(), stream, this.connection),
            writer: ConnectStreamWriter::new(writer, stream, this.connection),
        })
    }

    /// Sends FIN on the CONNECT stream before [`Self::start`] and ends
    /// the session in any handshake state ([draft §6]).
    ///
    /// After establishment, FIN alone signals a normal close with code 0
    /// and an empty message. This endpoint also requests that the peer stop
    /// sending with WT_SESSION_GONE. To send an explicit close capsule,
    /// start the session and use [`SessionWriter::close`].
    ///
    /// After rejection, complete the HTTP exchange through
    /// [`Self::connect_stream`] before finishing.
    ///
    /// # Errors
    ///
    /// Returns [`FinishSessionError`] if the session already ended or
    /// [`RequestStreamWriter::finish`] failed, including when a server has
    /// sent no final response. A failed finish also ends the session.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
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
        if *this.phase == SessionState::Established {
            this.reader.stop(WT_SESSION_GONE);
        }
        finished.context(finish_session_error::FinishSnafu)
    }

    /// Aborts the CONNECT stream before [`Self::start`] in any handshake
    /// state ([draft §6]). Resets this endpoint's side and requests that
    /// the peer stop sending with the same HTTP/3 error code. No capsule
    /// is written.
    ///
    /// A client that requires protocol negotiation should abort with
    /// [`WT_ALPN_ERROR`] if the server selects no protocol or one the
    /// client did not offer ([draft §3.3]). A server may reject a session
    /// with H3_REQUEST_REJECTED instead of sending a response.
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

    /// Whether the session was not terminated.
    ///
    /// # Errors
    ///
    /// [`TerminatedSessionError`]: it was.
    fn check_not_terminated(&self) -> Result<(), TerminatedSessionError> {
        match self.end {
            Some(end) => Err(TerminatedSessionError { end }),
            None => Ok(()),
        }
    }

    /// Whether the session reads and writes capsules: it is established,
    /// and was not terminated.
    ///
    /// # Errors
    ///
    /// Checks for termination before checking establishment.
    fn check_active(&self) -> Result<(), InactiveSessionError> {
        self.check_not_terminated()?;
        if self.state() != SessionState::Established {
            return Err(InactiveSessionError::NotEstablished);
        }
        Ok(())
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
