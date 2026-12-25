//! The session drives one response at a time until the final one.
mod relay;

use super::{
    ConnectWriter, ReceiveErrorOf, SendErrorOf, Session, SessionState, TerminatedSessionError,
    WebTransportConnection, WtDatagramReceiver,
};
use crate::{
    connection::SessionNeeds,
    sessions::{WebTransportAuthority, state_for_final_response},
};
use core::{future::poll_fn, pin::pin, task::Poll};
use hatate_connection::{
    BuildHeaders, Client, CollectHeaders, ReadRequestStreamError, RequestStreamReader,
    RequestStreamRole, RequestStreamWriter, Server, WriteRequestStreamError,
    frame::IntoHeaders,
    protocol::{HeadersWritten, Selected, SendRequest, read_response_with},
    quic::StreamId,
};
use hatate_connection_extended_connect::{RequestPseudoHeaders, ResponseHead};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::CapsuleMessageFieldError;
use iku_semantics::{
    field::{FieldLine, FieldSection, WithIndexing},
    status::{StatusClass, StatusCode},
};
use iku_uri::Authority;
use snafu::{ResultExt as _, Snafu};

/// Collects the response status and all ordinary fields, with their
/// indexing policies. Use it as the builder of [`Session::read_response`].
/// A custom builder may select fewer fields or keep their origins, and
/// its output must retain the checked status too.
pub struct ResponseHeaders(ResponseHead);

impl BuildHeaders for ResponseHeaders {
    type Request = RequestPseudoHeaders;
    type Output = ResponseHead;
    type Error = hatate_connection::WrongPseudoHeadersError;

    fn begin(pseudo: Self::Start) -> Result<Self, Self::Error> {
        let hatate_connection::PseudoHeaders::Response(control) = pseudo else {
            return Err(hatate_connection::WrongPseudoHeadersError {
                expected: hatate_connection::HeadersKind::Response,
                found: pseudo.kind(),
            });
        };
        Ok(Self(ResponseHead {
            control,
            fields: FieldSection::new(),
        }))
    }

    fn push(&mut self, line: FieldLine) -> Result<(), Self::Error> {
        self.0.fields.append(line);
        Ok(())
    }

    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<Self::Output, Self::Error> {
        Ok(self.0)
    }
}

/// Why the session can no longer exchange response heads.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum HandshakeError {
    /// The session was terminated.
    #[snafu(transparent)]
    Terminated {
        /// Why.
        source: TerminatedSessionError,
    },
    /// The final response already settled the handshake.
    #[snafu(display("the session has a final response"))]
    FinalResponseReached,
}

pub(super) fn prohibited(
    field: hatate_connection::protocol::ContentField,
) -> CapsuleMessageFieldError {
    use hatate_connection::protocol::ContentField;
    match field {
        ContentField::Length => CapsuleMessageFieldError::ContentLength,
        ContentField::Type => CapsuleMessageFieldError::ContentType,
    }
}

/// Why the session could not accept another response head from the server.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadResponseError<E, B> {
    /// The session is no longer handshaking.
    #[snafu(transparent)]
    Inactive {
        /// Why.
        source: HandshakeError,
    },
    /// The reader failed.
    #[snafu(display("could not read the CONNECT response"))]
    Read {
        /// Why.
        source: ReadRequestStreamError<E>,
    },
    /// A successful response contained a field the Capsule Protocol
    /// forbids (RFC 9297 §3.2). The client aborted with H3_MESSAGE_ERROR.
    #[snafu(display("a WebTransport response carries a prohibited field"))]
    ForbiddenField {
        /// The offending field.
        source: CapsuleMessageFieldError,
    },
    /// A valid response was consumed but the collector could not represent it.
    #[snafu(display("could not collect the CONNECT response"))]
    Build {
        /// Why.
        source: B,
    },
}

/// A server tried to accept WebTransport with a status the Capsule
/// Protocol forbids (RFC 9297 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("status {status} cannot accept WebTransport"))]
pub struct ForbiddenSessionStatusError {
    status: StatusCode,
}

impl ForbiddenSessionStatusError {
    /// The supplied status, one of 204, 205 and 206.
    pub const fn status(&self) -> StatusCode {
        self.status
    }
}

/// Why the server did not write the response.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum WriteResponseError<W> {
    /// The session is no longer handshaking.
    #[snafu(transparent)]
    Inactive {
        /// Why.
        source: HandshakeError,
    },
    /// The server cannot use this successful status (RFC 9297 §3.2).
    #[snafu(transparent)]
    ForbiddenStatus {
        /// The forbidden status.
        source: ForbiddenSessionStatusError,
    },
    /// A successful response would enable the Capsule Protocol with
    /// an incompatible field (RFC 9297 §3.2).
    #[snafu(display("a WebTransport response would carry a prohibited field"))]
    ForbiddenField {
        /// The offending field.
        source: CapsuleMessageFieldError,
    },
    /// The writer failed.
    #[snafu(context(false), display("could not write the CONNECT response"))]
    Write {
        /// Why.
        source: WriteRequestStreamError<W>,
    },
}

impl<S: WebTransportConnection, R: RequestStreamRole> Session<S, R> {
    fn check_handshake(&self) -> Result<(), HandshakeError> {
        self.check_not_terminated()?;
        if self.phase == SessionState::Declared {
            Ok(())
        } else {
            Err(HandshakeError::FinalResponseReached)
        }
    }

    /// Whether the end that has the final response can no longer read or write
    /// a head, for a session that waits for it.
    pub(super) fn head_is_abandoned(&mut self) -> bool {
        match R::ROLE {
            Role::Server => {
                matches!(&self.writer, ConnectWriter::Open(writer) if writer.is_abandoned())
            }
            Role::Client => match &mut self.reader {
                super::ConnectReader::Handshake {
                    reader: Some(reader),
                } => reader.is_abandoned(),
                _ => false,
            },
        }
    }
}

/// A session while it reads or writes a head. When the operation is over, or is
/// dropped, and the session waits for a final response that can no longer come,
/// this ends what waits for its establishment. Nothing borrows the connection
/// then.
struct Handshake<'s, S: WebTransportConnection, R: RequestStreamRole> {
    session: &'s mut Session<S, R>,
    /// The stream failed under a write. The writer does not keep that.
    failed: bool,
}

impl<'s, S: WebTransportConnection, R: RequestStreamRole> Handshake<'s, S, R> {
    const fn new(session: &'s mut Session<S, R>) -> Self {
        Self {
            session,
            failed: false,
        }
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> Drop for Handshake<'_, S, R> {
    fn drop(&mut self) {
        let Self { session, failed } = self;
        if session.check_handshake().is_ok() && (*failed || session.head_is_abandoned()) {
            super::unanswered(&session.datagram_receiver, session.id);
        }
    }
}

/// Notes in `failed` whether `error` says that the stream takes no more.
fn head_unwritten<W>(
    failed: &mut bool,
    error: WriteRequestStreamError<W>,
) -> WriteResponseError<W> {
    *failed |= matches!(error, WriteRequestStreamError::Stream { .. });
    error.into()
}

/// Runs `poll`, a poll of the last write of an accepting response with
/// `status`, and establishes the session if the head is written, in one
/// operation of the connection. The poll touches the sending end only.
fn commit<'w, S: WebTransportConnection>(
    receiver: &WtDatagramReceiver<S>,
    stream: StreamId,
    phase: &mut SessionState,
    status: StatusCode,
    poll: impl FnOnce() -> Poll<HeadersWritten<'w, S>>,
) -> Poll<HeadersWritten<'w, S>> {
    receiver.with_session(|loan| {
        let written = poll();
        if matches!(&written, Poll::Ready(written) if written.complete()) {
            *phase = state_for_final_response(status);
            match loan {
                Ok(mut loan) => {
                    loan.owner.final_response(stream, status);
                    loan.datagrams.wake_receivers();
                }
                Err(ended) => {
                    ended.kept.final_response(stream, status);
                }
            }
        }
        written
    })
}

impl<S: WebTransportConnection> Session<S, Client> {
    /// Reads one informational or final response using the supplied builder.
    ///
    /// Choose [`ResponseHeaders`] for all fields. A custom builder may skip
    /// fields it does not need. Its output must still provide the response
    /// status through [`iku_semantics::head::ResponseControl`].
    ///
    /// # Errors
    ///
    /// [`ReadResponseError::Build`] means this head was valid and consumed
    /// but the builder could not represent it. No partial head is returned.
    /// Check [`Self::state`] before continuing. A final response still settles
    /// the handshake, including access to a rejected response's body through
    /// [`Self::connect_stream`]. A stream failure ends the session and
    /// revokes all early streams and datagrams before returning the
    /// original error. Later calls report an inactive handshake.
    ///
    /// A read that is cancelled while it waits for a frame to begin loses
    /// nothing. One cancelled inside a frame leaves the session
    /// [`SessionState::Declared`] and revokes the early streams and datagrams at
    /// once, and the next call fails.
    ///
    /// [`ReadResponseError::ForbiddenField`] takes priority over local
    /// collection failure. A response that would enable the Capsule Protocol
    /// with Content-Length or Content-Type ends the session before it can
    /// release any early data. A rejecting HTTP response can describe its
    /// own content with these fields.
    pub async fn read_response<B: CollectHeaders<S>>(
        &mut self,
    ) -> Result<B::Output, ReadResponseError<ReceiveErrorOf<S>, B::Error>>
    where
        B::Output: iku_semantics::head::ResponseControl,
    {
        self.check_handshake()?;
        let handshake = Handshake::new(self);
        let session = &mut *handshake.session;
        let super::ConnectReader::Handshake {
            reader: Some(reader),
        } = &mut session.reader
        else {
            unreachable!("a response precedes rejection")
        };
        // The connection settles the session, its streams and its datagrams as
        // the head is decoded, before anything else on it sees the response.
        // What is known here follows without waiting for anything.
        let mut settled = None;
        let head = read_response_with::<_, S, B, SessionNeeds<S::Composition>>(
            &mut RequestStreamReader::new(&mut *reader),
            WebTransportAuthority::grant(),
            |_, status, field| settled = Some((state_for_final_response(status), field)),
        )
        .await
        .inspect_err(|error| {
            // The response reader cannot recover from a stream failure.
            // A local builder error is inside the Ok result.
            super::forget(&session.datagram_receiver, session.id);
            session.end = Some(super::SessionEnd::ReadFailed);
            let code = match error {
                ReadRequestStreamError::Malformed { .. } => ErrorCode::H3_MESSAGE_ERROR,
                _ => WT_SESSION_GONE,
            };
            session.writer.reset(code);
        })
        .context(read_response_error::ReadSnafu)?;
        match settled {
            Some((SessionState::Established, Some(field))) => {
                session.end = Some(super::SessionEnd::ReadFailed);
                RequestStreamReader::new(reader).stop_sending(ErrorCode::H3_MESSAGE_ERROR);
                session.writer.reset(ErrorCode::H3_MESSAGE_ERROR);
                return Err(ReadResponseError::ForbiddenField {
                    source: prohibited(field),
                });
            }
            Some((state, _)) => session.phase = state,
            None => {}
        }
        head.context(read_response_error::BuildSnafu)
    }
}

impl<S: WebTransportConnection> Session<S, Server> {
    /// Writes one informational or final response. A refusal is decided
    /// before encoding, an acceptance only on the last successful write.
    ///
    /// # Errors
    ///
    /// A successful status of 204, 205 or 206 or a success head with
    /// Content-Length or Content-Type is refused before accepting its status
    /// or writing any bytes. The application can correct the head and retry.
    /// Also reports an inactive handshake or the original response writer error.
    /// An interruption partway through the successful HEADERS frame leaves
    /// [`Self::state`] at [`SessionState::Declared`]. Use [`Self::abort`] to
    /// end that exchange. The request writer cannot restart a partial frame.
    ///
    /// After such an interruption, or a failure of the stream, no response can
    /// establish the session: early streams and datagrams are revoked at once,
    /// also when the head was informational. A write that is cancelled before
    /// QUIC took a byte of the frame changes nothing, and another head can be
    /// written.
    pub async fn write_response<H: IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<(), WriteResponseError<SendErrorOf<S>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        use write_response_error::ForbiddenFieldSnafu;
        self.check_handshake()?;
        let mut handshake = Handshake::new(self);
        let Handshake { session, failed } = &mut handshake;
        let ConnectWriter::Open(writer) = &mut session.writer else {
            unreachable!("a declared session holds the writer")
        };
        let stream = session.id;
        let mut writer = RequestStreamWriter::new(writer);
        // The connection learns the status as the writer takes it. It settles a
        // refusal there and then, which holds even if the writer fails after.
        let mut taken = None;
        let checked = writer.prepare_response(headers, |status, fields| {
            let state = state_for_final_response(status);
            if status.class() == StatusClass::Successful {
                if state == SessionState::Rejected {
                    return Err(WriteResponseError::from(ForbiddenSessionStatusError {
                        status,
                    }));
                }
                iku_capsule::check_capsule_message_fields(fields).context(ForbiddenFieldSnafu)?;
            }
            taken = Some(state);
            Ok(())
        });
        if taken == Some(SessionState::Rejected) {
            session.phase = SessionState::Rejected;
        }
        let checked = checked?;
        let status = match checked.final_status() {
            Some(status) if taken == Some(SessionState::Established) => status,
            _ => {
                let sent = checked.encode()?.await;
                return sent
                    .into_result()
                    .map_err(|error| head_unwritten(failed, error));
            }
        };
        let write = checked.encode()?;
        let mut send = pin!(write);
        let mut relay = relay::Relay::default();
        // The last write and what it settles are one operation on the
        // connection: whoever sees the whole response finds it settled.
        let sent = poll_fn(|cx| {
            relay.poll(cx, |cx| {
                commit(
                    &session.datagram_receiver,
                    stream,
                    &mut session.phase,
                    status,
                    || send.as_mut().poll(cx),
                )
            })
        })
        .await;
        sent.into_result()
            .map_err(|error| head_unwritten(failed, error))
    }
}
