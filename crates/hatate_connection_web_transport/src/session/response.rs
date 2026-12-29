//! The session drives one response at a time until the final one.
use super::{
    ClosingSession, ConnectWriter, ReceiveErrorOf, RejectedSession, RunningSession, SendErrorOf,
    Session, SessionEnd, SessionState, TerminatedSessionError, WebTransportConnection,
    WtDatagramReceiver,
};
use crate::{
    connection::SessionNeeds,
    relay::Relay,
    sessions::{WebTransportAuthority, state_for_final_response},
};
use core::{future::poll_fn, pin::pin, task::Poll};
use hatate_connection::{
    BuildHeaders, Client, CollectHeaders, ReadRequestStreamError, RequestStreamRole, Server,
    WriteRequestStreamError,
    frame::IntoHeaders,
    protocol::{HeadersWritten, Selected, SendRequest, read_response_with},
    quic::StreamId,
};
use hatate_connection_extended_connect::{RequestPseudoHeaders, ResponseHead};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_capsule::CapsuleMessageFieldError;
use iku_semantics::{
    field::{FieldLine, FieldSection, WithIndexing},
    status::{StatusClass, StatusCode},
};
use iku_uri::Authority;
use nitori_sync::{RefCellSynchronization, Synchronization};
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
pub enum ReadResponseError<E> {
    /// The application already ended the session.
    #[snafu(transparent)]
    Inactive {
        /// Why.
        source: TerminatedSessionError,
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
    /// The application already ended the session.
    #[snafu(transparent)]
    Inactive {
        /// Why.
        source: TerminatedSessionError,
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
    /// Whether the end that has the final response can no longer read or write
    /// a head, for a session that waits for it.
    pub(super) fn head_is_abandoned(&mut self) -> bool {
        match R::ROLE {
            Role::Server => {
                matches!(&self.writer, ConnectWriter::Open(writer) if writer.is_abandoned())
            }
            Role::Client => match &mut self.reader {
                super::ConnectReader {
                    reader: Some(reader),
                } => reader.is_abandoned(),
                _ => false,
            },
        }
    }
}

/// Ownership after one response head. Only informational responses allow
/// another handshake operation.
#[must_use]
pub enum Handshake<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: Synchronization = RefCellSynchronization,
> {
    /// Exchange the next head with this session.
    Informational(Session<S, R>),
    /// The driver and both application handles are ready.
    Established(RunningSession<S, R, Y>),
    /// The application can complete the remaining HTTP exchange.
    Rejected {
        /// The checked status, available even on local collection failure.
        status: StatusCode,
        /// Abort this with H3_MESSAGE_ERROR for 204, 205 or 206.
        session: RejectedSession<S, R>,
    },
}

/// A checked response. Local collection can fail independently of the handshake.
#[must_use]
pub struct ReadResponse<
    S: WebTransportConnection + 'static,
    B: CollectHeaders<S>,
    Y: Synchronization = RefCellSynchronization,
> {
    /// The result of the application's builder.
    pub headers: Result<B::Output, B::Error>,
    /// Ownership determined by the checked status.
    pub handshake: Handshake<S, Client, Y>,
}

/// A failed response operation and the remaining authority over CONNECT.
#[derive(Snafu)]
#[snafu(module)]
pub enum ResponseError<S: WebTransportConnection, R: RequestStreamRole, E> {
    /// The writer refused the head before committing it.
    #[snafu(display("the response can be corrected"))]
    Retry {
        /// The original failure.
        source: E,
        /// A new head can be supplied.
        session: Session<S, R>,
    },
    /// No final head can be completed.
    #[snafu(display("the CONNECT exchange needs cleanup"))]
    FinishOnly {
        /// The original failure.
        source: E,
        /// Only FIN, abort or drop remain.
        session: ClosingSession<S, R>,
    },
    /// No application cleanup is required.
    #[snafu(display("the CONNECT exchange ended"))]
    Terminated {
        /// The original failure.
        source: E,
    },
}

impl<S: WebTransportConnection, R: RequestStreamRole, E: core::fmt::Debug> core::fmt::Debug
    for ResponseError<S, R, E>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (name, source) = match self {
            Self::Retry { source, .. } => ("Retry", source),
            Self::FinishOnly { source, .. } => ("FinishOnly", source),
            Self::Terminated { source } => ("Terminated", source),
        };
        f.debug_struct(name)
            .field("source", source)
            .finish_non_exhaustive()
    }
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole> Session<S, R> {
    fn outcome<Y: Synchronization>(self, status: Option<StatusCode>) -> Handshake<S, R, Y> {
        match self.phase {
            SessionState::Declared => Handshake::Informational(self),
            SessionState::Established => Handshake::Established(self.start()),
            SessionState::Rejected => Handshake::Rejected {
                status: status.expect("only a final status rejects a session"),
                session: RejectedSession(self),
            },
        }
    }

    fn finish_only<E>(self, source: E) -> ResponseError<S, R, E> {
        super::unanswered(&self.datagram_receiver, self.id);
        ResponseError::FinishOnly {
            source,
            session: ClosingSession(self),
        }
    }
}

// Give a response operation its own cancellable waker, including while
// reading the first byte or writing a non-accepting head.
async fn exchange<F: Future>(operation: F) -> F::Output {
    let mut operation = pin!(operation);
    let mut relay = Relay::default();
    poll_fn(|cx| relay.poll(cx, |cx| operation.as_mut().poll(cx))).await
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
    // Dropping HeadersWritten can return QPACK references to the connection.
    // Keep it outside the loan even if publishing establishment unwinds.
    let mut written = Poll::Pending;
    receiver.with_session(|loan| {
        written = poll();
        if matches!(&written, Poll::Ready(written) if written.complete()) {
            *phase = match loan {
                Ok(mut loan) => {
                    loan.owner.final_response(stream, status);
                    let state = loan.owner.state(stream);
                    if state == SessionState::Established {
                        loan.datagrams.wake_receivers();
                    } else {
                        loan.datagrams.close_datagrams_for_protocol(true);
                    }
                    state
                }
                Err(ended) => {
                    ended.kept.final_response(stream, status);
                    ended.kept.state(stream)
                }
            };
        }
    });
    written
}

#[allow(
    clippy::result_large_err,
    reason = "return CONNECT ownership without allocating on failure"
)]
impl<S: WebTransportConnection + 'static> Session<S, Client> {
    /// Reads one response, returning the builder result alongside the
    /// handshake. Dropping this future abandons the CONNECT exchange.
    /// Use [`ResponseHeaders`] to collect every field.
    pub async fn read_response<B: CollectHeaders<S>>(
        self,
    ) -> Result<ReadResponse<S, B>, ResponseError<S, Client, ReadResponseError<ReceiveErrorOf<S>>>>
    where
        B::Output: iku_semantics::head::ResponseControl,
    {
        self.read_response_with::<B, RefCellSynchronization>().await
    }

    /// Like [`Self::read_response`], selecting the synchronization family of
    /// the established session. A prohibited field on an accepting head
    /// aborts CONNECT before returning any builder result.
    pub async fn read_response_with<B: CollectHeaders<S>, Y: Synchronization>(
        mut self,
    ) -> Result<ReadResponse<S, B, Y>, ResponseError<S, Client, ReadResponseError<ReceiveErrorOf<S>>>>
    where
        B::Output: iku_semantics::head::ResponseControl,
    {
        if let Err(source) = self.check_not_terminated() {
            return Err(ResponseError::Terminated {
                source: source.into(),
            });
        }
        let session = &mut self;
        let super::ConnectReader {
            reader: Some(reader),
        } = &mut session.reader
        else {
            unreachable!("a response precedes rejection")
        };
        // The connection settles the session, its streams and its datagrams as
        // the head is decoded, before anything else on it sees the response.
        // What is known here follows without waiting for anything.
        let stream = session.id;
        let mut settled = None;
        let head = exchange(read_response_with::<_, S, B, SessionNeeds<S::Composition>>(
            reader,
            WebTransportAuthority::grant(),
            |sessions, status, field| settled = Some((status, field, sessions.state(stream))),
        ))
        .await
        .context(read_response_error::ReadSnafu);
        let headers = match head {
            Ok(headers) => headers,
            Err(
                source @ ReadResponseError::Read {
                    source:
                        ReadRequestStreamError::Stream { .. }
                        | ReadRequestStreamError::Interrupted
                        | ReadRequestStreamError::Failed
                        | ReadRequestStreamError::Incomplete,
                },
            ) => return Err(self.finish_only(source)),
            Err(source) => {
                if matches!(
                    source,
                    ReadResponseError::Read {
                        source: ReadRequestStreamError::Malformed { .. }
                    }
                ) {
                    let _ = core::pin::Pin::new(&mut self).abort(ErrorCode::H3_MESSAGE_ERROR);
                }
                return Err(ResponseError::Terminated { source });
            }
        };
        if let Some((status, field, state)) = settled {
            let accepts = state_for_final_response(status) == SessionState::Established;
            if accepts && let Some(field) = field {
                let _ = core::pin::Pin::new(&mut self).abort(ErrorCode::H3_MESSAGE_ERROR);
                return Err(ResponseError::Terminated {
                    source: ReadResponseError::ForbiddenField {
                        source: prohibited(field),
                    },
                });
            }
            if accepts && state != SessionState::Established {
                return Err(ResponseError::Terminated {
                    source: TerminatedSessionError {
                        end: SessionEnd::ConnectClosed,
                    }
                    .into(),
                });
            }
            self.phase = state;
        }
        Ok(ReadResponse {
            headers,
            handshake: self.outcome(settled.map(|(status, ..)| status)),
        })
    }
}

#[allow(
    clippy::result_large_err,
    reason = "return CONNECT ownership without allocating on failure"
)]
impl<S: WebTransportConnection + 'static> Session<S, Server> {
    /// Writes one head. Rejection takes effect when the status is accepted.
    /// Establishment waits for QUIC to take the entire HEADERS frame.
    /// Dropping the future abandons CONNECT, even before the first byte.
    pub async fn write_response<H: IntoHeaders>(
        self,
        headers: H,
    ) -> Result<Handshake<S, Server>, ResponseError<S, Server, WriteResponseError<SendErrorOf<S>>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        self.write_response_with::<RefCellSynchronization, H>(headers)
            .await
    }

    /// Like [`Self::write_response`], selecting the synchronization family of
    /// the established session. Correct an invalid head with [`ResponseError::Retry`].
    pub async fn write_response_with<Y: Synchronization, H: IntoHeaders>(
        mut self,
        headers: H,
    ) -> Result<Handshake<S, Server, Y>, ResponseError<S, Server, WriteResponseError<SendErrorOf<S>>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        match self.write_head(headers).await {
            Ok(status) => Ok(self.outcome(status)),
            Err(
                source @ (WriteResponseError::Inactive { .. }
                | WriteResponseError::Write {
                    source:
                        WriteRequestStreamError::ConnectionEnded { .. }
                        | WriteRequestStreamError::RequestAborted { .. },
                }),
            ) => Err(ResponseError::Terminated { source }),
            Err(source) if self.phase == SessionState::Rejected || self.head_is_abandoned() => {
                Err(self.finish_only(source))
            }
            Err(source) => Err(ResponseError::Retry {
                source,
                session: self,
            }),
        }
    }

    async fn write_head<H: IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<Option<StatusCode>, WriteResponseError<SendErrorOf<S>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        use write_response_error::ForbiddenFieldSnafu;
        self.check_not_terminated()?;
        let session = self;
        let ConnectWriter::Open(writer) = &mut session.writer else {
            unreachable!("a declared session holds the writer")
        };
        let stream = session.id;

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
        let final_status = checked.final_status();
        let status = match final_status {
            Some(status) if taken == Some(SessionState::Established) => status,
            _ => {
                let sent = exchange(checked.encode()?).await;
                sent.into_result()?;
                return Ok(final_status);
            }
        };
        let write = checked.encode()?;
        let mut send = pin!(write);
        let mut relay = Relay::default();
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
        sent.into_result()?;
        if session.phase != SessionState::Established {
            return Err(TerminatedSessionError {
                end: SessionEnd::ConnectClosed,
            }
            .into());
        }
        Ok(final_status)
    }
}
