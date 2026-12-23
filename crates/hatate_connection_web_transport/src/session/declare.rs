use core::fmt;
use nitori_sync::IsExclusive;

use hatate_connection::{
    ConnectionLoan, LayerOf, RequestStreamRole,
    error::ConnectionEndedError,
    quic::{BidirectionalStream, DatagramLayer as _, QuicLayer, ResetStreamAtLayer as _},
};
use hatate_connection_datagram::{DatagramSendExt as _, DeferredDatagrams, TakeDatagramsError};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_datagram::H3Datagram;
use hatate_wire_extended_connect::EnableConnectProtocol;
use hatate_wire_web_transport::WtEnabled;
use nitori_driver::nitori_hetero::list_pat;
use snafu::{IntoError as _, Snafu};

use super::{ConnectReader, ConnectWriter, Request, Session};
use crate::connection::{WebTransportConnection, lend_sessions};

impl<S: WebTransportConnection, R: RequestStreamRole> Session<S, R> {
    /// Declares that the request on `request`, an extended CONNECT request,
    /// is a WebTransport session, before its final response: a server once
    /// its reader read the head of the request, a client once its writer
    /// wrote it ([draft §3.2]). What the `:protocol` pseudo-header field of
    /// the request names is the application's to judge.
    ///
    /// The session takes both ends of the stream. It explicitly declares
    /// HTTP datagram support for this request (RFC 9297 §2) and delays
    /// delivery until establishment. Merely acquiring datagram handles
    /// does not make that declaration. Supply the complete reader and
    /// writer. A split end must be reunited with its datagram handle,
    /// and all other handles for those datagrams must be released.
    /// A previous check cannot replace the check here as the caller
    /// could have made another copy in the meantime. Any datagrams taken
    /// by the application before handoff stay with it. The rest now wait
    /// for this handshake, even if delivery was previously allowed.
    /// Handoff never restores reception that the application stopped.
    ///
    /// The connection has at most one session at a time ([draft §5.1]); it
    /// keeps a session until a final response rejects it, the session is
    /// terminated, or it is dropped. A server declares a session only once
    /// the client's SETTINGS arrived ([draft §3.1]), which the application
    /// may wait for with [`ConnectionHandle::peer_settings`].
    ///
    /// A client declares the session once it wrote the request, which is
    /// then sent: what the declaration checks of the server and of the
    /// connection, it checks before it writes the head of the request,
    /// as a client does not attempt a session with a server that falls
    /// short, or while it has another ([draft §3.1], [draft §5.1]). It
    /// reads the server's SETTINGS with [`ConnectionHandle::peer_settings`];
    /// the transport parameters are the layer's to tell.
    ///
    /// # Errors
    ///
    /// Checks follow the order of the [`DeclareSessionError`] variants,
    /// skipping those of the other role. The first check is whether the
    /// reader and writer belong to the same request at this endpoint.
    /// A mismatch returns both unchanged, even if the connection has ended,
    /// before taking a session slot or acquiring either datagram handle.
    ///
    /// Both ends are also returned unchanged if the connection ended,
    /// the request is not an extended CONNECT request, the final response
    /// was reached, the `:scheme` of the request is not `https`
    /// or the request has no `:authority` ([draft §3.2]), the request included a field the Capsule Protocol
    /// forbids, the application declined or rejected HTTP datagrams,
    /// another holder can operate either direction or its datagrams,
    /// the peer's SETTINGS have not arrived, or the layer ended. A shared request retains
    /// its queue and takes no session slot. The application
    /// can try again once the other copies have been released, provided
    /// the final response has not been reached.
    ///
    /// Omit Content-Length (including zero) and Content-Type on requests
    /// for WebTransport. A server receiving either must treat the request
    /// as malformed (RFC 9297 §3.2). [`DeclareSessionError::ForbiddenField`]
    /// gives it both ends to send an HTTP error response if desired and
    /// close the stream with H3_MESSAGE_ERROR (RFC 9114 §4.1.2).
    ///
    /// A server that did not itself send SETTINGS_WT_ENABLED and
    /// SETTINGS_H3_DATAGRAM with the value 1 ([draft §3.1]) gets both ends back
    /// unchanged as well, before it looks at what the client lacks: it can
    /// answer the request.
    ///
    /// If the peer lacks a required setting or transport parameter
    /// ([draft §3.1]), or the connection already has a session
    /// ([draft §5.1]), the result depends on the role. A client gets
    /// both ends back unchanged and the application resets the stream
    /// of the request it already sent. A server resets the stream and
    /// stops the client from sending on it, with H3_MESSAGE_ERROR for
    /// missing requirements or H3_REQUEST_REJECTED for a second session.
    ///
    /// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    /// [`ConnectionHandle::peer_settings`]: hatate_connection::ConnectionHandle::peer_settings
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the two ends of the stream back by value, without allocating"
    )]
    pub fn declare(request: Request<S, R>) -> Result<Self, DeclareSessionError<S, R>> {
        use declare_session_error as error;

        if !request.send.is_paired_with(&request.receive) {
            return error::MismatchedRequestSnafu { request }.fail();
        }
        let stream = request.send.id();
        let extended_connect = request.send.request_is_extended_connect();
        let https = request.send.request_scheme_is_https();
        let authority = request.send.request_has_authority();
        let content = request.send.request_content_field();
        // We hold the complete pair. Once exclusive, neither end can be
        // shared again unless we issue another handle ourselves. Check
        // outside the session loan and apply the error priority inside.
        let exclusive = request.receive.is_exclusive() && request.send.is_exclusive();
        let connection = request.send.connection_handle().clone();
        let sent_wt_enabled = connection
            .with_local_settings(|sent| sent.find::<WtEnabled>().is_some_and(|s| s.enabled()));
        let checked = lend_sessions(&connection, |loan| match loan {
            ConnectionLoan::Ended(ended) => Err(Refusal::ConnectionEnded(ConnectionEndedError {
                end: ended.end,
            })),
            ConnectionLoan::Live(list_pat![sessions, peer, datagrams]) => {
                let role = R::ROLE;
                if !extended_connect {
                    return Err(Refusal::NotExtendedConnect);
                }
                // A server takes the final status before encoding HEADERS.
                // A failed or cancelled write leaves the writer at the
                // head, but the parts have already seen that response.
                let final_response = R::response_reached(&request.receive, &request.send);
                if final_response {
                    return Err(Refusal::FinalResponseReached);
                }
                if !https {
                    return Err(Refusal::SchemeNotHttps);
                }
                if !authority {
                    return Err(Refusal::MissingAuthority);
                }
                if let Some(field) = content {
                    return Err(Refusal::ForbiddenField(super::response::prohibited(field)));
                }
                // A negative decision cannot be undone by returning handles.
                // Only inspect the queue here. An exclusive pair is needed
                // before reserving a session slot or changing delivery.
                datagrams
                    .check_declaration(stream)
                    .map_err(Refusal::DatagramsDeclined)?;
                if !exclusive {
                    return Err(Refusal::SharedRequest);
                }
                let sent_h3_datagram = datagrams.sent_h3_datagram();
                let Some(peer) = peer.settings() else {
                    return Err(Refusal::SettingsPending);
                };
                let wt_enabled = peer.find::<WtEnabled>().is_some_and(|s| s.enabled());
                let h3_datagram = peer.find::<H3Datagram>().is_some_and(|s| s.enabled());
                let max_datagram_frame_size = sessions
                    .layer
                    .datagram_frame_limits()
                    .map_err(Refusal::LayerEnded)?
                    .is_some();
                let reset_stream_at = sessions
                    .layer
                    .peer_advertises_reset_stream_at()
                    .map_err(Refusal::LayerEnded)?;
                match role {
                    Role::Client => {
                        let enable_connect_protocol = peer
                            .find::<EnableConnectProtocol>()
                            .is_some_and(|s| s.enabled());
                        let missing = [
                            (wt_enabled, ServerRequirement::WtEnabled),
                            (
                                enable_connect_protocol,
                                ServerRequirement::EnableConnectProtocol,
                            ),
                            (
                                h3_datagram && sent_h3_datagram,
                                ServerRequirement::H3Datagram,
                            ),
                            (
                                max_datagram_frame_size,
                                ServerRequirement::MaxDatagramFrameSize,
                            ),
                            (reset_stream_at, ServerRequirement::ResetStreamAt),
                        ]
                        .into_iter()
                        .find_map(|(met, requirement)| (!met).then_some(requirement));
                        if let Some(requirement) = missing {
                            return Err(Refusal::ServerRequirementNotMet(requirement));
                        }
                    }
                    Role::Server => {
                        // [draft §3.1]: a server that supports WebTransport
                        // sends these. Without them it does not offer it,
                        // which is not the fault of the client.
                        //
                        // [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
                        let unsent = [
                            (sent_wt_enabled, ServerRequirement::WtEnabled),
                            (sent_h3_datagram, ServerRequirement::H3Datagram),
                        ]
                        .into_iter()
                        .find_map(|(sent, requirement)| (!sent).then_some(requirement));
                        if let Some(requirement) = unsent {
                            return Err(Refusal::ServerRequirementNotMet(requirement));
                        }
                        let missing = [
                            (h3_datagram, ClientRequirement::H3Datagram),
                            (
                                max_datagram_frame_size,
                                ClientRequirement::MaxDatagramFrameSize,
                            ),
                            (reset_stream_at, ClientRequirement::ResetStreamAt),
                        ]
                        .into_iter()
                        .find_map(|(met, requirement)| (!met).then_some(requirement));
                        if let Some(requirement) = missing {
                            return Err(Refusal::ClientRequirementNotMet(requirement));
                        }
                    }
                }
                sessions
                    .declare(stream)
                    .map_err(|_| Refusal::AnotherSession(role))
            }
        });
        if let Err(refusal) = checked {
            return Err(match refusal {
                Refusal::ConnectionEnded(source) => {
                    error::ConnectionEndedSnafu { request }.into_error(source)
                }
                Refusal::NotExtendedConnect => error::NotExtendedConnectSnafu { request }.build(),
                Refusal::FinalResponseReached => {
                    error::FinalResponseReachedSnafu { request }.build()
                }
                Refusal::SchemeNotHttps => error::SchemeNotHttpsSnafu { request }.build(),
                Refusal::MissingAuthority => error::MissingAuthoritySnafu { request }.build(),
                Refusal::ForbiddenField(source) => {
                    error::ForbiddenFieldSnafu { request }.into_error(source)
                }
                Refusal::DatagramsDeclined(source) => {
                    error::DatagramsDeclinedSnafu { request }.into_error(source)
                }
                Refusal::SharedRequest => error::SharedRequestSnafu { request }.build(),
                Refusal::SettingsPending => error::SettingsPendingSnafu { request }.build(),
                Refusal::LayerEnded(layer) => error::LayerEndedSnafu {
                    error: layer,
                    request,
                }
                .build(),
                Refusal::ServerRequirementNotMet(requirement) => {
                    error::ServerRequirementNotMetSnafu {
                        requirement,
                        request,
                    }
                    .build()
                }
                Refusal::AnotherSession(Role::Client) => {
                    error::AnotherSessionSnafu { request }.build()
                }
                Refusal::ClientRequirementNotMet(requirement) => {
                    // [draft §3.1]: the server treats the session as
                    // malformed ([RFC 9114 §4.1.2]).
                    //
                    // [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
                    // [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
                    abort(request, ErrorCode::H3_MESSAGE_ERROR);
                    error::ClientRequirementNotMetSnafu { requirement }.build()
                }
                Refusal::AnotherSession(Role::Server) => {
                    // [draft §5.1]: a server without flow control resets the
                    // excessive CONNECT streams with H3_REQUEST_REJECTED.
                    //
                    // [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
                    abort(request, ErrorCode::H3_REQUEST_REJECTED);
                    error::ExcessiveSessionSnafu.build()
                }
            });
        }
        // Acquire the sender and let the deferred receiver declare support
        // for both directions. Withdraw the session if that fails.
        let BidirectionalStream {
            receive: reader,
            send: writer,
        } = request;
        let datagrams = writer
            .datagram_sender()
            .and_then(|sender| DeferredDatagrams::new(&reader).map(|receiver| (sender, receiver)));
        let (datagram_sender, datagram_receiver) = match datagrams {
            Ok(handles) => handles,
            Err(source) => {
                lend_sessions(&connection, |loan| {
                    if let ConnectionLoan::Live(list_pat![sessions, _, _]) = loan {
                        sessions.withdraw(stream);
                    }
                });
                return Err(error::DatagramsDeclinedSnafu {
                    request: BidirectionalStream {
                        receive: reader,
                        send: writer,
                    },
                }
                .into_error(source.into()));
            }
        };
        Ok(Self {
            reader: ConnectReader::Handshake {
                reader: Some(reader),
            },
            writer: ConnectWriter::Open(writer),
            end: None,
            phase: super::SessionState::Declared,
            datagram_sender,
            datagram_receiver,
        })
    }
}

/// Resets the stream of `request` and stops the peer from sending on it,
/// with `code`.
fn abort<S: WebTransportConnection, R: RequestStreamRole>(request: Request<S, R>, code: ErrorCode) {
    let BidirectionalStream {
        receive: mut reader,
        send: writer,
    } = request;
    reader.stop_sending(code);
    writer.reset(code);
}

/// Why a declaration failed, as the driver finds it. `E` is the layer's
/// [`Error`](QuicLayer::Error).
enum Refusal<E> {
    ConnectionEnded(ConnectionEndedError),
    NotExtendedConnect,
    FinalResponseReached,
    SchemeNotHttps,
    MissingAuthority,
    ForbiddenField(iku_capsule::CapsuleMessageFieldError),
    DatagramsDeclined(TakeDatagramsError),
    SharedRequest,
    SettingsPending,
    LayerEnded(E),
    ServerRequirementNotMet(ServerRequirement),
    ClientRequirementNotMet(ClientRequirement),
    AnotherSession(Role),
}

/// What WebTransport requires of a server, which a client checks before it
/// declares a session ([draft §3.1]). A server checks its own
/// SETTINGS_WT_ENABLED and SETTINGS_H3_DATAGRAM.
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServerRequirement {
    /// SETTINGS_WT_ENABLED with the value 1.
    WtEnabled,
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL with the value 1.
    EnableConnectProtocol,
    /// SETTINGS_H3_DATAGRAM with the value 1. A client that finds this did
    /// not see it from the server, or did not send it itself.
    H3Datagram,
    /// A `max_datagram_frame_size` transport parameter above 0.
    MaxDatagramFrameSize,
    /// The `reset_stream_at` transport parameter.
    ResetStreamAt,
}

/// What WebTransport requires of a client, which a server checks before it
/// declares a session ([draft §3.1]).
///
/// SETTINGS_WT_ENABLED is not among them: the setting "has no meaning when
/// sent by a client; a server MUST ignore it" ([draft §3.1]). A client of a
/// draft version still sends it, and a server does not refuse a session over
/// its value or its absence. A server of several draft versions would read
/// which of them the client offers from the setting's code point
/// ([draft §7.1]); this crate has one.
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
/// [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientRequirement {
    /// SETTINGS_H3_DATAGRAM with the value 1.
    H3Datagram,
    /// A `max_datagram_frame_size` transport parameter above 0.
    MaxDatagramFrameSize,
    /// The `reset_stream_at` transport parameter.
    ResetStreamAt,
}

impl fmt::Display for ServerRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WtEnabled => "SETTINGS_WT_ENABLED with the value 1",
            Self::EnableConnectProtocol => "SETTINGS_ENABLE_CONNECT_PROTOCOL with the value 1",
            Self::H3Datagram => "SETTINGS_H3_DATAGRAM with the value 1",
            Self::MaxDatagramFrameSize => "a max_datagram_frame_size transport parameter above 0",
            Self::ResetStreamAt => "the reset_stream_at transport parameter",
        })
    }
}

impl fmt::Display for ClientRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::H3Datagram => "SETTINGS_H3_DATAGRAM with the value 1",
            Self::MaxDatagramFrameSize => "a max_datagram_frame_size transport parameter above 0",
            Self::ResetStreamAt => "the reset_stream_at transport parameter",
        })
    }
}

/// Why [`Session::declare`] did not declare a session. A variant with a
/// `request` gives the two ends of the stream back as they were; the
/// others leave the stream reset.
#[derive(Snafu)]
#[snafu(module)]
pub enum DeclareSessionError<S: WebTransportConnection, R: RequestStreamRole> {
    /// The reader and writer did not come from opening or accepting the
    /// same request. Neither end has been reset or stopped by this call.
    #[snafu(display("the reader and writer do not belong to the same request"))]
    MismatchedRequest {
        /// The two ends as supplied, which can be paired again with their
        /// original counterparts.
        request: Request<S, R>,
    },
    /// The connection has ended.
    #[snafu(display("the connection has ended"))]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
        /// The two ends of the stream.
        request: Request<S, R>,
    },
    /// The request is not an extended CONNECT request, or its head was not
    /// read (a server) or written (a client) yet. A WebTransport session is
    /// an extended CONNECT request ([draft §3.2]).
    ///
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    #[snafu(display("the request is not an extended CONNECT request"))]
    NotExtendedConnect {
        /// The two ends of the stream.
        request: Request<S, R>,
    },
    /// A server took the final response for writing, even if the write
    /// failed or was cancelled, or a client read it. A session is declared
    /// before the final response.
    #[snafu(display("the final response of the request was reached"))]
    FinalResponseReached {
        /// The two ends of the stream.
        request: Request<S, R>,
    },
    /// The `:scheme` of the request is not `https`, which a WebTransport
    /// session requires ([draft §3.2]). The draft names no response to such a
    /// request: a server can answer with an error status, or reset the
    /// stream.
    ///
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    #[snafu(display("the scheme of the request is not https"))]
    SchemeNotHttps {
        /// The two ends unchanged.
        request: Request<S, R>,
    },
    /// The request has no `:authority`, which a WebTransport session
    /// requires even if a Host field names the server ([draft §3.2]). The
    /// draft names no response to such a request, as for
    /// [`SchemeNotHttps`](Self::SchemeNotHttps).
    ///
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    #[snafu(display("the request has no :authority"))]
    MissingAuthority {
        /// The two ends unchanged.
        request: Request<S, R>,
    },
    /// The request would enable the Capsule Protocol with a prohibited
    /// field (RFC 9297 §3.2). Handle it as a malformed message.
    #[snafu(display("the CONNECT request carries a prohibited field"))]
    ForbiddenField {
        /// The two ends unchanged.
        request: Request<S, R>,
        /// The offending field.
        source: iku_capsule::CapsuleMessageFieldError,
    },
    /// A negative declaration or a rejected negotiation precludes
    /// WebTransport. No session was reserved.
    #[snafu(display("the CONNECT request cannot use WebTransport datagrams"))]
    DatagramsDeclined {
        /// The earlier declaration that prevents this handoff.
        source: TakeDatagramsError,
        /// The two ends unchanged.
        request: Request<S, R>,
    },
    /// Another holder can still operate an end of this request or its
    /// datagrams. Neither end was reset or stopped by this call.
    #[snafu(display("another holder can operate the request or its datagrams"))]
    SharedRequest {
        /// The two ends, to try again once the other handles are gone.
        request: Request<S, R>,
    },
    /// The peer's SETTINGS have not arrived: whether it meets the
    /// requirements of WebTransport is not known. A server does not handle
    /// a WebTransport request before the client's SETTINGS arrived
    /// ([draft §3.1]). The application may wait for them with
    /// [`ConnectionHandle::peer_settings`] and declare the session again.
    ///
    /// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
    /// [`ConnectionHandle::peer_settings`]: hatate_connection::ConnectionHandle::peer_settings
    #[snafu(display("the peer's SETTINGS have not arrived"))]
    SettingsPending {
        /// The two ends of the stream.
        request: Request<S, R>,
    },
    /// The layer has ended, and the connection is about to: whether the peer
    /// meets the requirements of WebTransport is not told any more. Neither
    /// end was reset or stopped by this call.
    #[snafu(display("the layer has ended"))]
    LayerEnded {
        /// Why the layer ended, as its other operations report it.
        error: <LayerOf<S::Choices> as QuicLayer>::Error,
        /// The two ends of the stream.
        request: Request<S, R>,
    },
    /// The server's SETTINGS or transport parameters fall short of what
    /// WebTransport requires, or a client did not send SETTINGS_H3_DATAGRAM
    /// itself.
    ///
    /// A server finds it of the SETTINGS it sent itself: it did not offer
    /// WebTransport, and the application answers the request as it does others
    /// that it does not support.
    ///
    /// A client does not establish a session then ([draft §3.1]), and may
    /// close the connection with
    /// [`WT_REQUIREMENTS_NOT_MET`](hatate_wire_web_transport::WT_REQUIREMENTS_NOT_MET).
    /// The request was sent already, which a client does not do with such a
    /// server: it checks them before it writes the head of the request
    /// ([`Session::declare`]). The application resets the stream it gets
    /// back, with H3_REQUEST_CANCELLED for one.
    ///
    /// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
    #[snafu(display("WebTransport is not available without {requirement}"))]
    ServerRequirementNotMet {
        /// The first requirement it does not meet, in the order of
        /// [`ServerRequirement`].
        requirement: ServerRequirement,
        /// The two ends of the stream.
        request: Request<S, R>,
    },
    /// A client's connection keeps another session: a client establishes
    /// at most one at a time without flow control ([draft §5.1]).
    ///
    /// The request was sent already, which a client does not do while it
    /// has another session: it checks before it writes the head of the
    /// request ([`Session::declare`]). The application resets the stream it
    /// gets back, with H3_REQUEST_CANCELLED for one.
    ///
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    #[snafu(display("the connection has another WebTransport session"))]
    AnotherSession {
        /// The two ends of the stream.
        request: Request<S, R>,
    },
    /// A server found the client's SETTINGS or transport parameters short
    /// of what WebTransport requires: the session is malformed
    /// ([draft §3.1]), and the server reset the stream and stopped the
    /// client from sending on it, with H3_MESSAGE_ERROR.
    ///
    /// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
    #[snafu(display("the client did not send {requirement}"))]
    ClientRequirementNotMet {
        /// The first requirement it does not meet, in the order of
        /// [`ClientRequirement`].
        requirement: ClientRequirement,
    },
    /// A server's connection keeps another session: the server reset the
    /// excessive CONNECT stream and stopped the client from sending on it,
    /// with H3_REQUEST_REJECTED ([draft §5.1]).
    ///
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    #[snafu(display("the connection has another WebTransport session"))]
    ExcessiveSession,
}

/// The variant and what it found, without the two ends of the stream.
impl<S: WebTransportConnection, R: RequestStreamRole> fmt::Debug for DeclareSessionError<S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MismatchedRequest { .. } => {
                f.debug_struct("MismatchedRequest").finish_non_exhaustive()
            }
            Self::ConnectionEnded { source, .. } => f
                .debug_struct("ConnectionEnded")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::NotExtendedConnect { .. } => {
                f.debug_struct("NotExtendedConnect").finish_non_exhaustive()
            }
            Self::FinalResponseReached { .. } => f
                .debug_struct("FinalResponseReached")
                .finish_non_exhaustive(),
            Self::SchemeNotHttps { .. } => f.debug_struct("SchemeNotHttps").finish_non_exhaustive(),
            Self::MissingAuthority { .. } => {
                f.debug_struct("MissingAuthority").finish_non_exhaustive()
            }
            Self::ForbiddenField { source, .. } => f
                .debug_struct("ForbiddenField")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::DatagramsDeclined { source, .. } => f
                .debug_struct("DatagramsDeclined")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::SharedRequest { .. } => f.debug_struct("SharedRequest").finish_non_exhaustive(),
            Self::SettingsPending { .. } => {
                f.debug_struct("SettingsPending").finish_non_exhaustive()
            }
            Self::LayerEnded { error, .. } => f
                .debug_struct("LayerEnded")
                .field("error", error)
                .finish_non_exhaustive(),
            Self::ServerRequirementNotMet { requirement, .. } => f
                .debug_struct("ServerRequirementNotMet")
                .field("requirement", requirement)
                .finish_non_exhaustive(),
            Self::AnotherSession { .. } => f.debug_struct("AnotherSession").finish_non_exhaustive(),
            Self::ClientRequirementNotMet { requirement } => f
                .debug_struct("ClientRequirementNotMet")
                .field("requirement", requirement)
                .finish(),
            Self::ExcessiveSession => f.write_str("ExcessiveSession"),
        }
    }
}
