//! Why a session was not declared ([`DeclareSessionError`]), and what
//! WebTransport requires of the peers.
use core::fmt;

use hatate_connection::{LayerOf, RequestStreamRole, error::ConnectionEndedError, quic::QuicLayer};
use hatate_connection_datagram::NoDatagramSemanticsError;
use snafu::Snafu;

use crate::{connection::WebTransportConnection, session::Request};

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
/// its value or its absence ([draft §7.1]). The application selects
/// [`crate::Session::declare_draft02`] explicitly for the browser handshake.
/// Only that entry point omits the reset_stream_at requirement.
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

/// Why a session cannot take over the datagrams of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(declare_datagram_error), visibility(pub(in crate::session)))]
pub enum DeclareDatagramError {
    /// The request has no semantics for HTTP datagrams, as the application
    /// said ([RFC 9297 §2]).
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    #[snafu(transparent)]
    WithoutSemantics {
        /// That it has none.
        source: NoDatagramSemanticsError,
    },
    /// The application already sent or received a datagram of the request,
    /// waited for one, or stopped or closed them.
    #[snafu(display("the datagrams of the request were already used"))]
    AlreadyOpen,
}

/// Why [`Session::declare`](crate::Session::declare) did not declare a session. A variant with a
/// `request` gives the two ends of the stream back as they were; the
/// others leave the stream reset.
#[derive(Snafu)]
#[snafu(module(declare_session_error), visibility(pub(in crate::session)))]
pub enum DeclareSessionError<S: WebTransportConnection, R: RequestStreamRole> {
    /// The reader and writer did not come from opening or accepting the
    /// same request, or one has the component for datagrams of another request.
    /// Neither end has been reset or stopped by this call.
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
    /// The session cannot take over the datagrams of the request. They were
    /// left as they are, and no session was reserved.
    #[snafu(display("the CONNECT request cannot use WebTransport datagrams"))]
    DatagramsDeclined {
        /// Why it cannot.
        source: DeclareDatagramError,
        /// The two ends unchanged.
        request: Request<S, R>,
    },
    /// Another holder can still operate an end of this request or its
    /// datagrams. Neither end was reset or stopped by this call. An end whose
    /// stream was handed out stays so, and the request cannot be declared any
    /// more, also once that stream is gone.
    #[snafu(display("another holder can operate the request or its datagrams"))]
    SharedRequest {
        /// The two ends, to try again once the other copies of the components
        /// for datagrams are gone.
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
    /// A transport parameter required by this version was not advertised
    /// locally. Neither stream direction was stopped or reset.
    #[snafu(display("this endpoint cannot declare the requested WebTransport version"))]
    LocalTransport {
        /// Which local prerequisite is missing.
        source:
            hatate_connection::quic::LocalTransportError<<LayerOf<S::Choices> as QuicLayer>::Error>,
        /// The unchanged request, for instance to send an HTTP rejection.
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
    /// ([`Session::declare`](crate::Session::declare)). The application resets the stream it gets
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
    /// The connection already has a session. The one-session policy also
    /// applies when session flow control was negotiated ([draft §5.1]).
    ///
    /// The request was sent already, which a client does not do while it
    /// has another session: it checks before it writes the head of the
    /// request ([`Session::declare`](crate::Session::declare)). The application resets the stream it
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
            Self::LocalTransport { source, .. } => f
                .debug_struct("LocalTransport")
                .field("source", source)
                .finish_non_exhaustive(),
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
