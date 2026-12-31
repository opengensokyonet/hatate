//! Declaring a session on the request of the application
//! ([`Session::declare`]).
//!
//! - `error`: why it fails.
use nitori_sync::IsExclusive as _;

use hatate_connection::protocol::stream_ends::{Component, ReceiveParts, SendParts};
use hatate_connection::{
    ConnectionEnded, Http, HttpReceive, HttpSend, LayerOf, ReceiveEnd, RequestStreamRole, SendEnd,
    Server, SharedConnection,
    error::ConnectionEndedError,
    protocol::stream_ends::StreamEndPart as _,
    quic::{
        BidirectionalStream, DatagramLayer as _, LocalTransportError, QuicLayer,
        ResetStreamAtLayer as _,
    },
};
use hatate_connection_datagram::{DatagramReceive, DatagramSend};
use hatate_connection_datagram::{Part as DatagramPart, ProtocolLoan, Takeover};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_datagram::H3Datagram;
use hatate_wire_extended_connect::EnableConnectProtocol;
use hatate_wire_web_transport::WtEnabled;
use iku_capsule::CapsuleMessageFieldError;
use snafu::IntoError as _;

use super::{
    ConnectReader, ConnectWriter, Request, Session, SessionEnd, SessionState,
    datagrams::{WtDatagramReceiver, WtDatagramSender},
};
use crate::{
    connection::{SessionsOf, WebTransportConnection},
    sessions::{AnotherSession, WebTransportAuthority, WebTransportSessionsRemains},
    streams::StreamResets,
};

mod error;

impl<S: WebTransportConnection> Session<S, Server>
where
    ReceiveParts<S, Server>: Component<S, Http, Item = HttpReceive<S, Server>>
        + Component<S, DatagramPart, Item = DatagramReceive<S>>,
    SendParts<S, Server>: Component<S, Http, Item = HttpSend<S, Server>>
        + Component<S, DatagramPart, Item = DatagramSend<S>>,
{
    /// Declare a server session for the draft-02/07 browser handshake
    /// used by Chrome (QUICHE) and Firefox (Neqo).
    ///
    /// Besides extended CONNECT and H3_DATAGRAM, the server
    /// advertises draft-02 ENABLE_WEBTRANSPORT (`0x2b603742 = 1`) and draft-07
    /// MAX_SESSIONS (`0xc671706a = 1`) separately. The application checks
    /// `:protocol = webtransport` and negotiates the draft-02 response header,
    /// as in the `browser_interop` example. For `webtransport-h3` use
    /// [`Self::declare`] instead. There is no automatic fallback.
    ///
    /// These sessions use RESET_STREAM without a reliable prefix, even for
    /// locally opened streams. A reset may therefore discard the stream header.
    ///
    /// # Errors
    ///
    /// As for [`Self::declare`], except neither endpoint needs `reset_stream_at`
    /// and the server need not advertise draft-17 WT_ENABLED. Leave the
    /// WebTransport settings at their defaults on a browser-only server.
    /// Both HTTP and QUIC datagrams remain mandatory.
    pub fn declare_draft02(
        request: Request<S, Server>,
    ) -> Result<Self, DeclareSessionError<S, Server>> {
        Self::declare_with(request, StreamResets::Plain)
    }
}

use error::declare_session_error;
pub use error::{ClientRequirement, DeclareDatagramError, DeclareSessionError, ServerRequirement};

impl<S: WebTransportConnection, R: RequestStreamRole> Session<S, R>
where
    ReceiveParts<S, R>: Component<S, Http, Item = HttpReceive<S, R>>
        + Component<S, DatagramPart, Item = DatagramReceive<S>>,
    SendParts<S, R>: Component<S, Http, Item = HttpSend<S, R>>
        + Component<S, DatagramPart, Item = DatagramSend<S>>,
{
    /// Declares that the request on `request`, an extended CONNECT request,
    /// is a WebTransport session, before its final response: a server once
    /// its reader read the head of the request, a client once its writer
    /// wrote it ([draft §3.2]). What the `:protocol` pseudo-header field of
    /// the request names is the application's to judge. For draft-17, check
    /// for `webtransport-h3`. Both endpoints must advertise `reset_stream_at`
    /// and a nonzero `max_datagram_frame_size`.
    ///
    /// The session takes both ends of the stream, and answers for the
    /// datagrams of the request from then on (RFC 9297 §2): those that came
    /// already, and those that come, are delivered once the session is
    /// established. A request whose datagrams the application already used is
    /// not declared: it sent or received one, waited for one, or stopped or
    /// closed them. To make a copy of a datagram component, to move the
    /// datagrams to a queue of the request and to disable the fallback of the
    /// connection are no use of them. The copies have to be dropped before.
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
    /// The negotiated [`crate::Settings`] fix session flow control here.
    /// A violation by early streams still returns the session successfully.
    /// It immediately ends with [`SessionEnd::FlowControl`], and the
    /// connection aborts CONNECT with WT_FLOW_CONTROL_ERROR.
    ///
    /// If either CONNECT direction has already closed, the returned session
    /// has ended with [`SessionEnd::ConnectClosed`] (draft §6). It occupies no
    /// slot. Early streams are aborted and queued datagrams discarded.
    ///
    /// # Errors
    ///
    /// Checks follow the order of the [`DeclareSessionError`] variants,
    /// skipping those of the other role. The first check is whether the
    /// reader and writer belong to the same request at this endpoint, and
    /// whether each has its own component for the datagrams of that request.
    /// A mismatch returns both unchanged, even if the connection has ended,
    /// before taking a session slot or the datagrams.
    ///
    /// Both ends are also returned unchanged if the connection ended,
    /// the request is not an extended CONNECT request, the final response
    /// was reached, the `:scheme` of the request is not `https`
    /// or the request has no `:authority` ([draft §3.2]), the request included a field the Capsule Protocol
    /// forbids, the request has no datagram semantics or the application used
    /// its datagrams, another holder can operate either direction or its datagrams,
    /// the peer's SETTINGS have not arrived, the layer ended, or a required
    /// local transport parameter was missing ([`DeclareSessionError::LocalTransport`]).
    /// A shared request retains
    /// its queue and takes no session slot. The application
    /// can try again once the other copies have been released, provided
    /// the final response has not been reached. An end whose stream was handed
    /// out stays shared.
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
    pub fn declare(request: Request<S, R>) -> Result<Self, DeclareSessionError<S, R>> {
        Self::declare_with(request, StreamResets::Reliable)
    }

    fn declare_with(
        request: Request<S, R>,
        resets: StreamResets,
    ) -> Result<Self, DeclareSessionError<S, R>> {
        let mut ends = Ends::of(request);
        let mut signal = crate::flow::Signal::default();
        let end = match ends.reserve(resets, &mut signal) {
            Ok(end) => end,
            Err(refusal) => return Err(ends.refused(refusal)),
        };
        // The session keeps copies of the components for datagrams, whose
        // other holder is dropped with the rest of each end.
        let stream = ends.send_http().id();
        let connection = ends.send_http().connection_handle().clone();
        let receiver = ends.receive.part_mut::<DatagramPart>().share_receiver();
        let sender = ends.send.part_mut::<DatagramPart>().share_sender();
        let Ends { receive, send } = ends;
        let mut session = Self {
            id: stream,
            resets,
            connection,
            reader: ConnectReader {
                reader: Some(receive.take::<Http>().value),
            },
            writer: ConnectWriter::Open(send.take::<Http>().value),
            end,
            signal,
            phase: SessionState::Declared,
            datagram_sender: WtDatagramSender::new(sender, stream),
            datagram_receiver: WtDatagramReceiver::new(receiver),
        };
        // The application may have cancelled a head before.
        if session.head_is_abandoned() {
            super::unanswered(&session.datagram_receiver, stream);
        }
        Ok(session)
    }
}

/// The two ends of a request, out of the reader and the writer.
struct Ends<S: WebTransportConnection, R: RequestStreamRole> {
    receive: ReceiveEnd<S, R>,
    send: SendEnd<S, R>,
}

impl<S: WebTransportConnection, R: RequestStreamRole> Ends<S, R>
where
    ReceiveParts<S, R>: Component<S, Http, Item = HttpReceive<S, R>>
        + Component<S, DatagramPart, Item = DatagramReceive<S>>,
    SendParts<S, R>: Component<S, Http, Item = HttpSend<S, R>>
        + Component<S, DatagramPart, Item = DatagramSend<S>>,
{
    fn of(BidirectionalStream { receive, send }: Request<S, R>) -> Self {
        Self { receive, send }
    }

    fn into_request(self) -> Request<S, R> {
        BidirectionalStream {
            receive: self.receive,
            send: self.send,
        }
    }

    fn receive_http(&self) -> &HttpReceive<S, R> {
        self.receive.part::<Http>()
    }

    fn send_http(&self) -> &HttpSend<S, R> {
        self.send.part::<Http>()
    }

    /// Checks the request, and takes the session of the connection and the
    /// datagrams of the request, in one operation of the connection.
    fn reserve(
        &self,
        resets: StreamResets,
        signal: &mut crate::flow::Signal,
    ) -> Result<Option<SessionEnd>, RefusalOf<S>> {
        let send = self.send_http();
        if !send.is_paired_with(self.receive_http()) {
            return Err(Refusal::MismatchedRequest);
        }
        let stream = send.id();
        let own = (Some(send.connection_handle().identity()), stream);
        let receiver = self.receive.part::<DatagramPart>();
        let sender = self.send.part::<DatagramPart>();
        if (receiver.connection_identity(), receiver.stream_id()) != own
            || (sender.connection_identity(), sender.stream_id()) != own
        {
            return Err(Refusal::MismatchedRequest);
        }
        let abort = send
            .request_abort_handle::<WebTransportSessionsRemains>(WebTransportAuthority::grant());
        // Once nobody else holds the ends, neither can be shared again unless
        // we issue another handle ourselves. So this is found before the
        // connection is borrowed, and has its place in the order of the checks.
        let exclusive = self.receive.is_exclusive() && self.send.is_exclusive();
        let sent_wt_enabled = send
            .connection_handle()
            .with_local_settings(|sent| sent.find::<WtEnabled>().is_some_and(|s| s.enabled()));
        receiver.with_protocol::<SessionsOf<S::Composition>, WebTransportSessionsRemains, _>(
            WebTransportAuthority::grant(),
            WebTransportAuthority::grant(),
            |loan| {
                let ProtocolLoan {
                    owner: sessions,
                    mut datagrams,
                    peer,
                    ..
                } = match loan {
                    Ok(loan) => loan,
                    Err(ConnectionEnded { end, .. }) => {
                        return Err(Refusal::ConnectionEnded(ConnectionEndedError { end }));
                    }
                };
                self.check_request()?;
                match datagrams.takeover() {
                    Takeover::Available => {}
                    Takeover::WithoutSemantics(source) => {
                        return Err(Refusal::DatagramsDeclined(source.into()));
                    }
                    Takeover::AlreadyOpen => {
                        return Err(Refusal::DatagramsDeclined(
                            DeclareDatagramError::AlreadyOpen,
                        ));
                    }
                }
                if !exclusive {
                    return Err(Refusal::SharedRequest);
                }
                let peer = peer.settings().ok_or(Refusal::SettingsPending)?;
                crate::check_local_transport(&sessions.layer, resets).map_err(
                    |error| match error {
                        LocalTransportError::LayerEnded { error } => Refusal::LayerEnded(error),
                        source => Refusal::LocalTransport(source),
                    },
                )?;
                Requirements {
                    sent_wt_enabled,
                    sent_h3_datagram: datagrams.sent_h3_datagram(),
                    wt_enabled: peer.find::<WtEnabled>().is_some_and(|s| s.enabled()),
                    enable_connect_protocol: peer
                        .find::<EnableConnectProtocol>()
                        .is_some_and(|s| s.enabled()),
                    h3_datagram: peer.find::<H3Datagram>().is_some_and(|s| s.enabled()),
                    max_datagram_frame_size: sessions
                        .layer
                        .datagram_frame_limits()
                        .map_err(Refusal::LayerEnded)?
                        .is_some(),
                    reset_stream_at: resets == StreamResets::Plain
                        || sessions
                            .layer
                            .peer_advertises_reset_stream_at()
                            .map_err(Refusal::LayerEnded)?,
                }
                .check(R::ROLE, resets)?;
                if !sessions.occupied() {
                    let limits = crate::Settings {
                        wt_enabled: None,
                        initial_max_streams_uni: peer.find(),
                        initial_max_streams_bidi: peer.find(),
                        initial_max_data: peer.find(),
                    };
                    sessions.streams.configure(
                        stream,
                        crate::flow::Limits::settings(&limits),
                        signal,
                    );
                }
                let end = sessions
                    .declare(stream, abort, resets)
                    .map_err(|AnotherSession| Refusal::AnotherSession(R::ROLE))?;
                if end.is_none() {
                    sessions.check_flow(true);
                }
                datagrams.take_over();
                if end.is_some() {
                    datagrams.close_datagrams_for_protocol(true);
                }
                Ok(end)
            },
        )
    }

    /// Whether the head of the request makes it one of WebTransport, and its
    /// final response is still to come.
    fn check_request<E>(&self) -> Result<(), Refusal<E>> {
        let send = self.send_http();
        if !send.request_is_extended_connect() {
            return Err(Refusal::NotExtendedConnect);
        }
        // A server takes the final status before encoding HEADERS. A failed or
        // cancelled write leaves the writer at the head, but the connection has
        // already seen that response. The reader of a client that failed or
        // was stopped reads no final response any more.
        if send.final_response_reached()
            || (R::ROLE == Role::Client && self.receive_http().past_head())
        {
            return Err(Refusal::FinalResponseReached);
        }
        if !send.request_scheme_is_https() {
            return Err(Refusal::SchemeNotHttps);
        }
        if !send.request_has_authority() {
            return Err(Refusal::MissingAuthority);
        }
        match send.request_content_field() {
            Some(field) => Err(Refusal::ForbiddenField(super::response::prohibited(field))),
            None => Ok(()),
        }
    }

    /// The error of a declaration that failed with `refusal`: it has the two
    /// ends as they were, or they are given up.
    fn refused(self, refusal: RefusalOf<S>) -> DeclareSessionError<S, R> {
        use declare_session_error as error;

        match refusal {
            Refusal::MismatchedRequest => {
                let request = self.into_request();
                error::MismatchedRequestSnafu { request }.build()
            }
            Refusal::ConnectionEnded(source) => {
                let request = self.into_request();
                error::ConnectionEndedSnafu { request }.into_error(source)
            }
            Refusal::NotExtendedConnect => {
                let request = self.into_request();
                error::NotExtendedConnectSnafu { request }.build()
            }
            Refusal::FinalResponseReached => {
                let request = self.into_request();
                error::FinalResponseReachedSnafu { request }.build()
            }
            Refusal::SchemeNotHttps => {
                let request = self.into_request();
                error::SchemeNotHttpsSnafu { request }.build()
            }
            Refusal::MissingAuthority => {
                let request = self.into_request();
                error::MissingAuthoritySnafu { request }.build()
            }
            Refusal::ForbiddenField(source) => {
                let request = self.into_request();
                error::ForbiddenFieldSnafu { request }.into_error(source)
            }
            Refusal::DatagramsDeclined(source) => {
                let request = self.into_request();
                error::DatagramsDeclinedSnafu { request }.into_error(source)
            }
            Refusal::SharedRequest => {
                let request = self.into_request();
                error::SharedRequestSnafu { request }.build()
            }
            Refusal::SettingsPending => {
                let request = self.into_request();
                error::SettingsPendingSnafu { request }.build()
            }
            Refusal::LocalTransport(source) => error::LocalTransportSnafu {
                request: self.into_request(),
            }
            .into_error(source),
            Refusal::LayerEnded(layer) => error::LayerEndedSnafu {
                error: layer,
                request: self.into_request(),
            }
            .build(),
            Refusal::ServerRequirementNotMet(requirement) => {
                let request = self.into_request();
                error::ServerRequirementNotMetSnafu {
                    requirement,
                    request,
                }
                .build()
            }
            Refusal::AnotherSession(Role::Client) => {
                let request = self.into_request();
                error::AnotherSessionSnafu { request }.build()
            }
            Refusal::ClientRequirementNotMet(requirement) => {
                // [draft §3.1]: the server treats the session as malformed
                // ([RFC 9114 §4.1.2]).
                //
                // [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
                // [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
                self.abort(ErrorCode::H3_MESSAGE_ERROR);
                error::ClientRequirementNotMetSnafu { requirement }.build()
            }
            Refusal::AnotherSession(Role::Server) => {
                // Keep the same admission policy when flow control is enabled.
                //
                // [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
                self.abort(ErrorCode::H3_REQUEST_REJECTED);
                error::ExcessiveSessionSnafu.build()
            }
        }
    }

    /// Resets the stream and stops the peer from sending on it, with `code`.
    fn abort(self, code: ErrorCode) {
        let Self { receive, send } = self;
        receive.take::<Http>().value.stop_sending(code);
        send.take::<Http>().value.reset(code);
    }
}

type RefusalOf<S> = Refusal<<LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::Error>;

/// Why a declaration failed, before the ends are given back. `E` is the
/// layer's [`Error`](QuicLayer::Error).
enum Refusal<E> {
    MismatchedRequest,
    ConnectionEnded(ConnectionEndedError),
    NotExtendedConnect,
    FinalResponseReached,
    SchemeNotHttps,
    MissingAuthority,
    ForbiddenField(CapsuleMessageFieldError),
    DatagramsDeclined(DeclareDatagramError),
    SharedRequest,
    SettingsPending,
    LayerEnded(E),
    LocalTransport(LocalTransportError<E>),
    ServerRequirementNotMet(ServerRequirement),
    ClientRequirementNotMet(ClientRequirement),
    AnotherSession(Role),
}

/// What WebTransport requires that was met, in SETTINGS and in transport
/// parameters.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one requirement that the peers meet or not"
)]
struct Requirements {
    /// This endpoint sent SETTINGS_WT_ENABLED with the value 1.
    sent_wt_enabled: bool,
    /// This endpoint sent SETTINGS_H3_DATAGRAM with the value 1.
    sent_h3_datagram: bool,
    /// The others are of the peer.
    wt_enabled: bool,
    enable_connect_protocol: bool,
    h3_datagram: bool,
    max_datagram_frame_size: bool,
    reset_stream_at: bool,
}

/// The first of `requirements` that is not met.
fn first_unmet<T, const N: usize>(requirements: [(bool, T); N]) -> Option<T> {
    requirements
        .into_iter()
        .find_map(|(met, requirement)| (!met).then_some(requirement))
}

impl Requirements {
    /// Whether an endpoint in `role` can declare a session.
    fn check<E>(&self, role: Role, resets: StreamResets) -> Result<(), Refusal<E>> {
        match role {
            Role::Client => first_unmet([
                (self.wt_enabled, ServerRequirement::WtEnabled),
                (
                    self.enable_connect_protocol,
                    ServerRequirement::EnableConnectProtocol,
                ),
                (
                    self.h3_datagram && self.sent_h3_datagram,
                    ServerRequirement::H3Datagram,
                ),
                (
                    self.max_datagram_frame_size,
                    ServerRequirement::MaxDatagramFrameSize,
                ),
                (self.reset_stream_at, ServerRequirement::ResetStreamAt),
            ])
            .map_or(Ok(()), |requirement| {
                Err(Refusal::ServerRequirementNotMet(requirement))
            }),
            Role::Server => {
                // [draft §3.1]: a server that supports WebTransport sends
                // these. Without them it does not offer it, which is not the
                // fault of the client.
                //
                // [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
                if let Some(requirement) = first_unmet([
                    (
                        resets == StreamResets::Plain || self.sent_wt_enabled,
                        ServerRequirement::WtEnabled,
                    ),
                    (self.sent_h3_datagram, ServerRequirement::H3Datagram),
                ]) {
                    return Err(Refusal::ServerRequirementNotMet(requirement));
                }
                first_unmet([
                    (self.h3_datagram, ClientRequirement::H3Datagram),
                    (
                        self.max_datagram_frame_size,
                        ClientRequirement::MaxDatagramFrameSize,
                    ),
                    (self.reset_stream_at, ClientRequirement::ResetStreamAt),
                ])
                .map_or(Ok(()), |requirement| {
                    Err(Refusal::ClientRequirementNotMet(requirement))
                })
            }
        }
    }
}
