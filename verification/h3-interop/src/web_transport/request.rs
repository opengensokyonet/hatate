//! The requests that make sessions, and their answers. All that the WebTransport
//! programs do with the forms of requests and responses is here.

use core::time::Duration;

use hatate_connection::{
    Client, ConnectionHandle, HeadersFrame, OpenRequestError, PseudoHeaders, ReceiveEnd,
    RequestStreamFrame, SendEnd, Server, error::ConnectionEndedError, quic::BidirectionalStream,
};
use hatate_connection_datagram::HttpDatagramControl as _;
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{Handshake, ResponseHeaders, RunningSession, Session};
use hatate_wire_web_transport::{WT_ALPN_ERROR, WtEnabled};
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, ReadField as _, SetField as _},
    status::StatusCode,
    token::Token,
};
use iku_structured_fields::String as SfString;
use iku_uri::{Authority, PathAndQuery, PathAndQueryError, Scheme};
use iku_web_transport::{
    AvailableProtocols, AvailableProtocolsKey, SelectedProtocol, SelectedProtocolKey,
};
use nitori_codec::EncodeInto as _;
use nitori_hetero::sum::Sum2;
use snafu::{ResultExt as _, Snafu, ensure};

use super::{
    http::{ClientShared, ServerShared},
    names::{FileName, FileNameError},
};
use crate::{AnyError, http3::allow};

/// The `:protocol` of a session (draft-ietf-webtrans-http3-17 §3.2).
const PROTOCOL: &str = "webtransport-h3";

fn protocol() -> Token {
    // invariant: the name has only characters of a token
    Token::from_static(PROTOCOL).expect("a protocol")
}

/// Whether an extended CONNECT request with `requested` asks for a session.
fn asks_for_session(requested: &Token) -> bool {
    *requested == protocol()
}

/// How long the end of a session that failed has to reach the server until the
/// client closes the connection, which drops what the server has not read yet.
pub(super) const ENDING: Duration = Duration::from_millis(100);

/// A session of the client.
pub(super) type ClientSession = RunningSession<
    ClientShared,
    Client,
    hatate_connection_web_transport::LocalSession<ClientShared, Client>,
>;
/// A session of the server.
pub(super) type ServerSession = Session<ServerShared, Server>;
/// A request on its stream, at the server.
pub(super) type ServerStream =
    BidirectionalStream<ReceiveEnd<ServerShared, Server>, SendEnd<ServerShared, Server>>;

/// Why the client has no session.
#[derive(Debug, Snafu)]
pub(super) enum OpenSessionError {
    /// The connection ended before the settings of the server came.
    #[snafu(display("the server sent no settings"))]
    NoSettings { source: ConnectionEndedError },
    /// The server does not announce the version of WebTransport that hatate
    /// has.
    #[snafu(display("the server does not announce SETTINGS_WT_ENABLED of draft 17"))]
    NotAnnounced,
    /// The connection opens no stream.
    #[snafu(display("cannot open a request stream"))]
    Open { source: OpenRequestError },
    /// The endpoint makes no path.
    #[snafu(display("the endpoint makes no path"))]
    InvalidEndpoint { source: PathAndQueryError },
    /// The request cannot be written.
    #[snafu(display("cannot write the request"))]
    Write { source: AnyError },
    /// The request makes no session.
    #[snafu(display("the request makes no session"))]
    Declare { source: AnyError },
    /// The answer cannot be read.
    #[snafu(display("cannot read the answer"))]
    Read { source: AnyError },
    /// The server refuses the session.
    #[snafu(display("the server refuses the session with the status {}", status.get()))]
    Refused { status: StatusCode },
    /// The server selects a protocol that the client did not offer.
    #[snafu(display("the server selects {protocol:?}, which was not offered"))]
    NotOffered { protocol: String },
    /// The server selects none of the protocols, and the client needs one.
    #[snafu(display("the server selects no application protocol"))]
    NoProtocol,
}

impl OpenSessionError {
    pub(super) fn layer(&self) -> crate::LogLayer {
        match self {
            Self::NoSettings { .. } | Self::Open { .. } | Self::Write { .. } => crate::LogLayer::H3,
            Self::InvalidEndpoint { .. } => crate::LogLayer::App,
            _ => crate::LogLayer::Wt,
        }
    }
}

/// Asks for a session with `endpoint` of `authority`, offering `protocols`, and
/// waits until it is established. Gives the protocol the server selects, which
/// has to be there if `protocol_required`.
pub(super) async fn open(
    http: &ConnectionHandle<ClientShared>,
    authority: Authority,
    endpoint: &FileName,
    protocols: &[SfString],
    protocol_required: bool,
) -> Result<(ClientSession, Option<SfString>), OpenSessionError> {
    // a client asks for a session once it knows that the server has them (§3.1)
    let enabled = http
        .peer_settings(|settings| settings.find::<WtEnabled>().is_some_and(|s| s.enabled()))
        .await
        .context(NoSettingsSnafu)?;
    ensure!(enabled, NotAnnouncedSnafu);
    let path = PathAndQuery::new(format!("/{endpoint}").into()).context(InvalidEndpointSnafu)?;
    let mut fields = FieldSection::new();
    let offered: AvailableProtocols = protocols.iter().cloned().collect();
    let Ok(()) = fields.set_field(AvailableProtocolsKey, offered);
    let mut request = http.open_request().await.context(OpenSnafu)?;
    let head = Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(protocol()),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(authority)),
            path: allow(path),
        })),
        fields,
    };
    HeadersFrame(head)
        .encode_into(request.send.part_mut::<hatate_connection::Http>())
        .await
        .map_err(AnyError::from)
        .context(WriteSnafu)?;
    let mut session = Session::declare(request)
        .map_err(AnyError::from)
        .context(DeclareSnafu)?;
    let (head, mut session) = loop {
        let head = session
            .read_response::<ResponseHeaders>()
            .await
            .map_err(AnyError::from)
            .context(ReadSnafu)?;
        match head.handshake {
            Handshake::Informational(next) => session = next,
            Handshake::Established(running) => {
                break (
                    head.headers.map_err(AnyError::from).context(ReadSnafu)?,
                    running.run_local(),
                );
            }
            Handshake::Rejected { status, session } => {
                if matches!(status.get(), 204..=206) {
                    let _ = session.abort(hatate_wire::error_code::ErrorCode::H3_MESSAGE_ERROR);
                }
                return RefusedSnafu { status }.fail();
            }
        }
    };
    // one that is not valid counts as none (§3.3)
    let selected = head
        .fields
        .read_field(SelectedProtocolKey)
        .ok()
        .flatten()
        .map(SelectedProtocol::into_protocol);
    let failure = match &selected {
        Some(protocol) if !protocols.contains(protocol) => NotOfferedSnafu {
            protocol: protocol.as_str(),
        }
        .build(),
        None if protocol_required => NoProtocolSnafu.build(),
        _ => return Ok((session, selected)),
    };
    // the server is to know why there is no session (§3.3); a session that
    // ended already has nothing to abort
    let _ = session.writer.abort(WT_ALPN_ERROR);
    tokio::time::sleep(ENDING).await;
    Err(failure)
}

/// A request, as the server reads it.
pub(super) enum Request {
    /// For a session.
    Session(SessionRequest),
    /// For something else, which is refused with the status.
    Other(ServerStream, StatusCode),
}

/// A client's request for a session.
pub(super) struct SessionRequest {
    stream: ServerStream,
    /// What the path names.
    pub(super) endpoint: FileName,
    /// The protocols the client offers, the most preferred first.
    pub(super) protocols: Vec<SfString>,
}

/// Why a request is not answered.
#[derive(Debug, Snafu)]
pub(super) enum AnswerError {
    /// The request cannot be read.
    #[snafu(display("cannot read the request"))]
    ReadRequest { source: AnyError },
    /// The connection ended before the settings of the client came.
    #[snafu(display("the client sent no settings"))]
    NoClientSettings { source: ConnectionEndedError },
    /// The request makes no session.
    #[snafu(display("the request makes no session"))]
    DeclareRequested { source: AnyError },
    /// The answer cannot be written.
    #[snafu(display("cannot write the answer"))]
    WriteAnswer { source: AnyError },
}

/// The endpoint that the path of a request names: its first component. Some
/// clients ask for a session with the whole of a URL that names a file.
fn endpoint(path: &[u8]) -> Result<FileName, FileNameError> {
    let path = String::from_utf8_lossy(path);
    let path = path.trim_start_matches('/');
    FileName::new(path.split_once('/').map_or(path, |(endpoint, _)| endpoint))
}

/// Reads the head of the request on `stream`.
pub(super) async fn read(mut stream: ServerStream) -> Result<Request, AnswerError> {
    let head = match stream
        .receive
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
        .map_err(AnyError::from)
        .context(ReadRequestSnafu)?
    {
        Some(RequestStreamFrame::Headers(head)) => head,
        // invariant: the reader gives the head first, or an error
        _ => unreachable!("a request starts with its head"),
    };
    let Ok(head) = head;
    let PseudoHeaders::Request(Sum2::V1(connect)) = &head.pseudo else {
        return Ok(Request::Other(stream, status(404)));
    };
    if !asks_for_session(&connect.protocol.value) {
        // nor are its datagrams known here (RFC 9297 §2)
        stream
            .send
            .part::<hatate_connection_datagram::Part>()
            .forbid_datagrams()
            .map_err(AnyError::from)
            .context(WriteAnswerSnafu)?;
        return Ok(Request::Other(stream, status(501)));
    }
    let Ok(endpoint) = endpoint(connect.path.value.path()) else {
        return Ok(Request::Other(stream, status(404)));
    };
    // one that is not valid counts as none (§3.3)
    let protocols = head
        .fields
        .read_field(AvailableProtocolsKey)
        .ok()
        .flatten()
        .map_or_else(Vec::new, AvailableProtocols::into_protocols);
    Ok(Request::Session(SessionRequest {
        stream,
        endpoint,
        protocols,
    }))
}

impl SessionRequest {
    /// Makes the session, which is to be accepted.
    pub(super) async fn declare(
        self,
        http: &ConnectionHandle<ServerShared>,
    ) -> Result<ServerSession, AnswerError> {
        // the session takes what the client announced, which may come later
        // than the request
        http.peer_settings(|_| ())
            .await
            .context(NoClientSettingsSnafu)?;
        Session::declare(self.stream)
            .map_err(AnyError::from)
            .context(DeclareRequestedSnafu)
    }

    /// Refuses the session, whose endpoint is not there.
    pub(super) async fn not_found(self) -> Result<(), AnswerError> {
        refuse(self.stream, status(404)).await
    }
}

/// Accepts `session`, with `protocol` if one was selected.
pub(super) async fn accept(
    session: ServerSession,
    protocol: Option<SfString>,
) -> Result<
    RunningSession<
        ServerShared,
        Server,
        hatate_connection_web_transport::LocalSession<ServerShared, Server>,
    >,
    AnswerError,
> {
    let mut fields = FieldSection::new();
    if let Some(protocol) = protocol {
        let Ok(()) = fields.set_field(SelectedProtocolKey, SelectedProtocol::new(protocol));
    }
    let Handshake::Established(running) = session
        .write_response(response(status(200), fields))
        .await
        .map_err(AnyError::from)
        .context(WriteAnswerSnafu)?
    else {
        unreachable!("a valid 200 establishes the session")
    };
    Ok(running.run_local())
}

/// Answers the request on `stream` with `status` alone.
pub(super) async fn refuse(
    mut stream: ServerStream,
    status: StatusCode,
) -> Result<(), AnswerError> {
    HeadersFrame(response(status, FieldSection::new()))
        .encode_into(stream.send.part_mut::<hatate_connection::Http>())
        .await
        .map_err(AnyError::from)
        .context(WriteAnswerSnafu)?;
    stream
        .send
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .map_err(AnyError::from)
        .context(WriteAnswerSnafu)
}

fn response(status: StatusCode, fields: FieldSection) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(allow(status)),
        fields,
    }
}

fn status(code: u16) -> StatusCode {
    StatusCode::new(code).expect("a status code")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_protocol_of_a_session_is_a_case_sensitive_token() {
        assert!(Token::from_static("webtransport-h3/1").is_err());
        for (name, known) in [
            ("webtransport-h3", true),
            ("WebTransport-H3", false),
            ("webtransport", false),
        ] {
            let requested = Token::from_static(name).unwrap();
            assert_eq!(asks_for_session(&requested), known, "{name}");
        }
    }

    #[test]
    fn the_first_component_of_a_path_is_the_endpoint() {
        for path in ["/a", "/a/", "/a/b", "/a/b/c"] {
            assert_eq!(endpoint(path.as_bytes()).unwrap().as_str(), "a", "{path}");
        }
        for path in ["/", "", "/../a"] {
            assert!(endpoint(path.as_bytes()).is_err(), "{path}");
        }
    }
}
