//! The client: it makes one connection and one session on it, with the first
//! component of the paths of `REQUESTS` as the endpoint. It asks for the files of
//! `REQUESTS`, or serves its own to the server until that closes the session. The
//! application protocol of the session goes to `negotiated_protocol.txt`.

use std::{io, path::Path, process::ExitCode, rc::Rc};

use hatate_connection::{ConnectionHandle, error::ConnectionEnd};
use hatate_wire::error_code::ErrorCode;
use sakuya_connection::{
    prelude::CloseConnection as _,
    v1::application_handles::connection::ConnectionHandle as QuicHandle,
};
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use snafu::{OptionExt as _, ResultExt as _, Snafu};

use super::{
    environment::{ClientEnvironment, Requests, SharedEnvironment, TestCase},
    http::{ClientHttp3, ClientShared},
    request::{self, OpenSessionError},
    session::{self, Job, SessionError},
};
use crate::{
    HANDSHAKE, REASON_WAIT,
    composition::{Announce, ClientStarts, OptionalKeyLog, cipher_suites},
    dial::{
        self, CloseDialerError, ConnectError, Dialer, EstablishError, OpenDialerError, SharedQuic,
    },
    http3,
    url::Url,
};

/// Runs the client in the environment the runner gives.
pub fn main() -> ExitCode {
    let environment = match ClientEnvironment::read() {
        Ok(environment) => environment,
        Err(error) => {
            eprintln!("client: {}", crate::report(&error));
            return ExitCode::from(error.exit_code());
        }
    };
    crate::run_local(async {
        match run(environment).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("client: {}", crate::report(&error));
                ExitCode::FAILURE
            }
        }
    })
}

/// Why the session did not do what it was asked for.
#[derive(Debug, Snafu)]
enum ClientError {
    /// The key log cannot be opened.
    #[snafu(display("cannot open the key log"))]
    OpenKeyLog { source: io::Error },
    /// There is no endpoint.
    #[snafu(transparent)]
    OpenDialer { source: OpenDialerError },
    /// The connection cannot start.
    #[snafu(display("there is no connection"))]
    Connect { source: ConnectError },
    /// The connection is not established.
    #[snafu(display("the connection failed"))]
    Establish { source: EstablishError },
    #[snafu(display("cannot start HTTP/3 on this QUIC layer"))]
    StartHttp {
        source: super::http::StartError<dial::EstablishedLayer>,
    },
    /// There is no session.
    #[snafu(display("there is no session"))]
    OpenSession { source: OpenSessionError },
    /// The server does not answer the request for a session.
    #[snafu(display("there is no session within {HANDSHAKE:?}"))]
    SessionTimedOut,
    /// The application protocol cannot be saved.
    #[snafu(display("cannot save the application protocol"))]
    SaveProtocol { source: io::Error },
    /// The session failed.
    #[snafu(display("the session failed"))]
    Session { source: SessionError },
    /// What came after the session failed.
    #[snafu(transparent)]
    CloseDialer { source: CloseDialerError },
}

async fn run(environment: ClientEnvironment) -> Result<(), ClientError> {
    let ClientEnvironment {
        shared,
        url,
        requests,
    } = environment;
    let key_log =
        OptionalKeyLog::open(shared.common.key_log.as_deref()).context(OpenKeyLogSnafu)?;
    let starts = ClientStarts::new(cipher_suites(false), key_log);
    let qlog_dir = shared.common.qlog_dir.clone();
    let mut dialer = Dialer::open(&url, starts, Announce::WebTransport, qlog_dir)?;
    let outcome = connection(&mut dialer, &shared, &url, requests).await;
    let closed = dialer.close().await;
    outcome?;
    closed?;
    Ok(())
}

/// Makes the connection and the session, does what the test case says, and
/// closes the two.
async fn connection(
    dialer: &mut Dialer,
    shared: &SharedEnvironment,
    url: &Url,
    requests: Requests,
) -> Result<(), ClientError> {
    let handle = dialer
        .connect(1, url.server.clone())
        .await
        .context(ConnectSnafu)?;
    let outcome = async {
        let layer = dial::established(1, &handle)
            .await
            .context(EstablishSnafu)?;
        let (http, driver) = ClientHttp3::start(layer).context(StartHttpSnafu)?;
        dialer.tasks.spawn_local(async move {
            let end = driver.await;
            eprintln!("client: HTTP/3 ended: {}", http3::describe(&end));
            !matches!(end, ConnectionEnd::Failed { .. } | ConnectionEnd::Panicked)
        });
        let mut outcome = session(&http, shared, url, requests).await;
        let left = |error: &ClientError| {
            matches!(
                error,
                ClientError::Session {
                    source: SessionError::ConnectionEnded { .. }
                }
            )
        };
        // some servers close the connection alone once they have their files
        if outcome.as_ref().is_err_and(left) && closed_without_error(&handle).await {
            eprintln!("client: the server closed the connection, and the session with it");
            outcome = Ok(());
        }
        // it fails for a connection that ended, which its driver tells of
        let _ = http.close(ErrorCode::H3_NO_ERROR);
        outcome
    }
    .await;
    dial::close(&handle);
    outcome
}

/// Whether the server closed the connection of `handle`, and not for an error.
async fn closed_without_error(handle: &QuicHandle<SharedQuic>) -> bool {
    let closed = tokio::time::timeout(REASON_WAIT, handle.closed()).await;
    matches!(closed, Ok(CloseReason::Peer(close)) if without_error(&close))
}

fn without_error(close: &ImmediateClose) -> bool {
    match close {
        ImmediateClose::Transport(close) => close.code == TransportErrorCode::NO_ERROR,
        // 0 is what WebTransport servers without a code for it use: it is no
        // code of HTTP/3, and such a code counts as H3_NO_ERROR (RFC 9114 §8)
        ImmediateClose::Application(close) => {
            [VarInt::from(0_u32), ErrorCode::H3_NO_ERROR.into()].contains(&close.code.get())
        }
    }
}

async fn session(
    http: &ConnectionHandle<ClientShared>,
    shared: &SharedEnvironment,
    url: &Url,
    requests: Requests,
) -> Result<(), ClientError> {
    let Requests { endpoint, files } = requests;
    let open = request::open(
        http,
        url.authority.clone(),
        &endpoint,
        &shared.protocols,
        // only the handshake is about the protocol
        shared.common.test_case == TestCase::Handshake,
    );
    let (session, protocol) = tokio::time::timeout(HANDSHAKE, open)
        .await
        .ok()
        .context(SessionTimedOutSnafu)?
        .context(OpenSessionSnafu)?;
    eprintln!(
        "client: a session with {endpoint}, with {}",
        session::describe(protocol.as_ref())
    );
    if let Some(protocol) = &protocol {
        session::save_protocol(&shared.downloads, protocol).context(SaveProtocolSnafu)?;
    }
    let job = match shared.common.test_case {
        TestCase::Handshake => Job::Close,
        TestCase::Serve => Job::Serve(directory(&shared.www, &endpoint)),
        TestCase::Fetch(carrier) => Job::Fetch {
            carrier,
            files,
            downloads: directory(&shared.downloads, &endpoint),
        },
    };
    session::run(session, job).await.context(SessionSnafu)?;
    eprintln!("client: the session is done");
    Ok(())
}

/// The directory of `endpoint` below `root`.
fn directory(root: &Path, endpoint: &super::names::FileName) -> Rc<Path> {
    endpoint.below(root).into()
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use sakuya_stream_v1::connection::{ApplicationImmediateClose, TransportImmediateClose};

    use super::*;

    #[test]
    fn a_close_without_an_error_is_told_from_others() {
        let application = |code: u32| {
            without_error(
                &ApplicationImmediateClose {
                    code: VarInt::from(code).into(),
                    reason_phrase: Bytes::new(),
                }
                .into(),
            )
        };
        assert!(application(0));
        assert!(application(0x100));
        assert!(!application(0x101));
        let transport = |code| {
            without_error(
                &TransportImmediateClose {
                    code,
                    frame_type: None,
                    reason_phrase: Bytes::new(),
                }
                .into(),
            )
        };
        assert!(transport(TransportErrorCode::NO_ERROR));
        assert!(!transport(TransportErrorCode::INTERNAL_ERROR));
    }
}
