//! The HTTP/3 and WebTransport servers and clients of hatate on sakuya, for
//! interoperability runs with other implementations, in the form the QUIC
//! interop runner expects ([`environment`], [`web_transport::environment`]).
//!
//! - [`server::main`] serves `/www` on port 443, with the certificate in
//!   `/certs`, and a few resources of its own.
//! - [`client::main`] fetches the URLs of `REQUESTS` into `/downloads`.
//! - [`web_transport::server::main`] and [`web_transport::client::main`] are
//!   the endpoints of a WebTransport session, either of which can ask the other
//!   for files.
//!
//! The first two speak HTTP/3 in every test case, also in those for which the
//! runner has HTTP/0.9: only `http3` can pass with the runner's other programs.
//!
//! The composition of sakuya and the way its parts run follow
//! `sakuya_interop`. Nothing here is for a production composition: the
//! client does not verify the certificate chain (`verify`).
#![recursion_limit = "512"]
#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod client;
mod composition;
// Both verification programs use the same close-code registries and labels.
#[path = "../../../crates/hatate_quic_sakuya/examples/browser_interop/diagnostic.rs"]
mod diagnostic;
mod dial;
pub mod environment;
mod http3;
mod key_log;
mod listen;
mod paths;
mod pattern;
pub mod server;
pub mod url;
mod verify;
pub mod web_transport;

use core::{future::Future, time::Duration};
use std::process::ExitCode;

use diagnostic::LogLayer;
use kasen_handshake::handshake::{HandshakeError, RunHandshakeError};
use sakuya_connection::{
    prelude::CloseConnection,
    v1::close::{ApplicationClose, LocalCloseCause, TransportClose},
};
use sakuya_connection_handshake::connection_io::HandshakeConnectionError;
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};

/// How long a connection may take for its handshake, which sakuya leaves to
/// the program that runs it. It is longer than the idle timeout the programs
/// declare, so that a peer that sends nothing meets that one first.
const HANDSHAKE: Duration = Duration::from_secs(60);
/// An error whose type names a composition, kept for its text and sources.
type AnyError = Box<dyn std::error::Error>;

/// How long to wait for why a connection closed after it ended.
const REASON_WAIT: Duration = Duration::from_millis(100);

/// `error` with the chain of its sources, on one line.
fn report(error: &dyn std::error::Error) -> String {
    snafu::ChainCompat::new(error)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

/// How a handshake ends on a connection that `E`, `H`, `A` and `L` may close.
type HandshakeFailure<R, F, E, H, A, L> =
    RunHandshakeError<R, F, HandshakeConnectionError<LocalCloseCause<E, H, A, L>>>;

/// Why a handshake failed. One whose connection closed for another reason
/// gives nothing: whoever waits for the connection reports that reason.
fn handshake_failure<R, F, E, H, A, L>(error: &HandshakeFailure<R, F, E, H, A, L>) -> Option<String>
where
    HandshakeFailure<R, F, E, H, A, L>: std::error::Error,
    H: TransportClose,
    A: ApplicationClose,
{
    let layer = match error {
        RunHandshakeError::Handshake {
            source:
                HandshakeError::Transport {
                    source: HandshakeConnectionError::Closed { source },
                },
        } => {
            if !matches!(source.reason(), CloseReason::Local(cause)
                if matches!(**cause, LocalCloseCause::Handshake(_)))
            {
                return None;
            }
            LogLayer::quic_end(source.reason())
        }
        RunHandshakeError::Handshake {
            source: HandshakeError::Transport { .. } | HandshakeError::ProtocolViolation { .. },
        } => LogLayer::Transport,
        _ => LogLayer::Tls,
    };
    Some(format!("{layer} {}", report(error)))
}

/// Why the ended connection of `handle` closed, for standard error.
async fn closed<H, E, T: TransportClose, R>(handle: &H) -> String
where
    H: CloseConnection<CloseCause = LocalCloseCause<E, T, composition::Http3Close, R>>,
    H::CloseCause: std::error::Error,
{
    match tokio::time::timeout(REASON_WAIT, handle.closed()).await {
        Ok(reason) => {
            let layer = LogLayer::quic_end(&reason);
            format!("{layer} {}", describe_close(&reason))
        }
        Err(_) => "layer=transport for a reason it does not tell".to_owned(),
    }
}

/// `reason` with what its own text leaves out: the sources of a failure of
/// this endpoint, the reason phrase of the peer, and the versions of a server
/// that has none in common.
fn describe_close<C: std::error::Error>(reason: &CloseReason<C>) -> String {
    match reason {
        CloseReason::Local(cause) => format!("closed locally: {}", report(&**cause)),
        CloseReason::Peer(close) => {
            let phrase = match close {
                ImmediateClose::Transport(close) => &close.reason_phrase,
                ImmediateClose::Application(close) => &close.reason_phrase,
            };
            if phrase.is_empty() {
                reason.to_string()
            } else {
                format!("{reason}, \"{}\"", phrase.escape_ascii())
            }
        }
        CloseReason::VersionNegotiation { versions } => {
            let versions: Vec<_> = versions.iter().map(ToString::to_string).collect();
            format!("{reason}, which has {}", versions.join(", "))
        }
        _ => reason.to_string(),
    }
}

/// Runs `program` on a runtime of the current thread, where the futures of
/// the endpoints and connections are spawned locally.
fn run_local(program: impl Future<Output = ExitCode>) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("layer=app the runtime cannot start: {error}");
            return ExitCode::FAILURE;
        }
    };
    tokio::task::LocalSet::new().block_on(&runtime, program)
}

#[cfg(test)]
mod tests {
    use core::num::ParseIntError;
    use std::sync::Arc;

    use bytes::Bytes;
    use sakuya_stream_v1::connection::ApplicationImmediateClose;
    use sakuya_var_int::VarInt;

    use super::*;
    use crate::environment::EnvironmentError;

    #[test]
    fn a_close_of_the_peer_is_told_with_its_code_and_phrase() {
        let closed = |phrase: &'static str| {
            let close = ApplicationImmediateClose {
                code: VarInt::from(0x10a_u32).into(),
                reason_phrase: Bytes::from_static(phrase.as_bytes()),
            };
            describe_close(&CloseReason::<ParseIntError>::Peer(close.into()))
        };
        assert_eq!(
            closed(""),
            "closed by the peer with application error 0x10a"
        );
        assert_eq!(
            closed("no \"settings\"\n"),
            r#"closed by the peer with application error 0x10a, "no \"settings\"\n""#
        );
    }

    #[test]
    fn a_close_of_this_endpoint_is_told_with_its_sources() {
        let cause = EnvironmentError::InvalidPort {
            source: "x".parse::<u16>().unwrap_err(),
        };
        assert_eq!(
            describe_close(&CloseReason::Local(Arc::new(cause))),
            "closed locally: HATATE_INTEROP_PORT is not a port: invalid digit found in string"
        );
    }
}
