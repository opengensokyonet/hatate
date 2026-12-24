//! The HTTP/3 server and client of hatate on sakuya, for interoperability
//! runs with other HTTP/3 implementations, in the form the QUIC interop
//! runner expects ([`environment`]).
//!
//! - [`server::main`] serves `/www` on port 443, with the certificate in
//!   `/certs`, and a few resources of its own.
//! - [`client::main`] fetches the URLs of `REQUESTS` into `/downloads`.
//!
//! Both speak HTTP/3 in every test case, also in those for which the runner
//! has HTTP/0.9: only `http3` can pass with the runner's other programs.
//!
//! The composition of sakuya and the way its parts run follow
//! `sakuya_interop`. Nothing here is for a production composition: the
//! client does not verify the certificate chain (`verify`).
#![recursion_limit = "512"]
#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod client;
mod composition;
pub mod environment;
mod http3;
mod key_log;
mod paths;
mod pattern;
pub mod server;
pub mod url;
mod verify;

use core::{future::Future, time::Duration};
use std::process::ExitCode;

use kasen_handshake::handshake::{HandshakeError, RunHandshakeError};
use sakuya_connection::v1::close::LocalCloseCause;
use sakuya_connection_handshake::connection_io::HandshakeConnectionError;
use sakuya_stream_v1::connection::CloseReason;

/// How long a connection may take for its handshake, which sakuya leaves to
/// the program that runs it. It is longer than the idle timeout the programs
/// declare, so that a peer that sends nothing meets that one first.
const HANDSHAKE: Duration = Duration::from_secs(60);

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
{
    if let RunHandshakeError::Handshake {
        source:
            HandshakeError::Transport {
                source: HandshakeConnectionError::Closed { source },
            },
    } = error
        && !matches!(source.reason(), CloseReason::Local(cause)
            if matches!(**cause, LocalCloseCause::Handshake(_)))
    {
        return None;
    }
    Some(report(error))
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
            eprintln!("the runtime cannot start: {error}");
            return ExitCode::FAILURE;
        }
    };
    tokio::task::LocalSet::new().block_on(&runtime, program)
}
