//! The client: it fetches its URLs from the server of the first one, all at
//! once on one connection, and saves each answer under the path of its URL.
//!
//! Under `resumption` and `zerortt` the first URL has a connection of its own,
//! which the one for the others resumes. A `HEAD` request saves nothing. A
//! `POST` request sends content whose octet at offset `i` is `i` modulo 251,
//! and its answer has to be the same content.

use core::{cell::Cell, pin::pin, time::Duration};
use std::{io, path::PathBuf, process::ExitCode, time::Instant};

use futures_util::future::join_all;
use hatate_connection::error::ConnectionEnd;
use hatate_quic_sakuya::LayerAdapter;
use hatate_wire::{Role, error_code::ErrorCode};
use sakuya_connection::{prelude::*, v1::application_handles::connection::ConnectionHandle};
use sakuya_stream_v1::connection::LayerEnd;
use snafu::{ResultExt as _, Snafu, ensure};

use crate::{
    HANDSHAKE,
    composition::{Announce, ClientComposition, ClientStarts, OptionalKeyLog, cipher_suites},
    dial::{
        self, CloseDialerError, ConnectError, Dialer, EstablishError, EstablishedLayer,
        OpenDialerError, STEP, SharedQuic,
    },
    environment::{ClientEnvironment, RequestMethod, TestCase},
    http3,
    url::Url,
};

mod fetch;

use fetch::Progress;

/// How long the requests of a connection may take. The runner gives some test
/// cases less, and does not tell the client, so what is not done is told every
/// [`PROGRESS`].
const TRANSFER: Duration = Duration::from_secs(120);
/// How often the client tells which requests are not done.
const PROGRESS: Duration = Duration::from_secs(10);
/// How many of them it names.
const NAMED: usize = 10;

/// Runs the client in the environment the runner gives.
pub fn main() -> ExitCode {
    Announce::Http3.log("client");
    let environment = match ClientEnvironment::read() {
        Ok(environment) => environment,
        Err(error) => {
            eprintln!("client: layer=app {}", crate::report(&error));
            return ExitCode::from(error.exit_code());
        }
    };
    crate::run_local(async {
        match run(environment).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!(
                    "client: {} {}",
                    error.layer().for_error(&error),
                    crate::report(&error)
                );
                ExitCode::FAILURE
            }
        }
    })
}

/// What HTTP/3 of the client runs on.
type Layer = http3::Layer<ClientComposition>;

/// Why the client does not have what it was asked for.
#[derive(Debug, Snafu)]
enum ClientError {
    /// The key log cannot be opened.
    #[snafu(display("cannot open the key log"))]
    OpenKeyLog { source: io::Error },
    /// There is no endpoint.
    #[snafu(transparent)]
    OpenDialer { source: OpenDialerError },
    /// A connection failed.
    #[snafu(display("connection {number} failed"))]
    Connection {
        number: usize,
        source: ConnectionError,
    },
    /// What came after the requests failed.
    #[snafu(transparent)]
    CloseDialer { source: CloseDialerError },
}

/// Why a connection did not do what it was made for.
#[derive(Debug, Snafu)]
enum ConnectionError {
    /// It cannot start.
    #[snafu(transparent)]
    Connect { source: ConnectError },
    /// It is not established.
    #[snafu(transparent)]
    Establish { source: EstablishError },
    /// Requests failed, and each told why itself.
    #[snafu(display("{failed} of its requests failed"))]
    Requests { failed: usize },
    /// The requests take too long.
    #[snafu(display("its requests are not done within {TRANSFER:?}"))]
    RequestsTimedOut,
    /// The server gives no session ticket to resume with.
    #[snafu(display("the server gives no ticket within {STEP:?}"))]
    NoTicket,
}

impl ClientError {
    fn layer(&self) -> crate::LogLayer {
        use crate::LogLayer;
        match self {
            Self::OpenKeyLog { .. } => LogLayer::Tls,
            Self::OpenDialer { .. } | Self::CloseDialer { .. } => LogLayer::Transport,
            Self::Connection { source, .. } => match source {
                ConnectionError::NoTicket => LogLayer::Tls,
                ConnectionError::Connect { .. } => LogLayer::Transport,
                ConnectionError::Establish { source } => source.layer(),
                // Individual requests report their own causes.
                ConnectionError::Requests { .. } | ConnectionError::RequestsTimedOut => {
                    LogLayer::App
                }
            },
        }
    }
}

/// What the connections of a run have in common.
struct Session {
    dialer: Dialer,
    early: bool,
    method: RequestMethod,
    downloads: PathBuf,
}

async fn run(environment: ClientEnvironment) -> Result<(), ClientError> {
    let ClientEnvironment {
        common,
        requests,
        downloads,
        method,
    } = environment;
    let key_log = OptionalKeyLog::open(common.key_log.as_deref()).context(OpenKeyLogSnafu)?;
    let starts = ClientStarts::new(
        cipher_suites(common.test_case == TestCase::ChaCha20),
        key_log,
    );
    let mut session = Session {
        // invariant: the environment has a request
        dialer: Dialer::open(&requests[0], starts, Announce::Http3, common.qlog_dir)?,
        // Only replay-safe methods may be sent again after rejection.
        early: common.test_case == TestCase::ZeroRtt
            && matches!(method, RequestMethod::Get | RequestMethod::Head),
        method,
        downloads,
    };
    let first = match common.test_case {
        TestCase::Resumption | TestCase::ZeroRtt => 1,
        TestCase::OneConnection | TestCase::ChaCha20 | TestCase::Retry => 0,
    };
    let (first, rest) = requests.split_at(first);
    let outcome = async {
        if !first.is_empty() {
            let resumed = !rest.is_empty();
            session
                .connection(1, first, resumed)
                .await
                .context(ConnectionSnafu { number: 1_usize })?;
        }
        if !rest.is_empty() {
            let number = if first.is_empty() { 1_usize } else { 2 };
            session
                .connection(number, rest, false)
                .await
                .context(ConnectionSnafu { number })?;
        }
        Ok::<_, ClientError>(())
    }
    .await;

    let closed = session.dialer.close().await;
    outcome?;
    closed?;
    Ok(())
}

/// Names the requests for `urls` that are not done after `elapsed`, and what
/// each has of its answer.
fn tell_unfinished(elapsed: Duration, urls: &[Url], progress: &[Cell<Progress>]) {
    let unfinished = || {
        urls.iter()
            .zip(progress)
            .filter_map(|(url, progress)| match progress.get() {
                Progress::Unanswered => Some((url, "no answer".to_owned())),
                Progress::Receiving { received } => Some((url, format!("{received} bytes"))),
                Progress::Ended => None,
            })
    };
    eprintln!(
        "client: {} of {} requests are not done after {elapsed:.0?}",
        unfinished().count(),
        urls.len()
    );
    for (url, got) in unfinished().take(NAMED) {
        eprintln!("client: {} is not done: {got}", url.path_text());
    }
}

impl Session {
    /// Fetches `urls` on a connection of their own, number `number`, and
    /// closes it, with a ticket to resume it when it is `resumed` later.
    async fn connection(
        &mut self,
        number: usize,
        urls: &[Url],
        resumed: bool,
    ) -> Result<(), ConnectionError> {
        let handle = self
            .dialer
            .connect(number, urls[0].server.clone(), self.early)
            .await?;
        let outcome = self.requests(number, &handle, urls, resumed).await;
        dial::close(&handle);
        outcome
    }

    /// Fetches `urls` on the connection of `handle`, in 0-RTT if it is asked
    /// for and possible, and closes HTTP/3.
    async fn requests(
        &mut self,
        number: usize,
        handle: &ConnectionHandle<SharedQuic>,
        urls: &[Url],
        resumed: bool,
    ) -> Result<(), ConnectionError> {
        // to take the early layer asks for 0-RTT (RFC 9001 §5.6)
        if self.early
            && let Ok(Ok(Some(layer))) = tokio::time::timeout(HANDSHAKE, handle.early()).await
        {
            eprintln!("client: connection {number} sends 0-RTT");
            let outcome = self.fetch(number, &layer, urls, resumed).await;
            let rejected = outcome.is_err()
                && matches!(
                    tokio::time::timeout(STEP, layer.ended()).await,
                    Ok(LayerEnd::ZeroRttRejected)
                );
            if !rejected {
                return outcome;
            }
            // the requests go again on the layer after the handshake
            // (RFC 9001 §4.6.2)
            eprintln!("client: the 0-RTT of connection {number} was rejected");
        }
        let layer = dial::established(number, handle).await?;
        self.fetch(number, &layer, urls, resumed).await
    }

    /// Fetches `urls` over HTTP/3 on `layer`, all at once, and closes it.
    async fn fetch(
        &mut self,
        number: usize,
        layer: &EstablishedLayer,
        urls: &[Url],
        resumed: bool,
    ) -> Result<(), ConnectionError> {
        let (http, driver) = http3::start(LayerAdapter::new(layer.clone()), Role::Client);
        self.dialer.tasks.spawn_local(async move {
            let end = driver.await;
            eprintln!(
                "client: HTTP/3 of connection {number} ended: {}",
                http3::describe(&end)
            );
            !matches!(end, ConnectionEnd::Failed { .. } | ConnectionEnd::Panicked)
        });
        let outcome = self.fetched(&http, urls, resumed).await;
        // it fails for a connection that ended, which its driver tells of
        let _ = http.close(ErrorCode::H3_NO_ERROR);
        outcome
    }

    /// Waits for the answers to the requests for `urls`, and for the ticket.
    async fn fetched(
        &self,
        http: &http3::Connection<Layer>,
        urls: &[Url],
        resumed: bool,
    ) -> Result<(), ConnectionError> {
        let progress = vec![Cell::new(Progress::Unanswered); urls.len()];
        let fetches = urls.iter().zip(&progress).map(async |(url, progress)| {
            let path = url.path_text();
            let outcome = fetch::fetch(http, url, self.method, &self.downloads, progress).await;
            progress.set(Progress::Ended);
            match outcome {
                Ok(length) => {
                    eprintln!("client: {path} done, {length} bytes");
                    true
                }
                Err(error) => {
                    eprintln!(
                        "client: {} {path} failed: {}",
                        error.layer().for_error(&error),
                        crate::report(&error)
                    );
                    false
                }
            }
        });
        let started = Instant::now();
        let mut fetches = pin!(join_all(fetches));
        let answers = loop {
            if let Ok(answers) = tokio::time::timeout(PROGRESS, &mut fetches).await {
                break answers;
            }
            tell_unfinished(started.elapsed(), urls, &progress);
            ensure!(started.elapsed() < TRANSFER, RequestsTimedOutSnafu);
        };
        let failed = answers.iter().filter(|fetched| !**fetched).count();
        ensure!(failed == 0, RequestsSnafu { failed });
        if resumed {
            let mut stored = self.dialer.starts().tickets_stored();
            let ticket = tokio::time::timeout(STEP, stored.wait_for(|stored| *stored > 0)).await;
            ensure!(matches!(ticket, Ok(Ok(_))), NoTicketSnafu);
        }
        Ok(())
    }
}
