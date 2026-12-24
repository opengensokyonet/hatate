//! The client: it fetches its URLs from the server of the first one, all at
//! once on one connection, and saves each answer under the path of its URL.
//!
//! Under `resumption` and `zerortt` the first URL has a connection of its own,
//! which the one for the others resumes. A `HEAD` request saves nothing. A
//! `POST` request sends content whose octet at offset `i` is `i` modulo 251,
//! and its answer has to be the same content.

use core::{
    cell::Cell,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    pin::pin,
    time::Duration,
};
use std::{
    io,
    net::ToSocketAddrs as _,
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, Mutex},
    time::Instant,
};

use futures_util::future::{join, join_all};
use hatate_connection::error::ConnectionEnd;
use hatate_quic_sakuya::LayerAdapter;
use hatate_wire::{Role, error_code::ErrorCode};
use kasen_handshake::client::handshake::ServerIdentity;
use nitori_clock_tokio::TokioClock;
use sakuya_connection::{
    prelude::*,
    shared::SharedConnectionDriver,
    v1::{
        application_handles::{
            connection::ConnectionHandle, established_layer::EstablishedLayerHandle,
        },
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
use sakuya_endpoint_v1::{
    config::{BindingDeclarations, ClientConfig},
    endpoint::{BindingHandle, Endpoint},
    unmatched::{RoutingConfig, queue::queued},
};
use sakuya_stream_v1::connection::LayerEnd;
use sakuya_udp_tokio::UdpBinding;
use snafu::{OptionExt as _, ResultExt as _, Snafu, ensure};
use tokio::task::JoinSet;

use crate::{
    HANDSHAKE,
    composition::{
        Client, ClientChoices, ClientComposition, ClientStarts, ClientTokens, OpenBindingError,
        OptionalKeyLog, Parts, Udp, bind, cipher_suites, client_config, endpoint_config,
    },
    environment::{ClientEnvironment, RequestMethod, TestCase},
    http3,
    url::Url,
};

mod fetch;

use fetch::Progress;

/// How long a step that needs no answer to the requests may take.
const STEP: Duration = Duration::from_secs(10);
/// How long the requests of a connection may take. The runner gives some test
/// cases less, and does not tell the client, so what is not done is told every
/// [`PROGRESS`].
const TRANSFER: Duration = Duration::from_secs(120);
/// How often the client tells which requests are not done.
const PROGRESS: Duration = Duration::from_secs(10);
/// How many of them it names.
const NAMED: usize = 10;
/// How long the closed connections may take to end: each stays for three times
/// its PTO (RFC 9000 §10.2), and `sakuya_interop` has the numbers.
const CLOSING: Duration = Duration::from_secs(30);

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

type AnyError = Box<dyn std::error::Error>;
/// A connection of the client.
type SharedQuic = http3::SharedQuic<ClientComposition>;
/// What HTTP/3 of the client runs on.
type Layer = http3::Layer<ClientComposition>;

/// Why the client does not have what it was asked for.
#[derive(Debug, Snafu)]
enum ClientError {
    /// The key log cannot be opened.
    #[snafu(display("cannot open the key log"))]
    OpenKeyLog { source: io::Error },
    /// The name of the server cannot be resolved.
    #[snafu(display("cannot resolve {host}"))]
    Resolve { host: String, source: io::Error },
    /// The name of the server has no address.
    #[snafu(display("{host} has no address"))]
    NoAddress { host: String },
    /// No local address has a route to the server.
    #[snafu(display("no local address routes to {server}"))]
    NoRoute {
        server: SocketAddr,
        source: io::Error,
    },
    /// The endpoint cannot be made.
    #[snafu(display("cannot make the endpoint"))]
    MakeEndpoint {
        source: sakuya_endpoint_v1::config::InvalidEndpointConfigError,
    },
    /// The local address cannot be bound.
    #[snafu(display("cannot bind {address}"))]
    Bind {
        address: SocketAddr,
        source: OpenBindingError,
    },
    /// The endpoint does not take the binding.
    #[snafu(display("cannot add the binding to the endpoint"))]
    AddBinding {
        source: sakuya_endpoint_v1::endpoint::AddBindingError,
    },
    /// A connection failed.
    #[snafu(display("connection {number} failed"))]
    Connection {
        number: usize,
        source: ConnectionError,
    },
    /// A connection failed after its requests were done, and told why itself.
    #[snafu(display("a connection did not end well"))]
    ConnectionEnd,
    /// The binding does not stop.
    #[snafu(display("the binding does not stop within {STEP:?}"))]
    BindingStop,
}

/// Why a connection did not do what it was made for.
#[derive(Debug, Snafu)]
enum ConnectionError {
    /// The binding gives no link to the server.
    #[snafu(display("there is no link to the server"))]
    NoLink { source: AnyError },
    /// The binding takes too long to give a link.
    #[snafu(display("there is no link to the server within {STEP:?}"))]
    LinkTimedOut,
    /// The connection cannot start.
    #[snafu(display("it cannot start"))]
    Start { source: AnyError },
    /// The connection closed before it was established.
    #[snafu(display("it closed before it was established"))]
    NotEstablished { source: AnyError },
    /// The handshake takes too long.
    #[snafu(display("it is not established within {HANDSHAKE:?}"))]
    HandshakeTimedOut,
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

/// What the connections of a run have in common.
struct Session {
    binding: BindingHandle<UdpBinding<TokioClock>, Udp>,
    server: SocketAddr,
    starts: ClientStarts,
    config: ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>,
    early: bool,
    method: RequestMethod,
    downloads: PathBuf,
    /// What drives the connections. Each tells whether what it ran, the
    /// handshake or HTTP/3, did not fail. How the connection closed does not
    /// count: a peer that closes it with an error once the answers are there,
    /// or a failure of QUIC then, is only told on standard error.
    tasks: JoinSet<bool>,
}

async fn run(environment: ClientEnvironment) -> Result<(), ClientError> {
    let ClientEnvironment {
        common,
        requests,
        downloads,
        method,
    } = environment;
    let key_log = OptionalKeyLog::open(common.key_log.as_deref()).context(OpenKeyLogSnafu)?;
    // invariant: the environment has a request
    let server = resolve(&requests[0])?;
    let local = route_source(server).context(NoRouteSnafu { server })?;

    // the client takes no connections
    let queues = queued::<Udp>(NonZeroUsize::MIN);
    queues.control.pause();
    let endpoint =
        Endpoint::<Udp>::new(endpoint_config(), RoutingConfig::default(), queues.receiver)
            .context(MakeEndpointSnafu)?;
    let binding = bind(local).context(BindSnafu { address: local })?;
    let (binding, driver) = endpoint
        .add_connect_only_binding(binding, BindingDeclarations::default())
        .context(AddBindingSnafu)?;
    let mut driver = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });

    let mut session = Session {
        binding,
        server,
        starts: ClientStarts::new(
            cipher_suites(common.test_case == TestCase::ChaCha20),
            key_log,
        ),
        config: client_config(common.qlog_dir),
        early: common.test_case == TestCase::ZeroRtt,
        method,
        downloads,
        tasks: JoinSet::new(),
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
        Ok(())
    }
    .await;

    let ended_well = tasks_end(&mut session.tasks).await;
    drop(session);
    endpoint.close();
    let stopped = tokio::time::timeout(STEP, &mut driver).await;
    if stopped.is_err() {
        driver.abort();
    }
    outcome?;
    ensure!(ended_well, ConnectionEndSnafu);
    ensure!(stopped.is_ok(), BindingStopSnafu);
    Ok(())
}

/// The first address of the server of `url`.
fn resolve(url: &Url) -> Result<SocketAddr, ClientError> {
    let host = url.server.host_name();
    (host, url.port())
        .to_socket_addrs()
        .context(ResolveSnafu { host })?
        .next()
        .ok_or_else(|| NoAddressSnafu { host }.build())
}

/// The local address the kernel sends to `peer` from, with port 0.
fn route_source(peer: SocketAddr) -> io::Result<SocketAddr> {
    let any = match peer {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let probe = std::net::UdpSocket::bind(any)?;
    probe.connect(peer)?;
    Ok(SocketAddr::new(probe.local_addr()?.ip(), 0))
}

/// Waits until the closed connections ended, and tells whether all did, well.
async fn tasks_end(tasks: &mut JoinSet<bool>) -> bool {
    let mut well = true;
    let all = async {
        while let Some(ended) = tasks.join_next().await {
            well &= match ended {
                Ok(well) => well,
                Err(error) => {
                    eprintln!("client: the task of a connection failed: {error}");
                    false
                }
            };
        }
    };
    if tokio::time::timeout(CLOSING, all).await.is_err() {
        eprintln!("client: the connections do not end within {CLOSING:?}");
        tasks.shutdown().await;
        return false;
    }
    well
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
        let target = urls[0].server.clone();
        let configuration = self.starts.start(&target);
        let link = tokio::time::timeout(STEP, self.binding.connect_link(self.server))
            .await
            .ok()
            .context(LinkTimedOutSnafu)?
            .map_err(AnyError::from)
            .context(NoLinkSnafu)?;
        let started = link
            .configure::<Client>(self.config.clone(), target)
            .start()
            .map_err(AnyError::from)
            .context(StartSnafu)?;
        let shared = Arc::new(Mutex::new(started.driver));
        let handle = ConnectionHandle::new(shared.clone());
        let io = SharedHandshakeIo::new(HandshakeIo::new(started.handshake), handle.clone());
        let ended = handle.clone();
        self.tasks.spawn_local(async move {
            let handshake = kasen_handshake::client::handshake(io, configuration);
            let (_, outcome) = join(SharedConnectionDriver::new(shared), async {
                // letting go of the handshake closes the connection
                handshake
                    .await
                    .err()
                    .and_then(|error| crate::handshake_failure(&error))
            })
            .await;
            if let Some(failure) = &outcome {
                eprintln!("client: the handshake of connection {number} failed: {failure}");
            }
            eprintln!(
                "client: connection {number} ended: {}",
                crate::closed(&ended).await
            );
            outcome.is_none()
        });
        eprintln!("client: connection {number} to {} started", self.server);

        let outcome = self.requests(number, &handle, urls, resumed).await;
        // HTTP/3 closed it already, unless it failed before
        handle.close(ErrorCode::H3_NO_ERROR.into());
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
        let layer = tokio::time::timeout(HANDSHAKE, handle.established())
            .await
            .ok()
            .context(HandshakeTimedOutSnafu)?
            .map_err(AnyError::from)
            .context(NotEstablishedSnafu)?;
        // the handshake completed before
        let resumes = match handle.handshake_completed().await {
            Ok(facts) if matches!(facts.identity, ServerIdentity::Resumed(_)) => {
                ", and resumes a session"
            }
            _ => "",
        };
        eprintln!("client: connection {number} is established{resumes}");
        self.fetch(number, &layer, urls, resumed).await
    }

    /// Fetches `urls` over HTTP/3 on `layer`, all at once, and closes it.
    async fn fetch(
        &mut self,
        number: usize,
        layer: &EstablishedLayerHandle<SharedQuic>,
        urls: &[Url],
        resumed: bool,
    ) -> Result<(), ConnectionError> {
        let (http, driver) = http3::start(LayerAdapter::new(layer.clone()), Role::Client);
        self.tasks.spawn_local(async move {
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
                    eprintln!("client: {path} failed: {}", crate::report(&error));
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
            let mut stored = self.starts.tickets_stored();
            let ticket = tokio::time::timeout(STEP, stored.wait_for(|stored| *stored > 0)).await;
            ensure!(matches!(ticket, Ok(Ok(_))), NoTicketSnafu);
        }
        Ok(())
    }
}
