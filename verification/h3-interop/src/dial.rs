//! The client's side below HTTP/3: an endpoint with one binding, the
//! connections it makes to one server, and their end.

use core::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    time::Duration,
};
use std::{
    io,
    net::ToSocketAddrs as _,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use futures_util::future::join;
use hatate_wire::error_code::ErrorCode;
use kasen_handshake::client::{ServerTarget, handshake::ServerIdentity};
use nitori_clock_tokio::TokioClock;
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    prelude::*,
    v1::application_handles::{
        connection::ConnectionHandle, established_layer::EstablishedLayerHandle,
    },
};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
use sakuya_endpoint_v1::{
    config::BindingDeclarations,
    endpoint::{BindingHandle, Endpoint},
    unmatched::{RoutingConfig, queue::queued},
};
use sakuya_udp_tokio::UdpBinding;
use snafu::{OptionExt as _, ResultExt as _, Snafu, ensure};
use tokio::task::{JoinHandle, JoinSet};

use crate::{
    AnyError, HANDSHAKE,
    composition::{
        Announce, Client, ClientComposition, ClientConnectionConfig, ClientStarts,
        OpenBindingError, Udp, bind, client_config, endpoint_config,
    },
    http3,
    url::Url,
};

/// How long a step that needs no answer of an application may take.
pub(crate) const STEP: Duration = Duration::from_secs(10);
/// How long the closed connections may take to end: each stays for three times
/// its PTO (RFC 9000 §10.2), and `sakuya_interop` has the numbers.
const CLOSING: Duration = Duration::from_secs(30);

/// A connection of the client.
pub(crate) type SharedQuic = http3::SharedQuic<ClientComposition>;
/// The layer of an established connection of the client.
pub(crate) type EstablishedLayer = EstablishedLayerHandle<SharedQuic>;

/// Why the client has no endpoint to connect from.
#[derive(Debug, Snafu)]
pub(crate) enum OpenDialerError {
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
}

/// Why there is no connection.
#[derive(Debug, Snafu)]
pub(crate) enum ConnectError {
    /// The binding gives no link to the server.
    #[snafu(display("there is no link to the server"))]
    NoLink { source: AnyError },
    /// The binding takes too long to give a link.
    #[snafu(display("there is no link to the server within {STEP:?}"))]
    LinkTimedOut,
    /// The connection cannot start.
    #[snafu(display("it cannot start"))]
    Start { source: AnyError },
}

/// Why a connection is not established.
#[derive(Debug, Snafu)]
pub(crate) enum EstablishError {
    /// The connection closed before it was established.
    #[snafu(display("it closed before it was established"))]
    NotEstablished {
        layer: crate::LogLayer,
        source: AnyError,
    },
    /// The handshake takes too long.
    #[snafu(display("it is not established within {HANDSHAKE:?}"))]
    HandshakeTimedOut,
}

impl EstablishError {
    pub(crate) fn layer(&self) -> crate::LogLayer {
        match self {
            Self::NotEstablished { layer, .. } => *layer,
            Self::HandshakeTimedOut => crate::LogLayer::Transport,
        }
    }
}

/// What did not end well after the work was done.
#[derive(Debug, Snafu)]
pub(crate) enum CloseDialerError {
    /// A connection failed after its requests were done, and told why itself.
    #[snafu(display("a connection did not end well"))]
    ConnectionEnd,
    /// The binding does not stop.
    #[snafu(display("the binding does not stop within {STEP:?}"))]
    BindingStop,
}

/// The endpoint of a client, for connections to one server.
pub(crate) struct Dialer {
    endpoint: Endpoint<Udp>,
    binding: BindingHandle<UdpBinding<TokioClock>, Udp>,
    driver: JoinHandle<()>,
    server: SocketAddr,
    starts: ClientStarts,
    config: ClientConnectionConfig,
    /// What drives the connections. Each tells whether what it ran, the
    /// handshake or HTTP/3, did not fail. How the connection closed does not
    /// count: a peer that closes it with an error once the answers are there,
    /// or a failure of QUIC then, is only told on standard error.
    pub(crate) tasks: JoinSet<bool>,
}

impl Dialer {
    /// The endpoint for connections to the server of `url`.
    pub(crate) fn open(
        url: &Url,
        starts: ClientStarts,
        announce: Announce,
        qlog_dir: Option<PathBuf>,
    ) -> Result<Self, OpenDialerError> {
        let server = resolve(url)?;
        let local = route_source(server).context(NoRouteSnafu { server })?;
        // the client takes no connections
        let queues = queued::<Udp>(NonZeroUsize::MIN);
        queues.control.pause();
        let endpoint =
            Endpoint::<Udp>::new(endpoint_config(), RoutingConfig::default(), queues.receiver)
                .context(MakeEndpointSnafu)?;
        let binding = bind(local, sakuya_udp_tokio::UdpBindingConfig::client())
            .context(BindSnafu { address: local })?;
        let (binding, driver) = endpoint
            .add_connect_only_binding(binding, BindingDeclarations::default())
            .context(AddBindingSnafu)?;
        let driver = tokio::task::spawn_local(async move {
            crate::diagnostic::binding_end("client", driver.await);
        });
        Ok(Self {
            endpoint,
            binding,
            driver,
            server,
            starts,
            config: client_config(announce, qlog_dir),
            tasks: JoinSet::new(),
        })
    }

    /// What the handshakes start with.
    pub(crate) fn starts(&self) -> &ClientStarts {
        &self.starts
    }

    /// Starts connection `number` to `target`, driven by a task of its own.
    pub(crate) async fn connect(
        &mut self,
        number: usize,
        target: ServerTarget,
        early_data: bool,
    ) -> Result<ConnectionHandle<SharedQuic>, ConnectError> {
        let mut configuration = self.starts.start(&target);
        configuration.settings.early_data = early_data;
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
        let shared = Arc::new(Mutex::new(started.connection));
        let driving = ConnectionDriver::new(shared.clone()).unwrap();
        let handle = ConnectionHandle::new(shared).unwrap();
        let io = SharedHandshakeIo::new(HandshakeIo::new(started.handshake), handle.clone());
        let ended = handle.clone();
        self.tasks.spawn_local(async move {
            let handshake = kasen_handshake::client::handshake(io, configuration);
            let (_, outcome) = join(driving, async {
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
        Ok(handle)
    }

    /// Waits until the closed connections ended, and stops the endpoint.
    pub(crate) async fn close(mut self) -> Result<(), CloseDialerError> {
        let ended_well = tasks_end(&mut self.tasks).await;
        drop(self.binding);
        self.endpoint.close();
        let stopped = tokio::time::timeout(STEP, &mut self.driver).await;
        if stopped.is_err() {
            self.driver.abort();
        }
        ensure!(ended_well, ConnectionEndSnafu);
        ensure!(stopped.is_ok(), BindingStopSnafu);
        Ok(())
    }
}

/// Waits until connection `number` is established, and gives its layer.
pub(crate) async fn established(
    number: usize,
    handle: &ConnectionHandle<SharedQuic>,
) -> Result<EstablishedLayer, EstablishError> {
    let layer = tokio::time::timeout(HANDSHAKE, handle.established())
        .await
        .ok()
        .context(HandshakeTimedOutSnafu)?
        .map_err(|source| EstablishError::NotEstablished {
            layer: crate::LogLayer::quic_end(source.reason()),
            source: source.into(),
        })?;
    // the handshake completed before
    let resumes = match handle.handshake_completed().await {
        Ok(facts) if matches!(facts.identity, ServerIdentity::Resumed(_)) => {
            ", and resumes a session"
        }
        _ => "",
    };
    eprintln!("client: connection {number} is established{resumes}");
    Ok(layer)
}

/// Closes the connection of `handle`, unless HTTP/3 closed it already.
pub(crate) fn close(handle: &ConnectionHandle<SharedQuic>) {
    handle.close(ErrorCode::H3_NO_ERROR.into());
}

/// The first address of the server of `url`.
fn resolve(url: &Url) -> Result<SocketAddr, OpenDialerError> {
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
                    eprintln!("client: layer=app the task of a connection failed: {error}");
                    false
                }
            };
        }
    };
    if tokio::time::timeout(CLOSING, all).await.is_err() {
        eprintln!("client: layer=transport the connections do not end within {CLOSING:?}");
        tasks.shutdown().await;
        return false;
    }
    well
}
