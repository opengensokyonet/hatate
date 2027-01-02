//! The server's side below HTTP/3: an endpoint that listens, and the connections
//! it takes until the program is stopped.

use core::{future::Future, net::SocketAddr, time::Duration};
use std::{
    cell::Cell,
    path::PathBuf,
    rc::Rc,
    sync::{Arc, Mutex},
};

use futures_util::future::join;
use nitori_crypto_aws_lc::AwsLcBackend;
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
    endpoint::Endpoint,
    incoming::{InitialInputError, registered::RegisteredInput},
    quota::ServerQuotas,
    unmatched::{
        RoutingConfig,
        admission::{Admission, ServerLoad},
        queue::queued,
        serving::{InitialService, initial_server, serve_versions},
    },
};
use snafu::{ResultExt as _, Snafu};
use tokio::task::{JoinSet, spawn_local};

use crate::{
    HANDSHAKE,
    composition::{
        Announce, CertificateError, OpenBindingError, OptionalKeyLog, RetryPolicy, Server,
        ServerComposition, ServerConfig, ServerStarts, ServerTokens, Udp, bind, cipher_suites,
        endpoint_config, server_config, server_tokens,
    },
    http3,
};

/// How long a new connection may take to send its first Initial packet: no
/// timer of a connection runs yet.
const INITIAL_WAIT: Duration = Duration::from_secs(30);

/// The layer of an established connection of the server.
pub(crate) type EstablishedLayer = EstablishedLayerHandle<http3::SharedQuic<ServerComposition>>;

/// Why the server stops.
#[derive(Debug, Snafu)]
pub(crate) enum ServeError {
    /// The key log cannot be opened.
    #[snafu(display("cannot open the key log"))]
    OpenKeyLog { source: std::io::Error },
    /// The certificate cannot be loaded.
    #[snafu(display("cannot load the certificate"))]
    LoadCertificate { source: CertificateError },
    /// The endpoint cannot be made.
    #[snafu(display("cannot make the endpoint"))]
    MakeEndpoint {
        source: sakuya_endpoint_v1::config::InvalidEndpointConfigError,
    },
    /// The address cannot be bound.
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
    /// The endpoint takes no more connections.
    #[snafu(display("the endpoint takes no more connections"))]
    EndpointStopped,
}

impl ServeError {
    pub(crate) fn layer(&self) -> crate::LogLayer {
        match self {
            Self::LoadCertificate { .. } | Self::OpenKeyLog { .. } => crate::LogLayer::Tls,
            _ => crate::LogLayer::Transport,
        }
    }
}

/// How the server listens.
pub(crate) struct Listen {
    /// Where. The system chooses the port for 0.
    pub(crate) address: SocketAddr,
    /// The directory of the certificate and its key.
    pub(crate) certs: PathBuf,
    /// The file for the keys of the connections.
    pub(crate) key_log: Option<PathBuf>,
    /// The directory for the qlogs.
    pub(crate) qlog_dir: Option<PathBuf>,
    /// The extensions of the connections.
    pub(crate) announce: Announce,
    /// Only `TLS_CHACHA20_POLY1305_SHA256`.
    pub(crate) chacha20_only: bool,
    /// Session tickets allow 0-RTT.
    pub(crate) early_data: bool,
    /// Every client has to validate its address with a Retry.
    pub(crate) always_retry: bool,
}

/// What every connection starts with.
struct Site<A> {
    starts: ServerStarts,
    config: ServerConfig,
    application: A,
}

/// Listens, and runs `application` on the layer of every connection, with the
/// number of the connection, once it is established.
pub(crate) async fn serve<F: Future<Output = ()> + 'static>(
    listen: Listen,
    application: impl Fn(u64, EstablishedLayer) -> F + 'static,
) -> Result<!, ServeError> {
    let Listen { address, .. } = listen;
    let key_log = OptionalKeyLog::open(listen.key_log.as_deref()).context(OpenKeyLogSnafu)?;
    let starts = ServerStarts::load(
        &listen.certs,
        cipher_suites(listen.chacha20_only),
        listen.early_data,
        key_log,
    )
    .context(LoadCertificateSnafu)?;
    let site = Rc::new(Site {
        starts,
        config: server_config(listen.announce, listen.qlog_dir),
        application,
    });

    let quotas = ServerQuotas::default();
    let queues = queued::<Udp>(quotas.version_negotiation_queue_capacity);
    let endpoint =
        Endpoint::<Udp>::new(endpoint_config(), RoutingConfig::default(), queues.receiver)
            .context(MakeEndpointSnafu)?;
    let binding = bind(address, sakuya_udp_tokio::UdpBindingConfig::server())
        .context(BindSnafu { address })?;
    let listening = SocketAddr::new(address.ip(), binding.local_address().port());
    let (_binding, driver) = endpoint
        .add_accepting_binding(binding, BindingDeclarations::default())
        .context(AddBindingSnafu)?;
    // these three end with the endpoint, which lives as long as the program
    spawn_local(async move {
        crate::diagnostic::binding_end("server", driver.await);
    });
    let versions = serve_versions(
        queues.versions,
        AwsLcBackend,
        quotas.version_negotiation_send_set_capacity,
    );
    spawn_local(versions.replies.run());
    let InitialService {
        server: mut initials,
        replies,
    } = initial_server(
        queues.initials,
        Admission::new(server_tokens(), quotas.used_new_tokens_capacity),
        RetryPolicy::new(listen.always_retry),
        quotas.retry_send_set_capacity,
    );
    spawn_local(replies.run());
    eprintln!("server: listening on {listening}");

    let waiting = Rc::new(Cell::new(0));
    let load = || ServerLoad {
        waiting: waiting.get(),
        capacity: quotas.incoming_queue_capacity,
    };
    let mut connections = JoinSet::new();
    let mut number = 0_u64;
    while let Some(attempt) = initials.next(load).await {
        while let Some(ended) = connections.try_join_next() {
            if let Err(error) = ended {
                eprintln!("server: layer=app the task of a connection failed: {error}");
            }
        }
        let input = match attempt {
            Ok(input) => input,
            Err(error) => {
                eprintln!(
                    "server: layer=transport a connection is not admitted: {}",
                    crate::report(&error)
                );
                continue;
            }
        };
        // a full server drops the attempt, and the client tries again
        if waiting.get() >= quotas.incoming_queue_capacity.get() {
            continue;
        }
        number += 1;
        connections.spawn_local(connection(
            number,
            input,
            Waiting::new(Rc::clone(&waiting)),
            Rc::clone(&site),
        ));
    }
    EndpointStoppedSnafu.fail()
}

/// Counts an attempt that waits for its first Initial.
struct Waiting(Rc<Cell<usize>>);

impl Waiting {
    fn new(count: Rc<Cell<usize>>) -> Self {
        count.update(|count| count + 1);
        Self(count)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.update(|count| count - 1);
    }
}

/// Runs connection `number` from its first packet to its end.
async fn connection<F: Future<Output = ()>>(
    number: u64,
    input: RegisteredInput<Udp, ServerTokens>,
    waiting: Waiting,
    site: Rc<Site<impl Fn(u64, EstablishedLayer) -> F>>,
) {
    let input = match tokio::time::timeout(INITIAL_WAIT, input.initial_arrived()).await {
        Ok(Ok(input)) => input,
        Ok(Err(error)) => {
            eprintln!(
                "server: layer=transport connection {number} has no Initial: {}",
                crate::report(&error)
            );
            if let InitialInputError::InvalidRetryToken { response } = error.source
                && let Err(error) = response.send().await
            {
                let error = error.extract();
                eprintln!(
                    "server: layer=transport connection {number} is not refused: {}",
                    crate::report(&error)
                );
            }
            return;
        }
        Err(_) => {
            eprintln!(
                "server: layer=transport connection {number} has no Initial within {INITIAL_WAIT:?}"
            );
            return;
        }
    };
    drop(waiting);
    let peer = input.facts().peer.extract();
    let started = match input.start::<Server>(site.config.clone()) {
        Ok(started) => started,
        Err(error) => {
            eprintln!(
                "server: layer=transport connection {number} cannot start: {}",
                crate::report(&error)
            );
            return;
        }
    };
    eprintln!("server: connection {number} from {peer}");
    let shared = Arc::new(Mutex::new(started.connection));
    let driving = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared).unwrap();
    let io = SharedHandshakeIo::new(HandshakeIo::new(started.handshake), handle.clone());
    let handshake = async {
        let run = kasen_handshake::server::handshake(io, site.starts.start());
        // giving up drops the handshake, which closes the connection
        match tokio::time::timeout(HANDSHAKE, run).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                if let Some(failure) = crate::handshake_failure(&error) {
                    eprintln!("server: the handshake of connection {number} failed: {failure}");
                }
            }
            Err(_) => eprintln!(
                "server: layer=transport the handshake of connection {number} is not done within {HANDSHAKE:?}"
            ),
        }
    };
    let transport = async {
        join(driving, handshake).await;
        eprintln!(
            "server: connection {number} ended: {}",
            crate::closed(&handle).await
        );
    };
    let application = async {
        match handle.established().await {
            Ok(layer) => (site.application)(number, layer).await,
            Err(error) => eprintln!(
                "server: {} connection {number} is not established: {}",
                crate::LogLayer::quic_end(error.reason()),
                crate::report(&error)
            ),
        }
    };
    join(transport, application).await;
}
