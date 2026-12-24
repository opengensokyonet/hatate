//! The server: it answers the requests of every connection until it is stopped.
//!
//! `GET` and `HEAD` give the files below the directory it serves, and these
//! resources of its own, which come first:
//!
//! - `/headers`: the fields of the request, a line for each
//! - `/bytes/<n>`: `n` octets, the octet at offset `i` being `i` modulo 251
//! - `/trailers`: a short text, and trailers after it
//!
//! `POST /echo` gives the content of the request back while it arrives.

use core::{net::SocketAddr, time::Duration};
use std::{
    cell::Cell,
    path::Path,
    process::ExitCode,
    rc::Rc,
    sync::{Arc, Mutex},
};

use futures_util::future::join;
use hatate_quic_sakuya::LayerAdapter;
use hatate_wire::Role;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    prelude::*, shared::SharedConnectionDriver,
    v1::application_handles::connection::ConnectionHandle,
};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
use sakuya_endpoint_v1::{
    config::{BindingDeclarations, ServerConnectionConfig},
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
        CertificateError, OpenBindingError, OptionalKeyLog, Parts, RetryPolicy, Server,
        ServerChoices, ServerComposition, ServerStarts, ServerTokens, Udp, bind, cipher_suites,
        endpoint_config, server_config, server_tokens,
    },
    environment::{ServerEnvironment, TestCase},
    http3,
};

mod request;

/// What HTTP/3 of the server runs on.
type Layer = http3::Layer<ServerComposition>;

/// How long a new connection may take to send its first Initial packet: no
/// timer of a connection runs yet.
const INITIAL_WAIT: Duration = Duration::from_secs(30);
/// How long the server waits for why a connection closed after it ended.
const REASON_WAIT: Duration = Duration::from_millis(100);

/// Runs the server in the environment the runner gives.
pub fn main() -> ExitCode {
    let environment = match ServerEnvironment::read() {
        Ok(environment) => environment,
        Err(error) => {
            eprintln!("server: {}", crate::report(&error));
            return ExitCode::from(error.exit_code());
        }
    };
    crate::run_local(async {
        match serve(environment).await {
            Ok(never) => never,
            Err(error) => {
                eprintln!("server: {}", crate::report(&error));
                ExitCode::FAILURE
            }
        }
    })
}

/// Why the server stops.
#[derive(Debug, Snafu)]
enum ServeError {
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

/// What every connection starts with.
struct Site {
    starts: ServerStarts,
    config: ServerConnectionConfig<ServerChoices, Parts>,
    www: Box<Path>,
}

async fn serve(environment: ServerEnvironment) -> Result<!, ServeError> {
    let ServerEnvironment {
        common,
        www,
        certs,
        address,
    } = environment;
    let key_log = OptionalKeyLog::open(common.key_log.as_deref()).context(OpenKeyLogSnafu)?;
    let starts = ServerStarts::load(
        &certs,
        cipher_suites(common.test_case == TestCase::ChaCha20),
        common.test_case == TestCase::ZeroRtt,
        key_log,
    )
    .context(LoadCertificateSnafu)?;
    let site = Rc::new(Site {
        starts,
        config: server_config(common.qlog_dir),
        www: www.into(),
    });

    let quotas = ServerQuotas::default();
    let queues = queued::<Udp>(quotas.version_negotiation_queue_capacity);
    let endpoint =
        Endpoint::<Udp>::new(endpoint_config(), RoutingConfig::default(), queues.receiver)
            .context(MakeEndpointSnafu)?;
    let binding = bind(address).context(BindSnafu { address })?;
    let listening = SocketAddr::new(address.ip(), binding.local_address().port());
    let (_binding, driver) = endpoint
        .add_accepting_binding(binding, BindingDeclarations::default())
        .context(AddBindingSnafu)?;
    // these three end with the endpoint, which lives as long as the program
    spawn_local(async move {
        let _ = driver.await;
        eprintln!("server: the binding stopped");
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
        RetryPolicy::new(common.test_case == TestCase::Retry),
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
                eprintln!("server: the task of a connection failed: {error}");
            }
        }
        let input = match attempt {
            Ok(input) => input,
            Err(error) => {
                eprintln!(
                    "server: a connection is not admitted: {}",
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
async fn connection(
    number: u64,
    input: RegisteredInput<Udp, ServerTokens>,
    waiting: Waiting,
    site: Rc<Site>,
) {
    let input = match tokio::time::timeout(INITIAL_WAIT, input.initial_arrived()).await {
        Ok(Ok(input)) => input,
        Ok(Err(error)) => {
            eprintln!(
                "server: connection {number} has no Initial: {}",
                crate::report(&error)
            );
            if let InitialInputError::InvalidRetryToken { response } = error.source
                && let Err(error) = response.send().await
            {
                let error = error.extract();
                eprintln!(
                    "server: connection {number} is not refused: {}",
                    crate::report(&error)
                );
            }
            return;
        }
        Err(_) => {
            eprintln!("server: connection {number} has no Initial within {INITIAL_WAIT:?}");
            return;
        }
    };
    drop(waiting);
    let peer = input.facts().peer.extract();
    let started = match input.start::<Server>(site.config.clone()) {
        Ok(started) => started,
        Err(error) => {
            eprintln!(
                "server: connection {number} cannot start: {}",
                crate::report(&error)
            );
            return;
        }
    };
    eprintln!("server: connection {number} from {peer}");
    let shared = Arc::new(Mutex::new(started.driver));
    let handle = ConnectionHandle::new(shared.clone());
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
                "server: the handshake of connection {number} is not done within {HANDSHAKE:?}"
            ),
        }
    };
    let transport = async {
        join(SharedConnectionDriver::new(shared), handshake).await;
        match tokio::time::timeout(REASON_WAIT, handle.closed()).await {
            Ok(reason) => eprintln!("server: connection {number} closed: {reason:?}"),
            Err(_) => eprintln!("server: connection {number} ended, and does not say why"),
        }
    };
    let application = async {
        match handle.established().await {
            Ok(layer) => {
                let (http, driver) = http3::start(LayerAdapter::new(layer), Role::Server);
                let (end, ()) = join(driver, requests(number, http, &site)).await;
                eprintln!(
                    "server: HTTP/3 of connection {number} ended: {}",
                    http3::describe(&end)
                );
            }
            Err(error) => eprintln!(
                "server: connection {number} is not established: {}",
                crate::report(&error)
            ),
        }
    };
    join(transport, application).await;
}

/// Answers the requests of connection `number`, each in a task of its own,
/// until the connection ends. Its limit of streams bounds the tasks.
async fn requests(number: u64, http: http3::Connection<Layer>, site: &Rc<Site>) {
    let mut answers = JoinSet::new();
    // the end of the connection is what its driver gives
    while let Ok(stream) = http.accept_request().await {
        while let Some(ended) = answers.try_join_next() {
            answered(number, ended);
        }
        let site = Rc::clone(site);
        answers.spawn_local(async move {
            let id = stream.send.id().get();
            if let Err(error) = request::answer(stream, &site.www).await {
                eprintln!(
                    "server: the request on stream {id} of connection {number} failed: {}",
                    crate::report(&error)
                );
            }
        });
    }
    while let Some(ended) = answers.join_next().await {
        answered(number, ended);
    }
}

fn answered(number: u64, ended: Result<(), tokio::task::JoinError>) {
    if let Err(error) = ended {
        eprintln!("server: the task of a request of connection {number} failed: {error}");
    }
}
