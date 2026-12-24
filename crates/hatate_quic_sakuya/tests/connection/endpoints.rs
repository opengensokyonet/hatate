//! A client and a server connection of sakuya, established over a network
//! that the test chooses, with the DATAGRAM and `reset_stream_at` extensions.
//!
//! The endpoints take links of both kinds the tests use, a network in memory
//! and UDP sockets, so that there is one composition for each side, with the
//! streams and datagram queues of [`owned`] or [`locked`].
use std::{
    future::Future,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use hatate_wire::error_code::ErrorCode;
use kasen_handshake::{client::ServerTarget, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_crypto::Random as _;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    prelude::*,
    v1::{
        self,
        application_handles::{
            connection::ConnectionHandle, established_layer::EstablishedLayerHandle,
        },
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_datagram::{self as datagram, DatagramConnectionArgs};
use sakuya_connection_reset_stream_at::{self as reset_stream_at, ResetStreamAtConnectionArgs};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer,
    },
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig,
        ServerConnectionConfig, ServerCryptoReceiveCapacities,
    },
    endpoint::Endpoint,
    issuer::generator::{ConnectionIdLimits, DeduplicatingConnectionIdGenerator},
    outgoing::OutgoingLink,
    part::PassThroughPart,
    quota::ServerQuotas,
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, ServerConnectionChoices},
    unmatched::{
        RoutingConfig,
        admission::{Admission, ServerLoad},
        queue::queued,
        serving::{InitialService, initial_server},
    },
};
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_sync_std::endpoint::LockingEndpointSynchronization;
use sakuya_test_support::{
    driving::{self, SharedStart},
    network::{DirectionImpairments, Impairments, MemoryLink, MemoryNetwork},
    tls::{
        self, ClientTickets, KasenClientConfiguration, KasenServerConfiguration, ServerTickets,
        TlsClock,
    },
};
use sakuya_udp_tokio::UdpLink;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, Sum, list};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
            InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni, MaxIdleTimeout,
        },
    },
};
use snafu::Snafu;
use tokio::{sync::mpsc, task::spawn_local};

/// The endpoints of the tests.
pub struct Host;

impl EndpointChoices for Host {
    type Links = Sum![MemoryLink<TokioClock>, UdpLink<TokioClock>];
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = DeduplicatingConnectionIdGenerator<RandomConnectionIds>;
    type Recognizer = ConnectionIdLengths;
    /// Locks of `std`: the layers go to other threads.
    type Synchronization = LockingEndpointSynchronization;
}

/// Connection IDs of eight random bytes.
#[derive(Clone)]
pub struct RandomConnectionIds;

impl ConnectionIdGenerator for RandomConnectionIds {
    type Config = Self;

    fn new(_: &Self) -> Self {
        Self
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        let id: [u8; 8] = AwsLcBackend.random().unwrap();
        let token: [u8; 16] = AwsLcBackend.random().unwrap();
        (
            NonEmptyCid::try_from(&id[..]).unwrap(),
            StatelessResetToken::new(token),
        )
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

/// What HTTP/3 closes the connection for.
#[derive(Debug, PartialEq, Eq, Snafu)]
#[snafu(display("HTTP/3 closed the connection with {code}"))]
pub struct Http3Close {
    pub code: ErrorCode,
}

impl From<ErrorCode> for Http3Close {
    fn from(code: ErrorCode) -> Self {
        Self { code }
    }
}

impl v1::close::ApplicationClose for Http3Close {
    fn code(&self) -> ApplicationErrorCode {
        ApplicationErrorCode::new(self.code.value())
    }
}

fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).unwrap()
}

fn endpoint_config() -> EndpointConfig<Host> {
    EndpointConfig {
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: DeduplicatingConnectionIdGenerator::new(
            RandomConnectionIds,
            ConnectionIdLimits {
                total: 1024.try_into().unwrap(),
                attempts: 3.try_into().unwrap(),
            },
        ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    }
}

/// How long a step may take.
const DEADLINE: Duration = Duration::from_secs(60);

pub async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} within {DEADLINE:?}"))
}

/// What the TLS handshakes of a test share: a connection resumes the session of
/// an earlier one with the same clock and tickets.
pub struct Sessions {
    clock: TlsClock,
    client: ClientTickets,
    server: ServerTickets,
}

impl Sessions {
    /// Without a session to resume.
    pub fn new() -> Self {
        let clock = tls::tls_clock();
        Self {
            client: tls::client_tickets(&clock),
            server: tls::server_tickets(&clock),
            clock,
        }
    }
}

/// What a server offers on a connection.
#[derive(Clone, Copy)]
pub struct Service {
    /// What it announces as `max_datagram_frame_size`.
    pub max_datagram_frame_size: VarInt,
    /// What its TLS handshake selects for `example.com`: a session resumes
    /// only with the target it began with.
    pub target: &'static str,
}

impl Default for Service {
    fn default() -> Self {
        Self {
            max_datagram_frame_size: VarInt::from(datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE),
            target: "web",
        }
    }
}

/// Connections whose streams and datagram queues belong to the connection, as by
/// default.
pub mod owned {
    use super::*;

    pub struct Choices;
    sakuya_connection_defaults::host_choices!(impl for Choices {
        common {
            type ApplicationError = Http3Close;
        }
    });
    include!("endpoints/composed.rs");
}

/// Connections whose streams and datagram queues have locks of their own.
pub mod locked {
    use super::*;

    pub struct Choices;
    sakuya_connection_defaults::host_choices!(impl for Choices {
        common {
            type ApplicationError = Http3Close;
            type Streams = v1::streams::locked::LockedStreamSetFamily;
        }
        datagram {
            type DatagramQueues = datagram::locked::LockedDatagramQueuesFamily;
        }
    });
    include!("endpoints/composed.rs");
}
