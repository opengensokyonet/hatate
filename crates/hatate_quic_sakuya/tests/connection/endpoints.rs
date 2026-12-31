//! A client and a server connection of sakuya, established over a network
//! that the test chooses, with the DATAGRAM and `reset_stream_at` extensions.
//!
//! The endpoints take links of both kinds the tests use, a network in memory
//! and UDP sockets, so that there is one composition for each side, with the
//! streams and datagram queues of [`owned`] or [`locked`].
use std::{
    future::{Future, pending},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU64,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use hatate_wire::error_code::ErrorCode;
use kasen_handshake::{client::ServerTarget, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_crypto::Random as _;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    connection_driver::Connection,
    prelude::*,
    shared::{ConnectionState, SharedState},
    v1::{
        self,
        aead_usage::KeyUpdateThreshold,
        application_handles::{
            connection::ConnectionHandle, established_layer::EstablishedLayerHandle,
        },
        handshake::HandshakeConnection,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_datagram::{self as datagram, DatagramConnectionArgs};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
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
use sakuya_stream_v1::connection::CloseReason;
use sakuya_sync_std::endpoint::LockingEndpointSynchronization;
use sakuya_test_support::{
    driving::{self, DirectFunction, SharedFunction, SharedStart, TestHandshake},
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
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
            InitialMaxStreamsUni, MaxIdleTimeout,
        },
    },
};
use snafu::Snafu;
use tokio::{
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet, spawn_local},
};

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

/// The stateless reset token of `id`: a test that saw the connection ID on the
/// network can make a stateless reset.
pub fn stateless_reset_token(id: [u8; 8]) -> StatelessResetToken {
    let mut token = [0; 16];
    token[..8].copy_from_slice(&id);
    token[8..].copy_from_slice(&id);
    StatelessResetToken::new(token)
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
        (
            NonEmptyCid::try_from(&id[..]).unwrap(),
            stateless_reset_token(id),
        )
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

/// The reason phrase of each close of an application.
pub const CLOSE_PHRASE: &str = "closed by the test";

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

    fn reason_phrase(&self) -> Bytes {
        Bytes::from_static(CLOSE_PHRASE.as_bytes())
    }
}

/// A handshake that is given up when `give_up` says so, however far it got.
struct GivenUp<H> {
    handshake: H,
    give_up: oneshot::Receiver<()>,
}

impl<C: HandshakeConnection, H: TestHandshake<C>> TestHandshake<C> for GivenUp<H> {
    fn run_direct(self, _: HandshakeIo<C>) -> DirectFunction<C> {
        unimplemented!("the tests share their connections")
    }

    fn run_shared<S: SharedState + Clone + ConnectionState<Composition = C> + 'static>(
        self,
        io: SharedHandshakeIo<S>,
    ) -> SharedFunction {
        let handshake = self.handshake.run_shared(io);
        let give_up = self.give_up;
        Box::pin(async move {
            let given_up = async {
                if give_up.await.is_err() {
                    pending::<()>().await;
                }
            };
            tokio::select! {
                () = handshake => {}
                () = given_up => {}
            }
        })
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

/// What one side of a connection lets its peer send, and when it updates its
/// keys.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Whether this side accepts RESET_STREAM_AT.
    pub reset_stream_at: bool,
    /// The bytes on all streams together before the first MAX_DATA.
    pub data: u32,
    /// The bytes on each stream before its first MAX_STREAM_DATA.
    pub stream_data: u32,
    /// The bidirectional streams open at once.
    pub bidirectional: u32,
    /// The unidirectional streams open at once.
    pub unidirectional: u32,
    /// The connection IDs of the peer that the side keeps.
    pub connection_ids: u32,
    /// After how many packets with one generation of 1-RTT keys the side
    /// updates them; `None` leaves it to the limit of the cipher.
    pub key_update_after: Option<NonZeroU64>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            reset_stream_at: true,
            data: 1 << 20,
            stream_data: 1 << 18,
            bidirectional: 8,
            unidirectional: 16,
            connection_ids: 2,
            key_update_after: None,
        }
    }
}

/// What a server offers on a connection.
#[derive(Clone, Copy)]
pub struct Service {
    /// What it lets the client send.
    pub limits: Limits,
    /// What it announces as `max_datagram_frame_size`.
    pub max_datagram_frame_size: Option<VarInt>,
    /// What its TLS handshake selects for `example.com`: a session resumes
    /// only with the target it began with.
    pub target: &'static str,
}

impl Default for Service {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            max_datagram_frame_size: Some(VarInt::from(
                datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE,
            )),
            target: "web",
        }
    }
}

/// The addresses on the networks in memory.
pub const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443);
pub const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 50_000);

/// A network in memory whose datagrams take 10 ms each way.
pub fn memory_network() -> MemoryNetwork<TokioClock> {
    MemoryNetwork::new(
        TokioClock,
        1,
        SERVER,
        Impairments::both(DirectionImpairments {
            delay: Duration::from_millis(10),
            ..Default::default()
        }),
    )
}

/// Connections whose streams and datagram queues belong to the connection.
pub mod owned {
    use super::*;

    pub struct Choices;
    sakuya_connection_defaults::host_choices!(impl for Choices {
        common {
            type ApplicationError = Http3Close;
            type Streams = v1::streams::owned::OwnedStreamSetFamily;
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
