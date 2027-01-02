use super::{LogLayer, Result, at, certificate::Identity, http, self_test, self_test::Dialect};
use kasen_handshake::{
    cipher_suite::CipherSuite,
    clock::Clock,
    message::new_session_ticket::TicketLifetime,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{ServerHandshakeConfiguration, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
};
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::EcdsaSigningKey;
use sakuya_endpoint_v1::incoming::registered::RegisteredInput;
use sakuya_udp_tokio::{UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLinkDriver};
use std::{hash::RandomState, rc::Rc};
use tokio::{sync::watch, task::JoinSet, time::timeout};

use std::{
    net::SocketAddr,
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
    network::{MemoryLink, MemoryNetwork},
    tls::{self, KasenClientConfiguration},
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

pub struct Host;

impl EndpointChoices for Host {
    type Links = Sum![MemoryLink<TokioClock>, UdpLink<TokioClock>];
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = DeduplicatingConnectionIdGenerator<RandomConnectionIds>;
    type Recognizer = ConnectionIdLengths;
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
        (
            NonEmptyCid::try_from(&id[..]).unwrap(),
            StatelessResetToken::new(AwsLcBackend.random().expect("OS random source")),
        )
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

pub const CLOSE_PHRASE: &str = "hatate browser interop";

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

pub struct Choices;
sakuya_connection_defaults::host_choices!(impl for Choices {
    common {
        type ApplicationError = Http3Close;
        type Streams = v1::streams::owned::OwnedStreamSetFamily;
    }
});
sakuya_test_support::handshake_types!(Choices, server ServerTls, client KasenClientConfiguration);

type ServerChoices = ServerConnectionChoices<Host, Choices, AeadNewTokenIssuer<AwsLcBackend>>;
type ClientChoices = ClientConnectionChoices<Host, Choices, ClientTokens, ContinueOnRetry>;
type Parts = List![v1::Part, datagram::Part, reset_stream_at::Part];
type EndpointParts = List![
    v1::Part,
    PassThroughPart<datagram::Part>,
    PassThroughPart<reset_stream_at::Part>
];

pub struct ServerComposition;
pub struct ClientComposition;
sakuya_connection::composition!(impl Send for ServerComposition: server ServerChoices, [v1::Part, datagram::Part, reset_stream_at::Part]);
sakuya_connection::composition!(impl Send for ClientComposition: client ClientChoices, [v1::Part, datagram::Part, reset_stream_at::Part]);

type ServerTokens = AeadAddressTokens<AwsLcBackend>;
type ClientTokens = BoundedAddressTokenStore<ServerTarget, LockingEndpointSynchronization>;
type Server = AcceptingServer<ServerComposition, EndpointParts, ServerTokens>;
type Client = ConnectingClient<ClientComposition, EndpointParts, ClientTokens, ContinueOnRetry>;

// The handshake-only probe omits the reliable reset parameter.
macro_rules! part_configs {
    ($choices:ty, $reset:expr) => {{
        let mut parameters = TransportParameters::<Vec<u8>>::new();
        parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
        parameters.set(InitialMaxData::new(VarInt::from_u32(1 << 20)));
        let stream = VarInt::from_u32(1 << 18);
        parameters.set(InitialMaxStreamDataBidiLocal::new(stream));
        parameters.set(InitialMaxStreamDataBidiRemote::new(stream));
        parameters.set(InitialMaxStreamDataUni::new(stream));
        let connection_ids = VarInt::from_u32(2);
        parameters.set(ActiveConnectionIdLimit::new(connection_ids).unwrap());
        let streams = |count: u32| StreamCount::new(count.into()).unwrap();
        parameters.set(InitialMaxStreamsBidi::new(streams(8)));
        parameters.set(InitialMaxStreamsUni::new(streams(16)));
        list![
            sakuya_endpoint_v1::v1::ConnectionConfig::<$choices, Parts> {
                transport_parameters: parameters.known,
                ..Default::default()
            },
            DatagramConnectionArgs {
                transport_parameters: list![Some(sakuya_wire_datagram::MaxDatagramFrameSize::new(
                    DATAGRAM
                ))],
                queues: Default::default(),
                resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            },
            ResetStreamAtConnectionArgs {
                transport_parameters: list![
                    $reset.then_some(sakuya_wire_reset_stream_at::ResetStreamAt)
                ],
                resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            }
        ]
    }};
}

type Shared<C> = Arc<Mutex<Connection<C>>>;

/// The handle of the established layer of a connection.
pub type Established<C> = EstablishedLayerHandle<Shared<C>>;

type Tickets = ZeroRttOnceTicketTable<
    &'static str,
    AwsLcBackend,
    SystemClock,
    tls::TlsSynchronization,
    RandomState,
>;
type ServerTls = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    Tickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<EcdsaSigningKey>,
    SystemClock,
    (),
    (),
    (),
>;

fn server_tls(identity: &Identity) -> Result<ServerTls> {
    let mut targets = SniTargets::new();
    // IP literals do not send SNI.
    targets.set_fallback("localhost", vec![tls::h3()]);
    Ok(ServerHandshakeConfiguration {
        backend: AwsLcBackend,
        choice: PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            GroupPreference::KeyShareFirst,
        ),
        tickets: Tickets::new(
            AwsLcBackend,
            SystemClock,
            0,
            TicketLifetime::new(60)?,
            false,
            0,
        ),
        layers: PassThroughLayers,
        targets,
        identity: identity.certified()?,
        clock: SystemClock,
        key_log: (),
        ticket_issue_failures: (),
        protocol_configuration: (),
        settings: ServerHandshakeSettings::default(),
    })
}

fn udp(addr: SocketAddr, config: UdpBindingConfig) -> Result<UdpBinding<TokioClock>> {
    Ok(UdpLinkDriver::new(TokioClock)?
        .bind(&UdpBindingRequest::address(addr.ip(), addr.port()), config)?)
}

const DATAGRAM: VarInt = VarInt::from_u32(datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE as u32);

pub async fn run(options: super::Options, identity: Identity) -> Result<()> {
    let quotas = ServerQuotas::default();
    let queues = queued::<Host>(quotas.version_negotiation_queue_capacity);
    let endpoint = Endpoint::new(endpoint_config(), RoutingConfig::default(), queues.receiver)?;
    let tokens = ServerTokens::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend)?,
        AddressTokenLifetimes::default(),
        Default::default(),
    )?;
    let InitialService {
        server: mut initials,
        replies,
    } = initial_server(
        queues.initials,
        Admission::new(tokens, quotas.used_new_tokens_capacity),
        LoadStatelessRetryPolicy::new(CapacityFraction::new(1, 2.try_into()?)?),
        quotas.retry_send_set_capacity,
    );
    let memory = (options.mode == super::Mode::Memory)
        .then(|| MemoryNetwork::new(TokioClock, 1, options.quic, Default::default()));
    let mut background = JoinSet::new();
    let address = if let Some(network) = &memory {
        let (_, binding) = endpoint
            .add_accepting_binding(network.bind(options.quic), BindingDeclarations::default())?;
        background.spawn_local(async move {
            super::diagnostic::binding_end("server", binding.await);
        });
        options.quic
    } else {
        let socket = udp(options.quic, UdpBindingConfig::server())?;
        let addr = socket.local_address();
        let (_, binding) =
            endpoint.add_accepting_binding(socket, BindingDeclarations::default())?;
        background.spawn_local(async move {
            super::diagnostic::binding_end("server", binding.await);
        });
        addr
    };
    background.spawn_local(async move {
        let _ = replies.run().await;
    });
    let identity = Rc::new(identity);
    let listener = if options.mode == super::Mode::Serve {
        Some(std::net::TcpListener::bind(options.http)?)
    } else {
        None
    };
    let port = match &listener {
        Some(l) => l.local_addr()?.port(),
        None => options.http.port(),
    };
    let (shutdown, stop) = watch::channel(false);
    let mut connections = JoinSet::<Result<()>>::new();
    let mut jobs = std::pin::pin!(async {
        if let Some(listener) = listener {
            super::console(listener, address, &identity)
                .await
                .map_err(at(LogLayer::App))
        } else {
            for dialect in [
                Dialect::Draft17,
                Dialect::Browser,
                Dialect::BrowserWithoutReset,
            ] {
                timeout(
                    Duration::from_secs(20),
                    client(memory.as_ref(), address, &identity, dialect),
                )
                .await??;
            }
            Ok(())
        }
    });
    let result = loop {
        let count = connections.len();
        let load = || ServerLoad {
            waiting: count,
            capacity: quotas.incoming_queue_capacity,
        };
        tokio::select! {
            result = &mut jobs => break result,
            Some(end) = background.join_next() => {
                end?;
                break Err("endpoint worker stopped".into());
            }
            Some(end) = connections.join_next() => super::report("quic", LogLayer::Transport, end),
            // Apply backpressure at 32 active connections. The endpoint owns
            // the bounded Initial queue, including its Retry policy.
            next = initials.next(load), if count < 32 => {
                let attempt = match next {
                    Some(Ok(attempt)) => attempt,
                    Some(Err(error)) => {
                        eprintln!("[initial] layer=transport error={error:?}");
                        continue;
                    }
                    None => break Err("endpoint ended".into()),
                };
                connections.spawn_local(serve(attempt, identity.clone(), stop.clone(), port));
            }
        }
    };
    shutdown.send_replace(true);
    let _ = timeout(Duration::from_secs(2), async {
        while let Some(end) = connections.join_next().await {
            super::report("quic", LogLayer::Transport, end);
        }
    })
    .await;
    endpoint.close();
    connections.shutdown().await;
    background.shutdown().await;
    result
}

async fn serve(
    attempt: RegisteredInput<Host, ServerTokens>,
    identity: Rc<Identity>,
    stop: watch::Receiver<bool>,
    port: u16,
) -> Result<()> {
    println!("[quic] initial link={:?}", attempt.first_link_id());
    let input = timeout(Duration::from_secs(10), attempt.initial_arrived()).await??;
    let config = ServerConnectionConfig::<ServerChoices, EndpointParts>::new(
        ServerCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 4096,
        },
        thresholds(),
        part_configs!(ServerChoices, true),
    )?;
    let SharedStart { connection, driver } = driving::share(
        input.start::<Server>(config)?,
        server_tls(&identity).map_err(at(LogLayer::Tls))?,
        |d| Arc::new(Mutex::new(d)),
    );
    let connection = ConnectionHandle::new(connection).unwrap();
    let serve = async {
        let layer = timeout(Duration::from_secs(10), connection.established())
            .await?
            .map_err(|error| at(LogLayer::quic_end(error.reason()))(error))?;
        println!("[tls] established alpn=h3");
        http::serve(layer, stop, port)
            .await
            .map_err(at(LogLayer::H3))
    };
    tokio::pin!(driver);
    tokio::select! {
        result = serve => {
            // Give QUIC time to transmit the close before releasing the driver.
            let _ = timeout(Duration::from_millis(500), driver).await;
            result
        }
        _ = &mut driver => {
            let reason = connection.closed().await;
            println!("[quic] {} end={reason:?}", LogLayer::quic_end(&reason));
            Ok(())
        }
    }
}

async fn client(
    memory: Option<&MemoryNetwork<TokioClock>>,
    addr: SocketAddr,
    identity: &Identity,
    dialect: Dialect,
) -> Result<()> {
    let queues = queued::<Host>(ServerQuotas::default().version_negotiation_queue_capacity);
    let endpoint = Endpoint::new(endpoint_config(), RoutingConfig::default(), queues.receiver)?;
    let mut background = JoinSet::new();
    let outgoing = if let Some(network) = memory {
        let (binding, driver) = endpoint.add_connect_only_binding(
            network.bind(SocketAddr::new(
                addr.ip(),
                match dialect {
                    Dialect::Draft17 => 50000,
                    Dialect::Browser => 50001,
                    Dialect::BrowserWithoutReset => 50002,
                },
            )),
            BindingDeclarations::default(),
        )?;
        background.spawn_local(async move {
            super::diagnostic::binding_end("client", driver.await);
        });
        binding.connect_link(addr).await?
    } else {
        let (binding, driver) = endpoint.add_connect_only_binding(
            udp(SocketAddr::new(addr.ip(), 0), UdpBindingConfig::client())?,
            BindingDeclarations::default(),
        )?;
        background.spawn_local(async move {
            super::diagnostic::binding_end("client", driver.await);
        });
        binding.connect_link(addr).await?
    };
    let config = ClientConfig::new(
        ClientCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 64 * 1024 + 4,
            one_rtt: 16 * 1024 + 4,
        },
        thresholds(),
        part_configs!(ClientChoices, (dialect != Dialect::BrowserWithoutReset)),
        ClientTokens::new(),
        ContinueOnRetry,
    )?;
    let clock = tls::tls_clock();
    clock.set(SystemClock.now());
    let mut tls = tls::client_configuration(&clock, 1);
    tls.verifier
        .anchors()
        .replace([identity.cert.as_ref()])
        .map_err(at(LogLayer::Tls))?;
    tls.target = ServerTarget::from_host_name("localhost").map_err(at(LogLayer::Tls))?;
    let start = outgoing
        .configure::<Client>(config, tls.target.clone())
        .start()?;
    let SharedStart { connection, driver } =
        driving::share(start, tls, |d| Arc::new(Mutex::new(d)));
    let connection = ConnectionHandle::new(connection).unwrap();
    tokio::select! {
        result = async {
            let layer = connection.established().await.map_err(|error| at(LogLayer::quic_end(error.reason()))(error))?;
            self_test::check(layer, addr, dialect).await.map_err(at(LogLayer::H3))
        } => result,
        _ = driver => {
            let reason = connection.closed().await;
            Err(at(LogLayer::quic_end(&reason))(format!("client ended: {reason:?}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_stream_v1::connection::CloseReason;
    use v1::close::LocalCloseCause;

    #[test]
    fn connection_close_distinguishes_tls_transport_and_http() {
        use kasen_handshake::handshake::{HandshakeError, ProtocolViolationError};
        type Reason = CloseReason<LocalCloseCause<(), HandshakeError<!, !>, Http3Close, ()>>;
        assert_eq!(
            LogLayer::quic_end(&Reason::IdleTimeout),
            LogLayer::Transport
        );
        assert_eq!(
            LogLayer::quic_end(&Reason::Local(Arc::new(
                LocalCloseCause::HandshakeAbandoned
            ))),
            LogLayer::Tls
        );
        let violation = HandshakeError::ProtocolViolation {
            source: ProtocolViolationError::PostHandshakeCertificateRequest,
        };
        assert_eq!(
            LogLayer::quic_end(&Reason::Local(Arc::new(LocalCloseCause::Handshake(
                violation
            )))),
            LogLayer::Transport
        );
        assert_eq!(
            LogLayer::quic_end(&Reason::Local(Arc::new(LocalCloseCause::Application(
                ErrorCode::H3_NO_ERROR.into()
            )))),
            LogLayer::H3
        );
    }
}
