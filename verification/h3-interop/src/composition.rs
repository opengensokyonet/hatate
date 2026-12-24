//! The composition of sakuya below HTTP/3: UDP on tokio, QUIC version 1 with
//! the components sakuya has, the handshake configurations with the runner's
//! certificate, and the key log.
//!
//! It is that of `sakuya_interop`, with the ALPN of HTTP/3 and the limits HTTP/3
//! needs. It has the DATAGRAM and the `reset_stream_at` extension, which
//! WebTransport needs; a program announces them or not ([`Announce`]).

use core::{
    num::{NonZeroU32, NonZeroUsize},
    time::Duration,
};
use std::{
    hash::RandomState,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

use bytes::Bytes;
use hatate_wire::error_code::ErrorCode;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        handshake::{
            ClientHandshakeConfiguration, ClientHandshakeSettings, SharedClientAlertError,
        },
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::{ClientTicketStore, StoredTicket, TakeOnceTicketMap},
    },
    clock::SystemClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    key_log::{KeyLog, KeyLogLabel},
    message::{HelloRandom, new_session_ticket::TicketLifetime},
    resumption::ResumptionScope,
    schedule::Exporter,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{
            ServerHandshakeConfiguration, ServerHandshakeSettings, SharedServerAlertError,
        },
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
};
use nitori_clock_tokio::TokioClock;
use nitori_crypto::{NamedGroup, Random as _, SignatureScheme, SigningKey};
use nitori_crypto_aws_lc::{AwsLcBackend, EcdsaSigningKey};
use nitori_hetero::{
    list::{List, list},
    sum::Sum,
};
use rustls_pki_types::{PrivateKeyDer, pem::PemObject as _};
use sakuya_connection::v1;
use sakuya_connection::v1::retry::ContinueOnRetry;
use sakuya_connection_datagram::{
    self as datagram, DatagramConnectionArgs, DatagramQueueBounds, owned::OwnedDatagramQueuesConfig,
};
use sakuya_connection_reset_stream_at::{self as reset_stream_at, ResetStreamAtConnectionArgs};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer,
    },
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::{
        ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    part::PassThroughPart,
    retry::{
        CapacityFraction, LoadStatelessRetryPolicy, StatelessRetryDecision, StatelessRetryInput,
        StatelessRetryPolicy,
    },
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, ServerConnectionChoices},
};
use sakuya_qlog_v1::{QlogConfig, QlogWriter};
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_sync_std::endpoint::LockingEndpointSynchronization;
use sakuya_udp_tokio::{
    BindError, IpVersions, ReadInterfacesError, UdpBinding, UdpBindingConfig, UdpBindingRequest,
    UdpLink, UdpLinkDriver,
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
            InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni, MaxIdleTimeout,
        },
    },
};
use snafu::{ResultExt as _, Snafu};
use tokio::sync::watch;

use crate::{key_log::KeyLogFile, verify::LeafKeyVerifier};

// ---- the endpoint's choices ----

/// The endpoints of the programs: UDP on tokio.
pub(crate) struct Udp;

/// The family of `std` locks, for the endpoint and the stores of TLS: the
/// futures of the connections can go to other threads.
pub(crate) type Synchronization = LockingEndpointSynchronization;

impl EndpointChoices for Udp {
    type Links = Sum![UdpLink<TokioClock>];
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator<
        RandomConnectionIds,
    >;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = Synchronization;
}

/// The length of the connection IDs this side issues.
const CID_LENGTH: u8 = 8;

/// Connection IDs and stateless reset tokens drawn at random.
#[derive(Clone)]
pub(crate) struct RandomConnectionIds;

impl ConnectionIdGenerator for RandomConnectionIds {
    type Config = Self;

    fn new(_: &Self) -> Self {
        Self
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        // invariant: the operating system's generator does not fail on
        // Linux once the system is up
        let bytes: [u8; CID_LENGTH as usize] = AwsLcBackend.random().expect("random bytes");
        let token: [u8; 16] = AwsLcBackend.random().expect("random bytes");
        (
            NonEmptyCid::try_from(&bytes[..]).expect("eight bytes"),
            StatelessResetToken::new(token),
        )
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

// ---- the connections' choices ----

/// What HTTP/3 closes a connection for.
#[derive(Debug, PartialEq, Eq, Snafu)]
#[snafu(display("HTTP/3 closed the connection with {code}"))]
pub(crate) struct Http3Close {
    code: ErrorCode,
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

/// What the programs choose of version 1: their application error, qlog
/// for the connections' events, written where `QLOGDIR` says, and the
/// default of everything else. The endpoint fixes the rest
/// ([`ServerChoices`], [`ClientChoices`]).
pub(crate) struct InteropChoices;

sakuya_connection_defaults::host_choices!(impl for InteropChoices {
    common {
        type ApplicationError = Http3Close;
        type Events<L> = QlogWriter<QlogWriterParts, TokioClock>;
    }
});

impl v1::common_choices::ServerHandshakeTypes for InteropChoices {
    type Exporter = Exporter<AwsLcBackend>;
    type AlertError =
        SharedServerAlertError<PassThroughLayers, SniTargets<Files>, CertifiedKey<SharedKey>>;
    type Target = Files;
}

impl v1::common_choices::ClientHandshakeTypes for InteropChoices {
    type Exporter = Exporter<AwsLcBackend>;
    type AlertError = SharedClientAlertError<LeafKeyVerifier>;
}

/// The choices of the server's connections.
pub(crate) type ServerChoices =
    ServerConnectionChoices<Udp, InteropChoices, AeadNewTokenIssuer<AwsLcBackend>>;
/// The choices of the client's connections.
pub(crate) type ClientChoices =
    ClientConnectionChoices<Udp, InteropChoices, ClientTokens, ContinueOnRetry>;

/// The parts of the connections: version 1 and the extensions of WebTransport.
pub(crate) type Parts = List![v1::Part, datagram::Part, reset_stream_at::Part];
/// The parts of qlog's writer.
type QlogWriterParts = List![
    v1::Part,
    sakuya_qlog_datagram::Part,
    sakuya_qlog_reset_stream_at::Part
];
/// The parts of the endpoint.
pub(crate) type EndpointParts = List![
    v1::Part,
    PassThroughPart<datagram::Part>,
    PassThroughPart<reset_stream_at::Part>
];
pub(crate) struct ServerComposition;
pub(crate) struct ClientComposition;

sakuya_connection::composition!(impl Send for ServerComposition: server ServerChoices, [v1::Part, datagram::Part, reset_stream_at::Part]);
sakuya_connection::composition!(impl Send for ClientComposition: client ClientChoices, [v1::Part, datagram::Part, reset_stream_at::Part]);

pub(crate) type Server = AcceptingServer<ServerComposition, EndpointParts, ServerTokens>;
pub(crate) type ServerTokens = AeadAddressTokens<AwsLcBackend>;
/// Where the client keeps the address validation tokens servers give it.
pub(crate) type ClientTokens = BoundedAddressTokenStore<ServerTarget, Synchronization>;
pub(crate) type Client =
    ConnectingClient<ClientComposition, EndpointParts, ClientTokens, ContinueOnRetry>;
/// The configuration of the server's connections.
pub(crate) type ServerConfig = ServerConnectionConfig<ServerChoices, EndpointParts>;
/// The configuration of the client's connections.
pub(crate) type ClientConnectionConfig =
    ClientConfig<ClientChoices, EndpointParts, ClientTokens, ContinueOnRetry>;

/// The stateless Retry policy of the server: always for the `retry` test
/// case, otherwise under load.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RetryPolicy {
    always: bool,
    load: LoadStatelessRetryPolicy,
}

impl RetryPolicy {
    pub(crate) fn new(always: bool) -> Self {
        let half = CapacityFraction::new(1, NonZeroU32::new(2).expect("two")).expect("a half");
        Self {
            always,
            load: LoadStatelessRetryPolicy::new(half),
        }
    }
}

impl<Peer> StatelessRetryPolicy<Peer> for RetryPolicy {
    fn decide(&self, input: &StatelessRetryInput<'_, Peer>) -> StatelessRetryDecision {
        if self.always {
            StatelessRetryDecision::SendRetry
        } else {
            self.load.decide(input)
        }
    }
}

// ---- the key log ----

/// The key log of the programs: the file `SSLKEYLOGFILE` names, or none.
#[derive(Clone, Debug, Default)]
pub(crate) struct OptionalKeyLog(Option<Arc<KeyLogFile>>);

impl OptionalKeyLog {
    /// The key log appending to `path`, or none without a path.
    pub(crate) fn open(path: Option<&Path>) -> std::io::Result<Self> {
        path.map(KeyLogFile::append_to)
            .transpose()
            .map(|file| Self(file.map(Arc::new)))
    }
}

impl KeyLog for OptionalKeyLog {
    fn log(&self, label: KeyLogLabel, client_random: &HelloRandom, secret: &[u8]) {
        if let Some(file) = &self.0 {
            file.log(label, client_random, secret);
        }
    }
}

// ---- the handshakes ----

/// The signing key of the server's certificate, shared by the handshakes of
/// its connections.
#[derive(Clone, Debug)]
pub(crate) struct SharedKey(Arc<EcdsaSigningKey>);

impl SigningKey for SharedKey {
    type Error = <EcdsaSigningKey as SigningKey>::Error;
    type Signing<'a> = <EcdsaSigningKey as SigningKey>::Signing<'a>;

    fn schemes(&self) -> &[SignatureScheme] {
        self.0.schemes()
    }

    fn sign<'a>(&'a self, scheme: SignatureScheme, message: &'a [u8]) -> Self::Signing<'a> {
        self.0.sign(scheme, message)
    }
}

/// The one target of the server: every name gets its files.
///
/// A type of its own rather than a `&'static str`: with a borrowed target,
/// the compiler does not see that the task running the handshake is `Send`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Files;

/// The server's session tickets, in memory; every connection's handshake
/// holds a clone, and clones share the table.
type ServerTickets =
    ZeroRttOnceTicketTable<Files, AwsLcBackend, SystemClock, Synchronization, RandomState>;

pub(crate) type ServerConfiguration = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<Files>,
    CertifiedKey<SharedKey>,
    NoCertificateRequest,
    SystemClock,
    OptionalKeyLog,
    (),
    (),
>;

pub(crate) type ClientConfiguration = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<Synchronization, RandomState>,
    Arc<WatchedTicketStore>,
    LeafKeyVerifier,
    NoClientCertificate,
    SystemClock,
    OptionalKeyLog,
    (),
>;

/// The protocol name of HTTP/3 (RFC 9114 §3.1).
const ALPN: &[u8] = b"h3";

fn alpn() -> ProtocolName<Bytes> {
    // invariant: the name is between 1 and 255 bytes
    ProtocolName::new(Bytes::from_static(ALPN)).expect("a protocol name")
}

/// The cipher suites to offer: all three of QUIC, or ChaCha20 alone.
pub(crate) fn cipher_suites(chacha20_only: bool) -> Vec<CipherSuite> {
    if chacha20_only {
        vec![CipherSuite::TLS_CHACHA20_POLY1305_SHA256]
    } else {
        vec![
            CipherSuite::TLS_AES_128_GCM_SHA256,
            CipherSuite::TLS_AES_256_GCM_SHA384,
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        ]
    }
}

fn groups() -> Vec<NamedGroup> {
    vec![NamedGroup::X25519, NamedGroup::SECP256R1]
}

/// Makes what each server connection runs its handshake with.
#[derive(Clone)]
pub(crate) struct ServerStarts {
    chain: Vec<Bytes>,
    key: SharedKey,
    cipher_suites: Vec<CipherSuite>,
    tickets: ServerTickets,
    key_log: OptionalKeyLog,
}

/// The server's certificate cannot be loaded.
#[derive(Debug, Snafu)]
pub enum CertificateError {
    /// A file cannot be read.
    #[snafu(display("cannot read {path}"))]
    Read {
        /// The file.
        path: String,
        /// Why.
        source: std::io::Error,
    },
    /// The chain cannot be read.
    #[snafu(display("the certificate chain cannot be read"))]
    Chain {
        /// Why.
        source: kasen_handshake::server::identity::PemChainError,
    },
    /// The private key is not PEM.
    #[snafu(display("the private key is not PEM"))]
    KeyPem {
        /// Why.
        source: rustls_pki_types::pem::Error,
    },
    /// The private key is not an ECDSA key.
    #[snafu(display("the private key is not an ECDSA key"))]
    Key {
        /// Why.
        source: nitori_crypto_aws_lc::EcdsaKeyDerError,
    },
}

fn read(path: &Path) -> Result<Vec<u8>, CertificateError> {
    std::fs::read(path).context(ReadSnafu {
        path: path.display().to_string(),
    })
}

impl ServerStarts {
    /// The configurations presenting the chain in `certs/cert.pem` with the key
    /// in `certs/priv.key`, issuing session tickets that allow 0-RTT when
    /// `early_data`.
    pub(crate) fn load(
        certs: &Path,
        cipher_suites: Vec<CipherSuite>,
        early_data: bool,
        key_log: OptionalKeyLog,
    ) -> Result<Self, CertificateError> {
        let chain_pem = read(&certs.join("cert.pem"))?;
        let key_pem = read(&certs.join("priv.key"))?;
        let key = PrivateKeyDer::from_pem_slice(&key_pem).context(KeyPemSnafu)?;
        let key = EcdsaSigningKey::from_der(&key).context(KeySnafu)?;
        let chain = CertifiedKey::from_pem_chain(&chain_pem, ())
            .context(ChainSnafu)?
            .certificates()
            .to_vec();
        Ok(Self {
            chain,
            key: SharedKey(Arc::new(key)),
            cipher_suites,
            tickets: ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                SystemClock,
                2,
                // invariant: an hour is within a week
                TicketLifetime::new(3600).expect("a ticket lifetime"),
                early_data,
                1024,
            ),
            key_log,
        })
    }

    /// The configuration of one connection's handshake.
    pub(crate) fn start(&self) -> ServerConfiguration {
        // Clients send the runner's host names, or an address, or no SNI:
        // every name gets the one target.
        let mut targets = SniTargets::new();
        targets.set_fallback(Files, vec![alpn()]);
        ServerHandshakeConfiguration {
            backend: AwsLcBackend,
            choice: PreferenceTable::new(
                self.cipher_suites.clone(),
                groups(),
                GroupPreference::KeyShareFirst,
            ),
            tickets: self.tickets.clone(),
            layers: PassThroughLayers,
            targets,
            // invariant: `load` read at least one certificate
            identity: CertifiedKey::new(self.chain.clone(), self.key.clone()).expect("a chain"),
            peer: NoCertificateRequest,
            clock: SystemClock,
            key_log: self.key_log.clone(),
            ticket_issue_failures: (),
            protocol_configuration: (),
            settings: ServerHandshakeSettings::default(),
        }
    }
}

/// Makes what each client connection runs its handshake with. It takes the
/// server's key from its leaf certificate without verifying the chain
/// ([`LeafKeyVerifier`]).
#[derive(Clone)]
pub(crate) struct ClientStarts {
    verifier: LeafKeyVerifier,
    cipher_suites: Vec<CipherSuite>,
    tickets: Arc<WatchedTicketStore>,
    key_log: OptionalKeyLog,
}

impl ClientStarts {
    /// The configurations offering `cipher_suites`, and 0-RTT when a ticket
    /// allows it, with `key_log`.
    pub(crate) fn new(cipher_suites: Vec<CipherSuite>, key_log: OptionalKeyLog) -> Self {
        Self {
            verifier: LeafKeyVerifier::new(),
            cipher_suites,
            tickets: Arc::new(WatchedTicketStore::new(TakeOnceTicketMap::new(
                SystemClock,
                Duration::from_secs(86_400),
                4,
            ))),
            key_log,
        }
    }

    /// The number of tickets the handshakes have stored so far, which changes
    /// with each one a server sends.
    pub(crate) fn tickets_stored(&self) -> watch::Receiver<usize> {
        self.tickets.stored.subscribe()
    }

    /// The configuration of the handshake of one connection to `server_name`.
    pub(crate) fn start(&self, server_name: &ServerTarget) -> ClientConfiguration {
        ClientHandshakeConfiguration {
            backend: AwsLcBackend,
            // invariant: the key share group is one of the groups
            offering: PreferenceOffering::new(
                self.cipher_suites.clone(),
                groups(),
                vec![NamedGroup::X25519],
            )
            .expect("an offering"),
            tickets: Arc::clone(&self.tickets),
            verifier: self.verifier.clone(),
            identity: NoClientCertificate,
            clock: SystemClock,
            key_log: self.key_log.clone(),
            target: server_name.clone(),
            // invariant: one protocol name
            application_protocols: Some(
                ProtocolNameList::new(vec![alpn()]).expect("a protocol list"),
            ),
            protocol_configuration: (),
            settings: ClientHandshakeSettings::default(),
        }
    }
}

/// The client's tickets, in memory, counting the ones stored: a connection
/// that is to be resumed waits for a ticket before it closes.
pub(crate) struct WatchedTicketStore {
    tickets: TakeOnceTicketMap<SystemClock, Synchronization, RandomState>,
    stored: watch::Sender<usize>,
}

impl WatchedTicketStore {
    fn new(tickets: TakeOnceTicketMap<SystemClock, Synchronization, RandomState>) -> Self {
        Self {
            tickets,
            stored: watch::Sender::new(0),
        }
    }
}

impl ClientTicketStore for WatchedTicketStore {
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        self.tickets.take(target, scope)
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        self.tickets.store(target, scope, ticket);
        self.stored.send_modify(|stored| *stored += 1);
    }
}

// ---- the configurations ----

/// What a program is for, which the transport parameters of its connections
/// follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Announce {
    /// Requests: no extension.
    Http3,
    /// WebTransport: the DATAGRAM and the `reset_stream_at` extension
    /// (draft-ietf-webtrans-http3-17 §3.1).
    WebTransport,
}

impl Announce {
    /// How many bidirectional streams the peer of a client may open at once:
    /// only WebTransport has any that a server opens (RFC 9114 §6.1).
    fn client_bidirectional(self) -> u64 {
        match self {
            Self::Http3 => 0,
            Self::WebTransport => 100,
        }
    }

    /// How many unidirectional streams the peer may open at once. HTTP/3 needs
    /// three (RFC 9114 §6.2), and a peer may have more of types that hatate
    /// does not know. Those of a WebTransport session come on top.
    fn unidirectional(self) -> u64 {
        match self {
            Self::Http3 => 16,
            Self::WebTransport => 100,
        }
    }

    fn datagrams(self) -> DatagramConnectionArgs<OwnedDatagramQueuesConfig> {
        let bounds = DatagramQueueBounds {
            datagrams: DATAGRAMS,
            bytes: DATAGRAM_BYTES,
            ..Default::default()
        };
        DatagramConnectionArgs {
            transport_parameters: list![(self == Self::WebTransport).then(|| {
                sakuya_wire_datagram::MaxDatagramFrameSize::new(VarInt::from(
                    datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE,
                ))
            })],
            queues: OwnedDatagramQueuesConfig {
                receive: bounds,
                send: bounds,
            },
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
        }
    }

    fn reset_stream_at(self) -> ResetStreamAtConnectionArgs {
        ResetStreamAtConnectionArgs {
            transport_parameters: list![
                (self == Self::WebTransport).then_some(sakuya_wire_reset_stream_at::ResetStreamAt)
            ],
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
        }
    }
}

/// How many datagrams a queue holds: the runner asks for 200 files at once,
/// each in a datagram of its own.
pub(crate) const DATAGRAMS: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
/// How many bytes of datagrams a queue holds.
pub(crate) const DATAGRAM_BYTES: usize = 2 << 20;

/// The configurations of the parts of a connection of `$choices`, which
/// announces `$announce`, and whose peer may open `$bidirectional`
/// bidirectional streams at once.
///
/// The files of the runner fit the credit a stream starts with, as a peer may
/// give up on a write that waits, and larger ones need more on the way.
macro_rules! part_configs {
    ($choices:ty, $announce:expr, $bidirectional:expr, $qlog:expr) => {{
        let announce: Announce = $announce;
        let mut parameters = TransportParameters::<Vec<u8>>::new();
        parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
        parameters.set(InitialMaxData::new(VarInt::from_u32(4 << 20)));
        let stream = VarInt::from_u32(1 << 20);
        parameters.set(InitialMaxStreamDataBidiLocal::new(stream));
        parameters.set(InitialMaxStreamDataBidiRemote::new(stream));
        parameters.set(InitialMaxStreamDataUni::new(stream));
        // invariant: both are below 2^60
        parameters.set(InitialMaxStreamsBidi::new(
            StreamCount::new($bidirectional).expect("a stream count"),
        ));
        parameters.set(InitialMaxStreamsUni::new(
            StreamCount::new(announce.unidirectional()).expect("a stream count"),
        ));
        list![
            sakuya_endpoint_v1::v1::ConnectionConfig::<$choices, Parts> {
                transport_parameters: parameters.known,
                events: QlogConfig {
                    dir: $qlog,
                    clock: Some(TokioClock),
                },
                ..Default::default()
            },
            announce.datagrams(),
            announce.reset_stream_at(),
        ]
    }};
}

fn thresholds() -> LossThresholds {
    // invariant: the recommended thresholds hold for a granularity of 1 ms
    LossThresholds::recommended(Duration::from_millis(1)).expect("thresholds")
}

/// Routing and identity settings shared by both programs.
pub(crate) fn endpoint_config() -> EndpointConfig<Udp> {
    EndpointConfig {
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids:
            sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                RandomConnectionIds,
                sakuya_endpoint_v1::issuer::generator::ConnectionIdLimits {
                    total: core::num::NonZeroUsize::new(4096).unwrap(),
                    attempts: core::num::NonZeroUsize::new(3).unwrap(),
                },
            ),
        // invariant: 8 is a valid length
        recognizer: ConnectionIdLengths::new([
            ConnectionIdLength::new(CID_LENGTH.into()).expect("a length")
        ]),
    }
}

/// The tokens the server gives for the validation of addresses.
pub(crate) fn server_tokens() -> ServerTokens {
    // invariant: the system's generator gives a key, and the defaults are
    // consistent
    AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend).expect("a token key"),
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .expect("an address token component")
}

/// The configuration of the server's connections.
pub(crate) fn server_config(announce: Announce, qlog_dir: Option<PathBuf>) -> ServerConfig {
    ServerConnectionConfig::new(
        ServerCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 4096,
        },
        thresholds(),
        part_configs!(ServerChoices, announce, 100, qlog_dir),
    )
    .expect("a consistent server configuration")
}

/// The configuration of the client's connections.
pub(crate) fn client_config(
    announce: Announce,
    qlog_dir: Option<PathBuf>,
) -> ClientConnectionConfig {
    ClientConfig::new(
        ClientCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 64 * 1024 + 4,
            one_rtt: 16 * 1024 + 4,
        },
        thresholds(),
        part_configs!(
            ClientChoices,
            announce,
            announce.client_bidirectional(),
            qlog_dir
        ),
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .expect("a consistent client configuration")
}

/// A UDP binding cannot be made.
#[derive(Debug, Snafu)]
pub(crate) enum OpenBindingError {
    /// The network of this host cannot be read.
    #[snafu(transparent)]
    ReadInterfaces {
        /// Why.
        source: ReadInterfacesError,
    },
    /// The address cannot be bound.
    #[snafu(transparent)]
    Bind {
        /// Why.
        source: BindError,
    },
}

/// A UDP binding on `address`: on every address of the host for the
/// unspecified one, IPv4 too for that of IPv6.
pub(crate) fn bind(address: SocketAddr) -> Result<UdpBinding<TokioClock>, OpenBindingError> {
    let request = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            UdpBindingRequest::host(IpVersions::V4, address.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            UdpBindingRequest::host(IpVersions::Both, address.port())
        }
        ip => UdpBindingRequest::address(ip, address.port()),
    };
    let driver = UdpLinkDriver::new(TokioClock)?;
    Ok(driver.bind(&request, UdpBindingConfig::default())?)
}
