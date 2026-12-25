// The connections of one composition, included by the modules of
// `endpoints.rs` after their `Choices`.
sakuya_test_support::handshake_types!(Choices, server KasenServerConfiguration, client KasenClientConfiguration);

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

/// The configurations of the three parts, for the connections of `$choices`.
/// Both extensions are announced, the first with `$datagram_frames`.
macro_rules! part_configs {
    ($choices:ty, $datagram_frames:expr) => {{
        let mut parameters = TransportParameters::<Vec<u8>>::new();
        parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
        parameters.set(InitialMaxData::new(VarInt::from_u32(1 << 20)));
        let stream = VarInt::from_u32(1 << 18);
        parameters.set(InitialMaxStreamDataBidiLocal::new(stream));
        parameters.set(InitialMaxStreamDataBidiRemote::new(stream));
        parameters.set(InitialMaxStreamDataUni::new(stream));
        parameters.set(InitialMaxStreamsBidi::new(StreamCount::new(8).unwrap()));
        parameters.set(InitialMaxStreamsUni::new(StreamCount::new(16).unwrap()));
        list![
            sakuya_endpoint_v1::v1::ConnectionConfig::<$choices, Parts> {
                transport_parameters: parameters.known,
                ..Default::default()
            },
            DatagramConnectionArgs {
                transport_parameters: list![Some(sakuya_wire_datagram::MaxDatagramFrameSize::new(
                    $datagram_frames
                ))],
                queues: Default::default(),
                resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            },
            ResetStreamAtConnectionArgs {
                transport_parameters: list![Some(sakuya_wire_reset_stream_at::ResetStreamAt)],
                resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            }
        ]
    }};
}

type Shared<C> = Arc<Mutex<ConnectionDriver<C>>>;

/// The handle of the established layer of a connection.
pub type Established<C> = EstablishedLayerHandle<Shared<C>>;

/// One side of an established connection.
pub struct Side<C>
where
    Shared<C>: sakuya_connection::shared::SharedConnection<Composition = C>,
    C: sakuya_connection::connection_driver::ConnectionComposition,
{
    pub connection: ConnectionHandle<Shared<C>>,
    pub layer: Established<C>,
}

/// Both sides of an established connection, and their endpoints.
pub struct Connected {
    pub client: Side<ClientComposition>,
    pub server: Side<ServerComposition>,
    /// Makes the client give up its handshake, which goes on for the messages
    /// that follow it.
    #[allow(dead_code, reason = "one of the two modules made from this has no use for it")]
    pub give_up_handshake: oneshot::Sender<()>,
    _endpoints: [Endpoint<Host>; 2],
}

/// Both sides of a connection whose handshake goes on, and their endpoints.
pub struct Started {
    pub client: ConnectionHandle<Shared<ClientComposition>>,
    pub server: ConnectionHandle<Shared<ServerComposition>>,
    give_up_handshake: oneshot::Sender<()>,
    endpoints: [Endpoint<Host>; 2],
}

impl Started {
    /// Waits until both sides are established.
    pub async fn established(self) -> Connected {
        let Self {
            client,
            server,
            give_up_handshake,
            endpoints,
        } = self;
        Connected {
            client: Side {
                layer: within("the client is established", client.established())
                    .await
                    .unwrap(),
                connection: client,
            },
            server: Side {
                layer: within("the server is established", server.established())
                    .await
                    .unwrap(),
                connection: server,
            },
            give_up_handshake,
            _endpoints: endpoints,
        }
    }
}

/// Starts a connection from a client to a server, each driven by tasks of its
/// own.
///
/// `listen` binds the server and gives its address, `link` binds the client
/// and takes a link to that address; each runs the driver of its binding.
pub async fn start(
    sessions: &Sessions,
    service: Service,
    listen: impl FnOnce(&Endpoint<Host>) -> SocketAddr,
    link: impl AsyncFnOnce(&Endpoint<Host>, SocketAddr) -> OutgoingLink<Host>,
) -> Started {
    let quotas = ServerQuotas::default();
    let queues = queued::<Host>(quotas.version_negotiation_queue_capacity);
    let server_endpoint =
        Endpoint::new(endpoint_config(), RoutingConfig::default(), queues.receiver).unwrap();
    let tokens = ServerTokens::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend).unwrap(),
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .unwrap();
    let InitialService {
        server: mut initials,
        replies,
    } = initial_server(
        queues.initials,
        Admission::new(tokens, quotas.used_new_tokens_capacity),
        LoadStatelessRetryPolicy::new(CapacityFraction::new(1, 2.try_into().unwrap()).unwrap()),
        quotas.retry_send_set_capacity,
    );
    spawn_local(async move { replies.run().await });
    let (admitted, mut incoming) = mpsc::unbounded_channel();
    spawn_local(async move {
        let load = || ServerLoad {
            waiting: 0,
            capacity: quotas.incoming_queue_capacity,
        };
        while let Some(attempt) = initials.next(load).await {
            // After the test took its connection nobody waits for another.
            let _ = admitted.send(attempt.expect("the attempt is admitted"));
        }
    });
    let address = listen(&server_endpoint);

    // This endpoint never accepts connections.
    let unmatched = queued::<Host>(quotas.version_negotiation_queue_capacity).receiver;
    let client_endpoint =
        Endpoint::new(endpoint_config(), RoutingConfig::default(), unmatched).unwrap();
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let config = ClientConfig::new(
        ClientCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 64 * 1024 + 4,
            one_rtt: 16 * 1024 + 4,
        },
        thresholds(),
        part_configs!(
            ClientChoices,
            VarInt::from(datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE)
        ),
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .unwrap();
    let outgoing = link(&client_endpoint, address)
        .await
        .configure::<Client>(config, target);
    let (give_up_handshake, give_up) = oneshot::channel();
    let SharedStart { connection, driver } = driving::share(
        outgoing.start().unwrap(),
        GivenUp {
            handshake: tls::client_configuration_with_tickets(
                &sessions.clock,
                1,
                sessions.client.clone(),
            ),
            give_up,
        },
        |driver| Arc::new(Mutex::new(driver)),
    );
    spawn_local(driver);
    let client = ConnectionHandle::new(connection);

    let config = ServerConnectionConfig::<ServerChoices, EndpointParts>::new(
        ServerCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 4096,
        },
        thresholds(),
        part_configs!(ServerChoices, service.max_datagram_frame_size),
    )
    .unwrap();
    let attempt = within("an incoming connection", incoming.recv())
        .await
        .unwrap();
    let input = within("the first Initial", attempt.initial_arrived())
        .await
        .unwrap();
    let mut configuration =
        tls::server_configuration_with_tickets(&sessions.clock, sessions.server.clone());
    configuration
        .targets
        .insert("example.com", service.target, vec![tls::h3()]);
    let SharedStart { connection, driver } = driving::share(
        input.start::<Server>(config).unwrap(),
        configuration,
        |driver| Arc::new(Mutex::new(driver)),
    );
    spawn_local(driver);
    let server = ConnectionHandle::new(connection);

    Started {
        client,
        server,
        give_up_handshake,
        endpoints: [client_endpoint, server_endpoint],
    }
}

/// The connections of a test on a network in memory, whose datagrams take
/// 10 ms each way.
pub async fn in_memory() -> Connected {
    start_in_memory(&Sessions::new(), Service::default())
        .await
        .established()
        .await
}

/// Starts a connection on a network of its own like that of [`in_memory`].
pub async fn start_in_memory(sessions: &Sessions, service: Service) -> Started {
    start_on(&memory_network(), sessions, service).await
}

/// Starts a connection between [`CLIENT`] and [`SERVER`] on `network`.
pub async fn start_on(
    network: &MemoryNetwork<TokioClock>,
    sessions: &Sessions,
    service: Service,
) -> Started {
    start(
        sessions,
        service,
        |server| {
            let (_, driver) = server
                .add_accepting_binding(network.bind(SERVER), BindingDeclarations::default())
                .unwrap();
            spawn_local(driver);
            SERVER
        },
        async |client, server| {
            let (binding, driver) = client
                .add_connect_only_binding(network.bind(CLIENT), BindingDeclarations::default())
                .unwrap();
            spawn_local(driver);
            binding.connect_link(server).await.unwrap()
        },
    )
    .await
}
