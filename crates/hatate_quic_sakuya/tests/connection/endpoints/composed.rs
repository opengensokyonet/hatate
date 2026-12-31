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

/// The configurations of the three parts, for the connections of `$choices`,
/// with independently configured datagram and reliable reset advertisements.
macro_rules! part_configs {
    ($choices:ty, $limits:expr, $datagram_frames:expr) => {{
        let limits: Limits = $limits;
        let mut parameters = TransportParameters::<Vec<u8>>::new();
        parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
        parameters.set(InitialMaxData::new(VarInt::from_u32(limits.data)));
        let stream = VarInt::from_u32(limits.stream_data);
        parameters.set(InitialMaxStreamDataBidiLocal::new(stream));
        parameters.set(InitialMaxStreamDataBidiRemote::new(stream));
        parameters.set(InitialMaxStreamDataUni::new(stream));
        let connection_ids = VarInt::from_u32(limits.connection_ids);
        parameters.set(ActiveConnectionIdLimit::new(connection_ids).unwrap());
        let streams = |count: u32| StreamCount::new(count.into()).unwrap();
        parameters.set(InitialMaxStreamsBidi::new(streams(limits.bidirectional)));
        parameters.set(InitialMaxStreamsUni::new(streams(limits.unidirectional)));
        list![
            sakuya_endpoint_v1::v1::ConnectionConfig::<$choices, Parts> {
                transport_parameters: parameters.known,
                key_update: KeyUpdateThreshold {
                    after_packets: limits.key_update_after,
                },
                ..Default::default()
            },
            DatagramConnectionArgs {
                transport_parameters: list![
                    $datagram_frames.map(sakuya_wire_datagram::MaxDatagramFrameSize::new)
                ],
                queues: Default::default(),
                resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            },
            ResetStreamAtConnectionArgs {
                transport_parameters: list![
                    limits.reset_stream_at.then_some(sakuya_wire_reset_stream_at::ResetStreamAt)
                ],
                resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            }
        ]
    }};
}

type Shared<C> = Arc<Mutex<Connection<C>>>;

/// The handle of the established layer of a connection.
pub type Established<C> = EstablishedLayerHandle<Shared<C>>;

/// One side of an established connection.
pub struct Side<C>
where
    Shared<C>: sakuya_connection::shared::ConnectionState<Composition = C>,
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
    #[allow(
        dead_code,
        reason = "one of the two modules made from this has no use for it"
    )]
    pub give_up_handshake: oneshot::Sender<()>,
    /// The tasks that drive the client's connection and the server's.
    pub drivers: [JoinHandle<()>; 2],
    _endpoints: [Endpoint<Host>; 2],
}

/// Both sides of a connection whose handshake goes on, and their endpoints.
pub struct Started {
    pub client: ConnectionHandle<Shared<ClientComposition>>,
    /// The connection of the first attempt that arrived.
    pub server: ConnectionHandle<Shared<ServerComposition>>,
    give_up_handshake: oneshot::Sender<()>,
    /// Those of the attempts after it.
    later: mpsc::UnboundedReceiver<Serving>,
    drivers: [JoinHandle<()>; 2],
    endpoints: [Endpoint<Host>; 2],
}

/// A connection that the server started, and the task that drives it.
type Serving = (ConnectionHandle<Shared<ServerComposition>>, JoinHandle<()>);

impl Started {
    /// Waits until both sides are established.
    ///
    /// An attempt whose first Initial packet arrived with another connection
    /// ID is not the client's: the server is established on the one that its
    /// next Initial packet starts, and the other gets no packet that it can open.
    pub async fn established(self) -> Connected {
        let Self {
            client,
            server,
            give_up_handshake,
            mut later,
            drivers: [client_driver, server_driver],
            endpoints,
        } = self;
        let layer = within("the client is established", client.established())
            .await
            .unwrap();
        let client = Side {
            connection: client,
            layer,
        };
        let serving = async {
            let mut attempts = JoinSet::new();
            attempts.spawn_local(established((server, server_driver)));
            loop {
                tokio::select! {
                    biased;
                    Some(next) = later.recv() => {
                        attempts.spawn_local(established(next));
                    }
                    Some(ended) = attempts.join_next() => {
                        if let Some(first) = ended.unwrap() {
                            break first;
                        }
                    }
                }
            }
        };
        let (server, server_driver) = within("the server is established", serving).await;
        Connected {
            client,
            server,
            give_up_handshake,
            drivers: [client_driver, server_driver],
            _endpoints: endpoints,
        }
    }
}

/// The connection once it is established; `None` when it times out before, as
/// one does that the client does not know of.
async fn established(
    (connection, driver): Serving,
) -> Option<(Side<ServerComposition>, JoinHandle<()>)> {
    let Ok(layer) = connection.established().await else {
        let reason = connection.closed().await;
        assert!(matches!(reason, CloseReason::IdleTimeout), "{reason:?}");
        return None;
    };
    Some((Side { connection, layer }, driver))
}

/// Starts a connection from a client to a server, each driven by tasks of its
/// own. The client has the limits `client`.
///
/// `listen` binds the server and gives its address, `link` binds the client
/// and takes a link to that address; each runs the driver of its binding.
pub async fn start(
    sessions: &Sessions,
    service: Service,
    client: Limits,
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
    let (started, mut later) = mpsc::unbounded_channel();
    let (clock, tickets) = (sessions.clock.clone(), sessions.server.clone());
    spawn_local(async move {
        let load = || ServerLoad {
            waiting: 0,
            capacity: quotas.incoming_queue_capacity,
        };
        while let Some(attempt) = initials.next(load).await {
            let attempt = attempt.expect("the attempt is admitted");
            let (started, clock, tickets) = (started.clone(), clock.clone(), tickets.clone());
            spawn_local(async move {
                // `Err` when the endpoint closed before
                let Ok(input) = attempt.initial_arrived().await else {
                    return;
                };
                let config = ServerConnectionConfig::<ServerChoices, EndpointParts>::new(
                    ServerCryptoReceiveCapacities {
                        initial: 16 * 1024 + 4,
                        handshake: 4096,
                    },
                    thresholds(),
                    part_configs!(
                        ServerChoices,
                        service.limits,
                        service.max_datagram_frame_size
                    ),
                )
                .unwrap();
                let mut configuration = tls::server_configuration_with_tickets(&clock, tickets);
                configuration
                    .targets
                    .insert("example.com", service.target, vec![tls::h3()]);
                let SharedStart { connection, driver } = driving::share(
                    input.start::<Server>(config).unwrap(),
                    configuration,
                    |driver| Arc::new(Mutex::new(driver)),
                );
                let driver = spawn_local(async { drop(driver.await) });
                // After the test took its connection nobody waits for another.
                let _ = started.send((ConnectionHandle::new(connection).unwrap(), driver));
            });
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
            client,
            Some(VarInt::from(datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE))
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
    let client_driver = spawn_local(async { drop(driver.await) });
    let client = ConnectionHandle::new(connection).unwrap();

    let (server, server_driver) = within("an incoming connection", later.recv())
        .await
        .unwrap();
    Started {
        client,
        server,
        give_up_handshake,
        later,
        drivers: [client_driver, server_driver],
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
    start_on(&memory_network(), sessions, service, Limits::default()).await
}

/// Starts a connection between [`CLIENT`] and [`SERVER`] on `network`.
pub async fn start_on(
    network: &MemoryNetwork<TokioClock>,
    sessions: &Sessions,
    service: Service,
    client: Limits,
) -> Started {
    start(
        sessions,
        service,
        client,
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
