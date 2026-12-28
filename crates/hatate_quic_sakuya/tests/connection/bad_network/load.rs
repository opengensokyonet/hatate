// The load of a run on the connections of one composition, included by the
// modules of `bad_network.rs`.
http3!(
    /// The client's HTTP/3.
    Http3Client,
    Role::Client,
    ClientComposition
);
http3!(
    /// The server's HTTP/3.
    Http3Server,
    Role::Server,
    ServerComposition
);

type ClientLayer = Layer<ClientComposition>;
type ServerLayer = Layer<ServerComposition>;
type Client = Http3Handle<Http3Client>;
type Server = Http3Handle<Http3Server>;
type ServerReader = ReceiveEnd<Shared<Http3Server>, hatate_connection::Server>;
type ServerWriter = SendEnd<Shared<Http3Server>, hatate_connection::Server>;

/// Reads the headers of an answer and what follows them, as `read_content`.
macro_rules! read_answer {
    ($receive:expr, $content:expr, $stop:expr) => {
        match $receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
        {
            Ok(Some(RequestStreamFrame::Headers(head))) => {
                assert_eq!(head.unwrap(), ok());
                read_content!(ClientLayer, $receive, $content, $stop)
            }
            Ok(_) => Ending::Failed("an answer without headers".into()),
            Err(ReadRequestStreamError::Stream { source }) => {
                let code = <ClientLayer as QuicLayer>::ReceiveStream::reset_code(&source.source);
                Ending::of(code, &source)
            }
            Err(error) => Ending::of(None, &error),
        }
    };
}

/// Sends back the datagrams of a request until its end.
async fn echo_datagrams(http: &Server, receive: ServerReader, send: ServerWriter) {
    // datagrams may be sent once the client announced that it takes them
    http.peer_settings(|_| ()).await.unwrap();
    let Removed {
        value: mut arrived,
        rest,
    } = receive.take::<hatate_connection_datagram::Part>();
    let mut receive = rest;
    let Removed {
        value: mut sender,
        rest,
    } = send.take::<hatate_connection_datagram::Part>();
    let mut send = rest.into_only();
    HeadersFrame(ok()).encode_into(&mut send).await.unwrap();
    let echo = async {
        while let Some(datagram) = arrived.receive_item_unpin().await.unwrap() {
            queued(sender.sync_send_unpin(datagram.value, ()));
        }
    };
    let end = async { read_content!(ServerLayer, receive, Bytes::new(), usize::MAX) };
    let ((), end) = tokio::join!(echo, end);
    assert_eq!(end, Ending::Whole);
    send.finish().unwrap();
}

/// Answers one request.
async fn answer(
    http: Server,
    request: BidirectionalStream<ServerReader, ServerWriter>,
    plan: Rc<Plan>,
    progress: Rc<Progress>,
) {
    let BidirectionalStream {
        mut receive,
        mut send,
    } = request;
    let head = match receive
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
    {
        Ok(Some(RequestStreamFrame::Headers(head))) => head.unwrap(),
        Ok(_) => panic!("a request starts with its headers"),
        Err(error) => {
            // the client may reset a request before all of its headers came
            let ReadRequestStreamError::Stream { source } = &error else {
                panic!("a request fails with {error:?}");
            };
            let code = <ServerLayer as QuicLayer>::ReceiveStream::reset_code(&source.source);
            assert_eq!(code, Some(CANCELLED), "{error:?}");
            send.take::<hatate_connection::Http>()
                .value
                .reset(CANCELLED);
            return;
        }
    };
    if head == heartbeat() {
        echo_datagrams(&http, receive, send).await;
        return;
    }
    if head == get() {
        // one of the requests that check that the credit is back
        let up = content(0, usize::try_from(plan.server.data).unwrap() * 2);
        let down = content(0, usize::try_from(plan.client.data).unwrap() * 2);
        let read = async { read_content!(ServerLayer, receive, up, usize::MAX) };
        let write = async { write_message!(ServerLayer, send, ok(), down) };
        assert_eq!(tokio::join!(read, write), (Ending::Whole, Ending::Whole));
        return;
    }
    let index = (0..plan.requests.len())
        .find(|index| plan.head(*index) == head)
        .expect("the headers arrive as they were sent");
    assert!(
        progress.taken.borrow_mut().insert(index),
        "{index} came twice"
    );
    let step = |step| progress.server.borrow_mut()[index] = step;
    step("taken");
    let none = Bytes::new();
    match plan.requests[index].action {
        Action::Exchange { up, down } => {
            let read =
                async { read_content!(ServerLayer, receive, content(index, up), usize::MAX) };
            let write = async { write_message!(ServerLayer, send, ok(), content(index, down)) };
            assert_eq!(tokio::join!(read, write), (Ending::Whole, Ending::Whole));
        }
        Action::UploadStopped { up, read, down } => {
            let ending = read_content!(ServerLayer, receive, content(index, up), read);
            assert_eq!(ending, Ending::Enough);
            receive
                .take::<hatate_connection::Http>()
                .value
                .stop_sending(ErrorCode::H3_NO_ERROR);
            step("stopped the request");
            let ending = write_message!(ServerLayer, send, ok(), content(index, down));
            assert_eq!(ending, Ending::Whole);
        }
        Action::DownloadStopped { down, .. } | Action::Abandoned { down, .. } => {
            let ending = read_content!(ServerLayer, receive, none, usize::MAX);
            assert_eq!(ending, Ending::Whole);
            step("answering");
            let ending = write_message!(ServerLayer, send, ok(), content(index, down));
            let allowed = [Ending::Whole, Ending::Peer(CANCELLED)];
            assert!(allowed.contains(&ending), "{ending:?}");
        }
        Action::UploadReset { up } => {
            let ending = read_content!(ServerLayer, receive, content(index, up), usize::MAX);
            assert_eq!(ending, Ending::Peer(CANCELLED));
            send.take::<hatate_connection::Http>()
                .value
                .reset(CANCELLED);
        }
        Action::DownloadReset { down } => {
            let ending = read_content!(ServerLayer, receive, none, usize::MAX);
            assert_eq!(ending, Ending::Whole);
            step("answering");
            HeadersFrame(ok())
                .encode_into(send.part_mut::<hatate_connection::Http>())
                .await
                .unwrap();
            let ending = write_content!(ServerLayer, send, content(index, down));
            assert_eq!(ending, Ending::Whole);
            send.take::<hatate_connection::Http>()
                .value
                .reset(ErrorCode::H3_INTERNAL_ERROR);
        }
        Action::Datagrams { .. } => echo_datagrams(&http, receive, send).await,
        Action::Session {
            unidirectional,
            bidirectional,
            length,
        } => {
            // the session takes what the client announced, which may arrive
            // later
            http.peer_settings(|_| ()).await.unwrap();
            let session = Session::declare(BidirectionalStream { receive, send }).unwrap();
            let hatate_connection_web_transport::Handshake::Established(mut running) =
                session.write_response(ok()).await.unwrap()
            else {
                panic!("the session was established");
            };
            let driver = spawn_local(running.driver);
            let session = &running.session;
            step("reading the streams of the session");
            // all at once: those not read hold the credit of the connection
            let mut streams = JoinSet::new();
            for _ in 0..unidirectional {
                let session = session.clone();
                streams.spawn_local(async move {
                    let mut stream = session.accept_unidirectional().await.unwrap();
                    let one = NonZeroUsize::MIN;
                    let mut start = stream.read_chunk_unpin(one).await.unwrap().unwrap();
                    let use_of = StreamUse::from(start.chunk.get_u8());
                    if use_of == StreamUse::Stopped {
                        stream.stop_sending(STOPPED).unwrap();
                        return;
                    }
                    let (bytes, end) = read_to_end(stream).await;
                    let expected = content(index, length);
                    if use_of == StreamUse::Reset {
                        assert_eq!(end.unwrap_err().application_code(), Some(RESET));
                        assert!(expected.starts_with(&bytes), "{} bytes differ", bytes.len());
                    } else {
                        end.unwrap();
                        assert!(expected == bytes, "{} bytes differ", bytes.len());
                    }
                });
            }
            for _ in 0..bidirectional {
                let session = session.clone();
                streams.spawn_local(async move {
                    let BidirectionalStream { receive, mut send } =
                        session.accept_bidirectional().await.unwrap();
                    let (bytes, end) = read_to_end(receive).await;
                    end.unwrap();
                    send.write_all_unpin(&bytes[..], ()).await.unwrap();
                    send.finish().unwrap();
                });
            }
            while let Some(stream) = streams.join_next().await {
                joined(stream);
            }
            step("opening the streams of the session");
            // at least one, which says that the others were read
            for _ in 0..=unidirectional {
                let mut stream = session.open_unidirectional().await.unwrap();
                let bytes = content(index, length);
                stream.write_all_unpin(&bytes[..], ()).await.unwrap();
                stream.finish().unwrap();
            }
            step("waiting for the end of the session");
            assert!(matches!(
                running.reader.next_event().await,
                Ok(SessionEvent::Closed(_))
            ));
            assert_eq!(joined(driver.await), SessionEnd::PeerClosed);
        }
    }
    step("done");
}

/// Answers the requests until the connection ends.
async fn serve(http: Server, plan: Rc<Plan>, progress: Rc<Progress>) {
    let mut answers = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            request = http.accept_request() => {
                let Ok(request) = request else { break };
                progress.serving.update(|serving| serving + 1);
                let answer = answer(http.clone(), request, plan.clone(), progress.clone());
                let progress = progress.clone();
                answers.spawn_local(async move {
                    answer.await;
                    progress.serving.update(|serving| serving - 1);
                });
            }
            Some(answered) = answers.join_next() => joined(answered),
        }
    }
    while let Some(answered) = answers.join_next().await {
        joined(answered);
    }
}

/// Sends the lowest GOAWAY that the requests taken allow.
fn send_goaway(http: &Server) {
    let turns_away = |stream: &u32| {
        let id = GoawayId::new(VarInt::from_u32(*stream));
        http.send_goaway(id).is_ok()
    };
    assert!((0..1_000).step_by(4).any(|stream| turns_away(&stream)));
}

/// Makes the request `index`; false if the server's GOAWAY turned it away.
async fn ask(http: Client, plan: Rc<Plan>, index: usize, progress: Rc<Progress>) -> bool {
    let step = |step| progress.client.borrow_mut()[index] = step;
    let request = &plan.requests[index];
    sleep(request.after).await;
    if matches!(
        request.action,
        Action::Datagrams { .. } | Action::Session { .. }
    ) {
        // an extended CONNECT request waits for the server to announce it
        http.peer_settings(|_| ()).await.unwrap();
    }
    step("opening");
    let BidirectionalStream {
        mut receive,
        mut send,
    } = match http.open_request().await {
        Ok(stream) => stream,
        Err(OpenRequestError::Goaway { .. }) => return false,
        Err(error) => panic!("no request opens: {error:?}"),
    };
    step("open");
    let head = plan.head(index);
    let none = Bytes::new();
    let away = Ending::Peer(ErrorCode::H3_REQUEST_REJECTED);
    let (up, up_allowed, down, down_allowed) = match request.action {
        Action::Exchange { up, down } => {
            let write = async { write_message!(ClientLayer, send, head, content(index, up)) };
            let read = async { read_answer!(receive, content(index, down), usize::MAX) };
            let (up, down) = tokio::join!(write, read);
            (up, vec![Ending::Whole], down, vec![Ending::Whole])
        }
        Action::UploadStopped { up, down, .. } => {
            let write = async { write_message!(ClientLayer, send, head, content(index, up)) };
            let read = async { read_answer!(receive, content(index, down), usize::MAX) };
            let (up, down) = tokio::join!(write, read);
            let stopped = Ending::Peer(ErrorCode::H3_NO_ERROR);
            (up, vec![Ending::Whole, stopped], down, vec![Ending::Whole])
        }
        Action::DownloadStopped { down, read } => {
            let up = write_message!(ClientLayer, send, head, none);
            let down = read_answer!(receive, content(index, down), read);
            receive
                .take::<hatate_connection::Http>()
                .value
                .stop_sending(CANCELLED);
            (up, vec![Ending::Whole], down, vec![Ending::Enough])
        }
        Action::Abandoned { down, read } => {
            let up = write_message!(ClientLayer, send, head, none);
            let down = read_answer!(receive, content(index, down), read);
            drop(receive);
            (up, vec![Ending::Whole], down, vec![Ending::Enough])
        }
        Action::UploadReset { up } => {
            let up = match HeadersFrame(head)
                .encode_into(send.part_mut::<hatate_connection::Http>())
                .await
            {
                Ok(()) => write_content!(ClientLayer, send, content(index, up)),
                Err(error) => failed_write!(ClientLayer, error),
            };
            send.take::<hatate_connection::Http>()
                .value
                .reset(CANCELLED);
            receive
                .take::<hatate_connection::Http>()
                .value
                .stop_sending(CANCELLED);
            (
                up,
                vec![Ending::Whole],
                Ending::Enough,
                vec![Ending::Enough],
            )
        }
        Action::DownloadReset { down } => {
            let up = write_message!(ClientLayer, send, head, none);
            let down = read_answer!(receive, content(index, down), usize::MAX);
            let reset = Ending::Peer(ErrorCode::H3_INTERNAL_ERROR);
            (up, vec![Ending::Whole], down, vec![reset])
        }
        Action::Datagrams {
            count,
            length,
            every,
        } => {
            let Removed {
                value: mut arrived,
                rest,
            } = receive.take::<hatate_connection_datagram::Part>();
            let mut receive = rest;
            let Removed {
                value: mut sender,
                rest,
            } = send.take::<hatate_connection_datagram::Part>();
            let mut send = rest.into_only();
            let payload = |number: u32| -> Bytes {
                let rest = content(index, length - 4);
                number.to_be_bytes().into_iter().chain(rest).collect()
            };
            let written = match HeadersFrame(head).encode_into(&mut send).await {
                Ok(()) => Ending::Whole,
                Err(error) => failed_write!(ClientLayer, error),
            };
            let down = if written == Ending::Whole {
                read_answer!(receive, none, 0)
            } else {
                Ending::Enough
            };
            if (&written, &down) == (&Ending::Whole, &Ending::Enough) {
                step("sending datagrams");
                let numbers = async {
                    for number in 0..count {
                        if queued(sender.sync_send_unpin(payload(number), ())) {
                            progress.sent.update(|sent| sent + 1);
                        }
                        sleep(every).await;
                    }
                    send.finish().unwrap();
                };
                let echoes = async {
                    let mut seen = BTreeSet::new();
                    while let Some(datagram) = arrived.receive_item_unpin().await.unwrap() {
                        let datagram = datagram.value;
                        let number = u32::from_be_bytes(datagram[..4].try_into().unwrap());
                        assert!(number < count && datagram == payload(number));
                        assert!(seen.insert(number), "datagram {number} came twice");
                        progress.echoed.update(|echoed| echoed + 1);
                    }
                };
                let end = async { read_content!(ClientLayer, receive, none, usize::MAX) };
                let ((), (), end) = tokio::join!(numbers, echoes, end);
                assert_eq!(end, Ending::Whole);
            }
            (written, vec![Ending::Whole], down, vec![Ending::Enough])
        }
        Action::Session {
            unidirectional,
            bidirectional,
            length,
        } => {
            let written = match HeadersFrame(head)
                .encode_into(send.part_mut::<hatate_connection::Http>())
                .await
            {
                Ok(()) => Ending::Whole,
                Err(error) => failed_write!(ClientLayer, error),
            };
            if written != Ending::Whole {
                (written, vec![], Ending::Enough, vec![])
            } else {
                let session = Session::declare(BidirectionalStream { receive, send }).unwrap();
                match session.read_response::<ResponseHeaders>().await {
                    Ok(head) => {
                        assert_eq!(head.headers.unwrap().status().get(), 200);
                        let hatate_connection_web_transport::Handshake::Established(running) =
                            head.handshake
                        else {
                            panic!("the session was established");
                        };
                        step("using the session");
                        let expected = content(index, length);
                        use_session(running, unidirectional, bidirectional, expected).await;
                        (
                            written,
                            vec![Ending::Whole],
                            Ending::Enough,
                            vec![Ending::Enough],
                        )
                    }
                    // only GOAWAY may turn the request away
                    Err(hatate_connection_web_transport::ResponseError::FinishOnly {
                        source:
                            ReadResponseError::Read {
                                source: ReadRequestStreamError::Stream { source },
                            },
                        ..
                    }) => {
                        let code =
                            <ClientLayer as QuicLayer>::ReceiveStream::reset_code(&source.source);
                        (
                            written,
                            vec![Ending::Whole],
                            Ending::of(code, &source),
                            vec![],
                        )
                    }
                    Err(error) => panic!("no session: {error:?}"),
                }
            }
        }
    };
    step("done");
    if plan.goaway.is_some() && (up == away || down == away) {
        let allowed = |ending: &Ending, allowed: &[Ending]| {
            *ending == away || *ending == Ending::Enough || allowed.contains(ending)
        };
        assert!(
            allowed(&up, &up_allowed) && allowed(&down, &down_allowed),
            "request {index} was turned away with {up:?} and {down:?}"
        );
        return false;
    }
    assert!(
        up_allowed.contains(&up) && down_allowed.contains(&down),
        "request {index} ended with {up:?} and {down:?}"
    );
    true
}

/// Uses an established session as [`Action::Session`] says, and ends it.
async fn use_session(
    mut running: RunningSession<
        Shared<Http3Client>,
        hatate_connection::Client,
        RefCellSynchronization,
    >,
    unidirectional: u8,
    bidirectional: u8,
    expected: Bytes,
) {
    let driver = spawn_local(running.driver);
    let mut streams = JoinSet::new();
    for number in 0..unidirectional {
        let (session, expected) = (running.session.clone(), expected.clone());
        streams.spawn_local(async move {
            let mut stream = session.open_unidirectional().await.unwrap();
            stream.write_all_unpin(&[number][..], ()).await.unwrap();
            match (
                StreamUse::from(number),
                stream.write_all_unpin(&expected[..], ()).await,
            ) {
                (StreamUse::Reset, Ok(_)) => {
                    // the first byte says what the stream is
                    stream.reset_at(RESET, VarInt::from_u32(1)).unwrap();
                }
                (StreamUse::Stopped, Ok(_)) => {
                    if let Err(error) = stream.finish() {
                        assert_eq!(error.application_code(), Some(STOPPED));
                    }
                }
                (StreamUse::Stopped, Err(WriteAllError::Receiver { source, .. })) => {
                    assert_eq!(source.application_code(), Some(STOPPED));
                }
                (_, written) => {
                    written.unwrap();
                    stream.finish().unwrap();
                }
            }
        });
    }
    for _ in 0..bidirectional {
        let (session, expected) = (running.session.clone(), expected.clone());
        streams.spawn_local(async move {
            let BidirectionalStream { receive, mut send } =
                session.open_bidirectional().await.unwrap();
            let write = async {
                send.write_all_unpin(&expected[..], ()).await.unwrap();
                send.finish().unwrap();
            };
            let ((), (bytes, end)) = tokio::join!(write, read_to_end(receive));
            end.unwrap();
            assert!(bytes == expected, "{} bytes differ", bytes.len());
        });
    }
    // all at once: those not read hold the credit of the connection
    for _ in 0..=unidirectional {
        let (session, expected) = (running.session.clone(), expected.clone());
        streams.spawn_local(async move {
            let stream = session.accept_unidirectional().await.unwrap();
            let (bytes, end) = read_to_end(stream).await;
            end.unwrap();
            assert!(bytes == expected, "{} bytes differ", bytes.len());
        });
    }
    while let Some(stream) = streams.join_next().await {
        joined(stream);
    }
    running.writer.finish().unwrap();
    assert_eq!(joined(driver.await), SessionEnd::LocallyClosed);
}

/// Opens a request that goes on until `done`, with a datagram each second: a
/// client that only waits for an answer would not tell the server its new
/// address.
async fn beat(http: &Client, mut done: watch::Receiver<bool>) -> JoinHandle<()> {
    http.peer_settings(|_| ()).await.unwrap();
    let BidirectionalStream { receive, send } = http.open_request().await.unwrap();
    let Removed {
        value: mut arrived,
        rest,
    } = receive.take::<hatate_connection_datagram::Part>();
    let mut receive = rest;
    let Removed {
        value: mut sender,
        rest,
    } = send.take::<hatate_connection_datagram::Part>();
    let mut send = rest.into_only();
    // they wait for long, and are not to displace those of other requests
    arrived.move_to_stream_queue().unwrap();
    HeadersFrame(heartbeat())
        .encode_into(&mut send)
        .await
        .unwrap();
    assert_eq!(read_answer!(receive, Bytes::new(), 0), Ending::Enough);
    spawn_local(async move {
        while timeout(Duration::from_secs(1), done.wait_for(|done| *done))
            .await
            .is_err()
        {
            queued(sender.sync_send_unpin(Bytes::from_static(b"beat"), ()));
        }
        send.finish().unwrap();
        // no more datagrams come once the end was read
        let end = read_content!(ClientLayer, receive, Bytes::new(), usize::MAX);
        assert_eq!(end, Ending::Whole);
        while let Some(datagram) = arrived.receive_item_unpin().await.unwrap() {
            assert_eq!(datagram.value, "beat");
        }
    })
}

/// Waits until the server has no more than `count` requests.
async fn serving(progress: &Progress, count: usize) {
    let left = timeout(SHORTLY, async {
        while progress.serving.get() > count {
            sleep(Duration::from_millis(100)).await;
        }
    });
    if left.await.is_err() {
        panic!("the server goes on with {:?}", progress.server);
    }
}

/// Opens as many requests at once as the server allows, and sends more than
/// the credit of the connection at its start each way.
async fn all_credit_is_back(http: &Client, plan: &Plan) {
    let mut open = Vec::new();
    // one is the heartbeat
    for number in 1..plan.server.bidirectional {
        let opened = timeout(SHORTLY, http.open_request()).await;
        let opened = opened.unwrap_or_else(|_| panic!("only {number} streams are free"));
        open.push(opened.unwrap());
    }
    let BidirectionalStream {
        mut receive,
        mut send,
    } = open.pop().unwrap();
    let up = content(0, usize::try_from(plan.server.data).unwrap() * 2);
    let down = content(0, usize::try_from(plan.client.data).unwrap() * 2);
    let write = async { write_message!(ClientLayer, send, get(), up) };
    let read = async { read_answer!(receive, down, usize::MAX) };
    let ended = timeout(LIMIT, async { tokio::join!(write, read) }).await;
    let ended = ended.expect("the credit of the connection is there");
    assert_eq!(ended, (Ending::Whole, Ending::Whole));
}

/// Carries out `plan`.
pub async fn load(plan: Rc<Plan>) -> Report {
    let wire = Wire::new(plan.seed, plan.impairments.clone(), plan.bottleneck);
    let connected: Connected = start(
        &Sessions::new(),
        Service {
            limits: plan.server,
            ..Service::default()
        },
        plan.client,
        |server| {
            let (_, driver) = server
                .add_accepting_binding(wire.server(), BindingDeclarations::default())
                .unwrap();
            spawn_local(driver);
            server_address()
        },
        async |client, server| {
            let (binding, driver) = client
                .add_connect_only_binding(wire.client(), BindingDeclarations::default())
                .unwrap();
            spawn_local(driver);
            binding.connect_link(server).await.unwrap()
        },
    )
    .await
    .established()
    .await;
    let Connected {
        client,
        server,
        drivers,
        ..
    } = connected;
    let [client_table, server_table] = plan.encoder_tables.map(VarInt::from_u32);
    let (http, client_http) = Http3Client::start_configured(
        quic_layer(&client.layer),
        ConnectionConfig {
            qpack: QpackConfig {
                encoder_table_capacity: client_table,
                ..QpackConfig::default()
            },
            ..ConnectionConfig::default()
        },
        hatate_connection_datagram::Config::default(),
    );
    let (serving_http, server_http) = Http3Server::start_configured(
        quic_layer(&server.layer),
        ConnectionConfig {
            qpack: QpackConfig {
                encoder_table_capacity: server_table,
                ..QpackConfig::default()
            },
            ..ConnectionConfig::default()
        },
        hatate_connection_datagram::Config::default(),
    );

    let progress = Rc::new(Progress::default());
    let count = plan.requests.len();
    *progress.client.borrow_mut() = vec!["waiting"; count];
    *progress.server.borrow_mut() = vec!["not seen"; count];
    let mut served = spawn_local(serve(serving_http.clone(), plan.clone(), progress.clone()));

    let (done, until) = watch::channel(false);
    let heart = timeout(SHORTLY, beat(&http, until)).await;
    let heart = heart.expect("the first request is answered");
    let mut asked = JoinSet::new();
    for index in 0..count {
        let ask = ask(http.clone(), plan.clone(), index, progress.clone());
        asked.spawn_local(async move { (index, ask.await) });
    }
    let moving = async {
        for (after, to) in &plan.moves {
            sleep(*after).await;
            wire.move_client(*to);
        }
    };
    let going_away = async {
        if let Some(after) = plan.goaway {
            sleep(after).await;
            send_goaway(&serving_http);
        }
    };
    let mut turned_away = Vec::new();
    let answered = async {
        while let Some(result) = asked.join_next().await {
            let (index, answered) = joined(result);
            if !answered {
                assert!(plan.goaway.is_some(), "{index} was turned away");
                turned_away.push(index);
            }
        }
    };
    tokio::select! {
        biased;
        ended = timeout(LIMIT, async { tokio::join!(moving, going_away, answered) }) => {
            assert!(ended.is_ok(), "the requests go on: {:?}", progress.unfinished(&plan));
        }
        served = &mut served => {
            joined(served);
            let reason = timeout(SHORTLY, server.connection.closed()).await;
            panic!("the server's connection ended: {reason:?}");
        }
    }
    serving(&progress, 1).await;
    if plan.goaway.is_none() {
        all_credit_is_back(&http, &plan).await;
    }
    done.send_replace(true);
    joined(timeout(SHORTLY, heart).await.expect("the heartbeat ends"));
    serving(&progress, 0).await;

    let ends = if plan.server_closes {
        serving_http.close(ErrorCode::H3_NO_ERROR).unwrap();
        [server_http, client_http]
    } else {
        http.close(ErrorCode::H3_NO_ERROR).unwrap();
        [client_http, server_http]
    };
    let [closer, other] = ends.map(|end| async {
        let end = timeout(SHORTLY, end).await;
        joined(end.expect("HTTP/3 ends with the connection"))
    });
    let code = ErrorCode::H3_NO_ERROR;
    assert_eq!(closer.await, ConnectionEnd::Closed { code });
    let other = other.await;
    let ConnectionEnd::LayerEnded {
        end: LayerEnd::ConnectionClosed { reason },
    } = &other
    else {
        panic!("the peer closed, and not for {other:?}");
    };
    let timed_out = match reason {
        CloseReason::Peer(ConnectionClose::Application { code: told, .. }) => {
            assert_eq!(*told, code);
            false
        }
        // every packet with the close may be lost
        CloseReason::IdleTimeout => true,
        reason => panic!("the peer closed, and not for {reason:?}"),
    };
    for driver in drivers {
        let ended = timeout(SHORTLY, driver).await;
        joined(ended.expect("the connection is driven to its end"));
    }
    joined(timeout(SHORTLY, served).await.expect("the server ends"));
    for index in &turned_away {
        let taken = progress.taken.borrow().contains(index);
        assert!(!taken, "{index} was turned away and taken");
    }
    let fates = [Direction::ToServer, Direction::ToClient].map(|to| wire.fates(to));
    let queued_out = wire.dropped_from_queue();
    let corrupted = wire.corrupted();
    Report {
        datagrams: fates.each_ref().map(Vec::len),
        lost: fates.map(|fates| fates.iter().filter(|fate| fate.dropped.is_some()).count()),
        queued_out,
        corrupted,
        turned_away: turned_away.len(),
        echoed: [progress.sent.get(), progress.echoed.get()],
        timed_out,
    }
}
