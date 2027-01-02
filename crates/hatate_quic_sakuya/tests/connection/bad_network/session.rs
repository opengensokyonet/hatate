/// Uses an established session as [`Action::Session`] says, and ends it.
async fn use_session(
    mut running: crate::SessionOf<Http3Client, hatate_connection::Client>,
    load: SessionLoad,
    expected: Bytes,
    progress: &Progress,
    scripted: bool,
) {
    let driver = spawn_local(running.driver);
    if scripted {
        progress.established.notify_one();
        progress.changed.notified().await;
        // Send distinct, expendable datagrams on the changing path. The
        // later echo checks delivery once the path has recovered.
        let mut sender = running.session.datagram_sender().clone();
        for len in 64..68 {
            sender.sync_send_unpin(expected.slice(..len), ()).unwrap();
            sleep(Duration::from_millis(10)).await;
        }
    }
    let SessionLoad {
        unidirectional,
        bidirectional,
        ..
    } = load;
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
                    // The first byte identifies the stream. The fixed case
                    // also retains a full packet of application data.
                    let prefix = if scripted { 2049 } else { 1 };
                    stream.reset_at(RESET, VarInt::from_u32(prefix)).unwrap();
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
    if scripted {
        use hatate_connection::quic::StreamDirection::{Bidirectional, Unidirectional};
        for direction in [Unidirectional, Bidirectional] {
            running.session.wait_for_credit(direction).await.unwrap();
            assert!(running.session.can_open(direction).unwrap());
        }
        let mut sender = running.session.datagram_sender().clone();
        let mut arrived = running.session.datagram_receiver().clone();
        sender.sync_send_unpin(expected.slice(..256), ()).unwrap();
        let echo = arrived.receive_item_unpin().await.unwrap().unwrap();
        assert_eq!(echo.value, expected.slice(..256));
        assert!(matches!(
            running.reader.next_event().await,
            Ok(SessionEvent::DrainRequested(_))
        ));
        let message =
            iku_web_transport::ApplicationErrorMessage::new("finished".to_owned()).unwrap();
        running
            .writer
            .close(&iku_web_transport::CloseSession::new(7, message))
            .await
            .unwrap();
    } else {
        running.writer.finish().unwrap();
    }
    assert_eq!(joined(driver.await), SessionEnd::LocallyClosed);
    if scripted {
        let mut arrived = running.session.datagram_receiver().clone();
        assert!(arrived.receive_item_unpin().await.unwrap().is_none());
    }
}

async fn serve_session(
    http: &Server,
    request: BidirectionalStream<ServerReader, ServerWriter>,
    load: SessionLoad,
    index: usize,
    progress: &Progress,
    scripted: bool,
) {
    let SessionLoad {
        unidirectional,
        bidirectional,
        length,
    } = load;
    let step = |step| progress.server.borrow_mut()[index] = step;
    // the session takes what the client announced, which may arrive
    // later
    http.peer_settings(|_| ()).await.unwrap();
    let session = Session::declare(request).unwrap();
    let hatate_connection_web_transport::Handshake::Established(core) =
        session.write_response(ok()).await.unwrap()
    else {
        panic!("the session was established");
    };
    let mut running = core.run_local();
    let driver = spawn_local(running.driver);
    let session = &running.session;
    step("reading the streams of the session");
    // all at once: those not read hold the credit of the connection
    let mut streams = JoinSet::new();
    let seen = Rc::new(RefCell::new(BTreeSet::new()));
    for _ in 0..unidirectional {
        let seen = seen.clone();
        let session = session.clone();
        streams.spawn_local(async move {
            let mut stream = session.accept_unidirectional().await.unwrap();
            let one = NonZeroUsize::MIN;
            let mut start = stream.read_chunk_unpin(one).await.unwrap().unwrap();
            let number = start.chunk.get_u8();
            assert!(number < unidirectional && seen.borrow_mut().insert(number));
            let use_of = StreamUse::from(number);
            if use_of == StreamUse::Stopped {
                stream.stop_sending(STOPPED).unwrap();
                return;
            }
            let (bytes, end) = read_to_end(stream).await;
            let expected = content(index, length);
            if use_of == StreamUse::Reset {
                assert_eq!(end.unwrap_err().application_code(), Some(RESET));
                assert!(!scripted || bytes.len() >= 2048);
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
    if scripted {
        let mut arrived = session.datagram_receiver().clone();
        let mut sender = session.datagram_sender().clone();
        let mut received = BTreeSet::new();
        let payload = loop {
            let bytes = arrived.receive_item_unpin().await.unwrap().unwrap().value;
            if bytes.len() == 256 {
                break bytes;
            }
            assert!((64..68).contains(&bytes.len()));
            assert!(received.insert(bytes.len()), "duplicate session datagram");
            assert_eq!(bytes, content(index, bytes.len()));
        };
        assert_eq!(payload, content(index, 256));
        sender.sync_send_unpin(payload, ()).unwrap();
        running.writer.request_drain().await.unwrap();
        let SessionEvent::Closed(close) = running.reader.next_event().await.unwrap() else {
            panic!("expected WT_CLOSE_SESSION");
        };
        assert!(matches!(
            close,
            hatate_connection_web_transport::ReceivedClose::Capsule { .. }
        ));
        assert_eq!(close.application_error_code(), 7);
        assert_eq!(close.application_error_message(), "finished");
    } else {
        assert!(matches!(
            running.reader.next_event().await,
            Ok(SessionEvent::Closed(
                hatate_connection_web_transport::ReceivedClose::Fin
            ))
        ));
    }
    assert_eq!(joined(driver.await), SessionEnd::PeerClosed);
    if scripted {
        let mut arrived = session.datagram_receiver().clone();
        assert!(arrived.receive_item_unpin().await.unwrap().is_none());
    }
}
