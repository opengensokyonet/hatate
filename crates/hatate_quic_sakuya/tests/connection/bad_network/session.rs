/// Uses an established session as [`Action::Session`] says, and ends it.
async fn use_session(
    mut running: RunningSession<
        Shared<Http3Client>,hatate_connection::Client,hatate_connection_web_transport::LocalSession<Shared<Http3Client>,hatate_connection::Client>>,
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
