//! The same static composition can negotiate different transport parameters.
use super::*;
use endpoints::owned::start_in_memory;
use hatate_connection::quic::{DatagramLayer, LocalTransportError, QuicLayer, ResetStreamAtLayer};
use hatate_connection_web_transport::Config;
use sakuya_connection_datagram::application::LocalDatagrams;

#[test]
fn absent_and_zero_local_datagram_sizes_reject_the_adapter() {
    run(true, async {
        for size in [None, Some(VarInt::ZERO)] {
            let pair = start_in_memory(
                &Sessions::new(),
                Service {
                    max_datagram_frame_size: size,
                    ..Service::default()
                },
            )
            .await
            .established()
            .await;
            let layer = &pair.server.layer;
            assert_eq!(
                layer
                    .local_max_datagram_frame_size()
                    .unwrap()
                    .map(|v| v.get()),
                size
            );
            assert!(matches!(
                LayerAdapter::try_with_datagrams(layer.clone()),
                Err(LocalTransportError::DatagramsDisabled)
            ));
            // Peer support is independent. Ordinary HTTP/3 needs neither handle.
            let client = quic_layer(&pair.client.layer);
            assert!(client.local_advertises_datagrams().unwrap());
            assert_eq!(client.datagram_frame_limits().unwrap(), None);
            let _plain = ConnectionDriver::<LayerChoices<_>>::new(
                LayerAdapter::new(layer.clone()),
                Role::Server,
            );
        }
    });
}

#[test]
fn ended_layer_rejects_the_datagram_adapter() {
    run(true, async {
        let pair = in_memory().await;
        let layer = quic_layer(&pair.server.layer);
        layer.close(ErrorCode::H3_NO_ERROR);
        layer.ended().await;
        assert!(matches!(
            LayerAdapter::try_with_datagrams(pair.server.layer),
            Err(LocalTransportError::LayerEnded { .. })
        ));
    });
}

#[test]
fn reliable_resets_are_checked_before_advertising_draft17() {
    run(true, async {
        let pair = start_in_memory(
            &Sessions::new(),
            Service {
                limits: Limits {
                    reset_stream_at: false,
                    ..Limits::default()
                },
                ..Service::default()
            },
        )
        .await
        .established()
        .await;
        let layer = quic_layer(&pair.server.layer);
        assert!(layer.local_advertises_datagrams().unwrap());
        assert!(!layer.local_advertises_reset_stream_at().unwrap());
        assert!(layer.peer_advertises_reset_stream_at().unwrap());
        assert!(
            !quic_layer(&pair.client.layer)
                .peer_advertises_reset_stream_at()
                .unwrap()
        );
        assert!(matches!(
            server_driver(layer.clone(), Config::enabled()),
            Err(LocalTransportError::ResetStreamAtDisabled)
        ));
        // A server offering only the browser handshake omits WT_ENABLED.
        let driver = server_driver(layer, Config::default()).unwrap();
        assert_eq!(
            driver
                .local_settings()
                .find::<hatate_wire_web_transport::WtEnabled>(),
            None
        );
    });
}

fn server_driver(
    layer: Layer<ServerComposition>,
    web_transport: Config,
) -> Result<
    ConnectionDriver<Http3Server>,
    LocalTransportError<<Layer<ServerComposition> as QuicLayer>::Error>,
> {
    ConnectionDriver::<Http3Server>::with_settings(
        layer,
        Role::Server,
        ConnectionConfig::default(),
        hatate_connection::protocol::PartLocals(list![
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            hatate_connection_datagram::Config::enabled(),
            web_transport
        ]),
    )
}

#[test]
fn rejecting_an_early_stream_without_peer_support_sends_a_plain_reset() {
    use hatate_connection::quic::ResetReceived as _;
    use hatate_wire_web_transport::WT_BUFFERED_STREAM_REJECTED;
    use sakuya_stream_v1::receive::{read::ReadError, remote_reset::RemoteResetFacts as _};
    use std::future::poll_fn;

    run(true, async {
        let pair = endpoints::owned::start_on(
            &endpoints::memory_network(),
            &Sessions::new(),
            Service::default(),
            Limits {
                reset_stream_at: false,
                ..Limits::default()
            },
        )
        .await
        .established()
        .await;
        let client = quic_layer(&pair.client.layer);
        let server = quic_layer(&pair.server.layer);
        assert!(!client.local_advertises_reset_stream_at().unwrap());
        assert!(!server.peer_advertises_reset_stream_at().unwrap());
        let mut config = Config::enabled();
        config.early.limit = 0;
        let driver = server_driver(server, config).unwrap();
        let driving = spawn_local(SharedConnectionDriver::new(Arc::new(Mutex::new(driver))));

        // Reserve stream 0 for CONNECT and send a WebTransport stream ahead of it.
        let _connect = client.open_bidirectional().await.unwrap();
        let mut stream = client.open_bidirectional().await.unwrap();
        stream
            .send
            .write_all_unpin(&[0x40, 0x41, 0][..], ())
            .await
            .unwrap();
        let error = poll_fn(|cx| stream.receive.poll_reset_received(cx)).await;
        let ReadError::Reset { reset, .. } = error.get_ref() else {
            panic!("expected a reset: {error:?}");
        };
        assert_eq!(
            ErrorCode::new(reset.code().get()),
            WT_BUFFERED_STREAM_REJECTED
        );
        assert!(!reset.acts_as_fin());
        driving.abort();
    });
}
