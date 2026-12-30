use super::*;

#[test]
fn only_an_enabled_server_advertises_extended_connect() {
    let (server, peer) = memory_layers();
    let (mut driver, _handle) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
    drive(&mut [&mut driver], async {});
    assert_eq!(extended_setting(&peer), None);

    let (server, peer) = memory_layers();
    let (mut driver, _handle) = share(enabled_server(server));
    drive(&mut [&mut driver], async {});
    assert_eq!(extended_setting(&peer), Some(1));

    let (client, peer) = memory_layers();
    let (mut driver, _handle) = share(
        ConnectionDriver::<Selected>::with_settings(
            client,
            Role::Client,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![(), Settings::enabled()]),
        )
        .unwrap(),
    );
    drive(&mut [&mut driver], async {});
    assert_eq!(extended_setting(&peer), None);
}

#[test]
fn the_slot_of_the_part_decides_what_each_role_sends() {
    let sent = |role, setting: Option<bool>| {
        let (local, peer) = memory_layers();
        let (mut driver, _handle) = share(
            ConnectionDriver::<Selected>::with_settings(
                local,
                role,
                ConnectionConfig::default(),
                hatate_connection::protocol::PartLocals(list![
                    (),
                    Settings {
                        enable_connect_protocol: setting.map(EnableConnectProtocol::new),
                    }
                ]),
            )
            .unwrap(),
        );
        drive(&mut [&mut driver], async {});
        extended_setting(&peer)
    };
    // The server writes the slot as it was given, and leaves it out when
    // it is empty.
    assert_eq!(sent(Role::Server, Some(true)), Some(1));
    assert_eq!(sent(Role::Server, Some(false)), Some(0));
    assert_eq!(sent(Role::Server, None), None);
    // The client fills no slot whatever it was given.
    assert_eq!(sent(Role::Client, Some(true)), None);
    assert_eq!(sent(Role::Client, Some(false)), None);
    assert_eq!(sent(Role::Client, None), None);
}

#[test]
fn a_client_setting_cannot_authorize_extended_connect_on_a_server() {
    for advertised in [None, Some(false)] {
        let (peer, server) = memory_layers();
        let observer = server.clone();
        let (mut driver, handle) = share(
            ConnectionDriver::<Selected>::with_settings(
                server,
                Role::Server,
                ConnectionConfig::default(),
                hatate_connection::protocol::PartLocals(list![
                    (),
                    Settings {
                        enable_connect_protocol: advertised.map(EnableConnectProtocol::new),
                    }
                ]),
            )
            .unwrap(),
        );
        let control = peer.open_unidirectional();
        control.write(&[0x00, 0x04, 0x02, 0x08, 0x01]);
        drive(
            &mut [&mut driver],
            poll_fn(|_| {
                if handle.peer_settings_received() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        );
        assert_eq!(extended_setting(&peer), advertised.map(u64::from));

        let raw = peer.open_bidirectional();
        raw.send.write(&wire_headers(WEBSOCKET));
        let BidirectionalStream {
            receive: mut reader,
            send: _writer,
        } = drive(&mut [&mut driver], handle.accept_request()).unwrap();
        drive(&mut [&mut driver], async {
            let received = reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await;
            assert!(
                matches!(
                    received,
                    Err(ReadRequestStreamError::Malformed {
                        source: MalformedMessageError::ProtocolNotEnabled,
                    })
                ),
                "{received:?}"
            );
        });
        assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(observer.closed(), None);
    }
}
