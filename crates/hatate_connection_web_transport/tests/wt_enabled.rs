//! The value of SETTINGS_WT_ENABLED that a peer sends: a server ignores it
//! whatever it is, and a client takes only 0 and 1.
mod common;

use common::{CLIENT_CONTROL, End, SERVER_CONTROL, Wt, complete, wire_connect};
use hatate_connection::{RequestStreamFrame, test_support::memory_layers};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::Session;
use hatate_wire::Role;
use hatate_wire_web_transport::WtEnabled;
use nitori_driver::nitori_hetero::list::list;

/// An endpoint in `role` whose peer's control stream carries `control` with
/// the last octet, the value of SETTINGS_WT_ENABLED, set to `value`.
fn endpoint<const N: usize>(
    role: Role,
    mut control: [u8; N],
    value: u8,
) -> (hatate_connection::test_support::MemoryLayer, End<Wt>) {
    let (peer, layer) = memory_layers();
    let end = End::<Wt>::new(
        layer,
        role,
        hatate_connection::protocol::PartLocals(list![
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            hatate_connection_datagram::Config::enabled(),
            hatate_connection_web_transport::Config::enabled()
        ]),
    );
    end.poll_driver();
    control[N - 1] = value;
    peer.open_unidirectional().write(&control);
    (peer, end)
}

#[test]
fn a_server_ignores_any_value_the_client_sends() {
    for value in [2, 63, 0, 1] {
        let (peer, server) = endpoint(Role::Server, CLIENT_CONTROL, value);
        let connect = peer.open_bidirectional();
        connect.send.write(&wire_connect());
        server.poll_driver();
        assert!(server.handle.end().is_none(), "{value}");
        let mut request = complete(&[&server], server.handle.accept_request()).unwrap();
        assert!(matches!(
            complete(
                &[&server],
                request
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
            ),
            Ok(Some(RequestStreamFrame::Headers(_)))
        ));
        let kept = complete(
            &[&server],
            server
                .handle
                .peer_settings(|settings| settings.find::<WtEnabled>()),
        )
        .unwrap();
        assert_eq!(kept, None, "{value}");
        let _session = Session::declare(request).unwrap_or_else(|error| panic!("{value}: {error}"));
    }
}

#[test]
fn a_client_closes_the_connection_over_a_value_other_than_0_or_1() {
    for (value, closes) in [(0, false), (1, false), (2, true), (63, true)] {
        let (_peer, client) = endpoint(Role::Client, SERVER_CONTROL, value);
        client.poll_driver();
        assert_eq!(client.handle.end().is_some(), closes, "{value}");
    }
}

#[test]
fn a_server_ignores_a_repeat_of_the_setting() {
    // SETTINGS_H3_DATAGRAM = 1, then SETTINGS_WT_ENABLED = 2 and = 63.
    let control = [
        0x00, 0x04, 0x0c, 0x33, 0x01, 0xa0, 0xb8, 0x93, 0x3b, 0x02, 0xa0, 0xb8, 0x93, 0x3b, 0x3f,
    ];
    let (_peer, server) = endpoint(Role::Server, control, 0x3f);
    server.poll_driver();
    assert!(server.handle.end().is_none());
    let kept = complete(
        &[&server],
        server
            .handle
            .peer_settings(|settings| settings.find::<WtEnabled>()),
    )
    .unwrap();
    assert_eq!(kept, None);
}
