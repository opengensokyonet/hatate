//! SETTINGS and GOAWAY between two connections (RFC 9114 §7.2.4, §5.2).
mod common;

use common::{CONTROL_WITH_SETTINGS, played, settle};
use hatate_connection::{ConnectionDriver, test_support::memory_layers};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use sakuya_var_int::VarInt;

fn id(value: u32) -> GoawayId {
    GoawayId::new(VarInt::from_u32(value))
}

#[test]
fn the_settings_of_two_connections_arrive_at_each_other() {
    let (client_layer, server_layer) = memory_layers();
    let (client_observer, server_observer) = (client_layer.clone(), server_layer.clone());
    let mut client = ConnectionDriver::new(client_layer, Role::Client);
    let mut server = ConnectionDriver::new(server_layer, Role::Server);
    assert_eq!(settle(&mut [&mut client, &mut server]), [false, false]);
    for driver in [&mut client, &mut server] {
        assert!(driver.peer_settings_received());
        // SETTINGS_QPACK_MAX_TABLE_CAPACITY and SETTINGS_QPACK_BLOCKED_STREAMS
        // are sent as 0, the table having no capacity.
        let capacity = driver.peer_qpack_max_table_capacity().expect("sent");
        assert_eq!(capacity.value().get().get(), 0);
        let blocked = driver.peer_qpack_blocked_streams().expect("sent");
        assert_eq!(blocked.value().get().get(), 0);
        assert!(driver.peer_max_field_section_size().is_none());
        assert_eq!(driver.peer_goaway(), None);
    }
    assert_eq!(client_observer.closed(), None);
    assert_eq!(server_observer.closed(), None);
}

#[test]
fn a_connection_opens_its_control_and_qpack_streams_with_their_types() {
    let mut played = played(Role::Server);
    played.settle();
    let peer = &played.peer;
    let control = peer.accept_unidirectional().expect("the control stream");
    // The type 0x00, then SETTINGS of length 4: QPACK_MAX_TABLE_CAPACITY 0
    // and QPACK_BLOCKED_STREAMS 0.
    assert_eq!(
        control.read_available(),
        [0x00, 0x04, 0x04, 0x01, 0x00, 0x07, 0x00]
    );
    let encoder = peer
        .accept_unidirectional()
        .expect("the QPACK encoder stream");
    assert_eq!(encoder.read_available(), [0x02]);
    let decoder = peer
        .accept_unidirectional()
        .expect("the QPACK decoder stream");
    assert_eq!(decoder.read_available(), [0x03]);
    assert!(peer.accept_unidirectional().is_none());
}

#[test]
fn a_goaway_frame_is_sent_and_kept() {
    let (client_layer, server_layer) = memory_layers();
    let mut client = ConnectionDriver::new(client_layer, Role::Client);
    let mut server = ConnectionDriver::new(server_layer, Role::Server);
    settle(&mut [&mut client, &mut server]);
    server.send_goaway(id(8));
    settle(&mut [&mut client, &mut server]);
    assert_eq!(client.peer_goaway(), Some(id(8)));
    // A later frame may lower the identifier.
    server.send_goaway(id(4));
    settle(&mut [&mut client, &mut server]);
    assert_eq!(client.peer_goaway(), Some(id(4)));
    assert_eq!(server.peer_goaway(), None);
}

#[test]
fn a_goaway_frame_that_raises_the_identifier_is_h3_id_error() {
    let mut played = played(Role::Client);
    // SETTINGS, GOAWAY 8, GOAWAY 12.
    let wire = [0x00, 0x04, 0x00, 0x07, 0x01, 0x08, 0x07, 0x01, 0x0c];
    let _control = played.peer_stream(&wire);
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_ID_ERROR));
}

#[test]
fn a_goaway_frame_of_a_server_must_name_a_request_stream() {
    let mut played = played(Role::Client);
    // SETTINGS, GOAWAY 1: a server-initiated bidirectional stream.
    let wire = [0x00, 0x04, 0x00, 0x07, 0x01, 0x01];
    let _control = played.peer_stream(&wire);
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_ID_ERROR));
}

#[test]
fn a_max_push_id_frame_that_lowers_the_identifier_is_h3_id_error() {
    let mut played = played(Role::Server);
    let mut wire = CONTROL_WITH_SETTINGS.to_vec();
    // MAX_PUSH_ID 4, then MAX_PUSH_ID 2.
    wire.extend([0x0d, 0x01, 0x04]);
    let _control = played.peer_stream(&wire);
    played.settle();
    assert_eq!(
        played.driver.peer_max_push_id().map(|id| id.get().get()),
        Some(4)
    );
    assert_eq!(played.closed_with(), None);
    _control.write(&[0x0d, 0x01, 0x02]);
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_ID_ERROR));
}

#[test]
fn a_cancel_push_frame_is_h3_id_error_as_nothing_is_pushed() {
    let mut played = played(Role::Server);
    let mut wire = CONTROL_WITH_SETTINGS.to_vec();
    wire.extend([0x03, 0x01, 0x00]);
    let _control = played.peer_stream(&wire);
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_ID_ERROR));
}
