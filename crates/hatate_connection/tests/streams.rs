//! Streams the peer opens that are not control or QPACK streams, and the
//! end of the layer.
mod common;

use common::{CONTROL_WITH_SETTINGS, played, settle};
use hatate_connection::{
    ConnectionDriver,
    error::{ConnectionEnd, ConnectionError},
    quic::{LayerEnd, SendStream},
    test_support::memory_layers,
};
use hatate_wire::{Role, error_code::ErrorCode};

#[test]
fn a_stream_of_a_type_no_part_knows_is_stopped_with_h3_stream_creation_error() {
    let mut played = played(Role::Server);
    // A type of the reserved form 0x1f * 1 + 0x21, and one nobody defines.
    let reserved = played.peer_stream(&[0x40, 0x40, b'a', b'b']);
    let unknown = played.peer_stream(&[0x2a, b'a']);
    assert!(!played.settle());
    assert_eq!(
        reserved.stopped(),
        Some(ErrorCode::H3_STREAM_CREATION_ERROR)
    );
    assert_eq!(unknown.stopped(), Some(ErrorCode::H3_STREAM_CREATION_ERROR));
    // It is no error of the connection.
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_stream_that_ends_before_its_type_is_no_error() {
    let mut played = played(Role::Server);
    let stream = played.peer_stream(&[]);
    stream.finish();
    assert!(!played.settle());
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_stream_whose_type_arrives_late_does_not_hold_up_the_others() {
    let mut played = played(Role::Server);
    let slow = played.peer_stream(&[]);
    let _control = played.peer_stream(&CONTROL_WITH_SETTINGS);
    played.settle();
    assert!(played.driver.peer_settings_received());
    slow.write(&[0x2a]);
    played.settle();
    assert_eq!(slow.stopped(), Some(ErrorCode::H3_STREAM_CREATION_ERROR));
}

#[test]
fn a_stream_the_peer_resets_or_the_transport_fails_before_its_type_is_no_error() {
    let mut played = played(Role::Server);
    // The code of a reset is the peer's, whatever it is.
    let mut reset = played.peer_stream(&[]);
    reset.reset(ErrorCode::H3_INTERNAL_ERROR);
    // Neither is a code the transport names, however it names it.
    let failed = played.peer_stream(&[]);
    failed.fail_transport(ErrorCode::H3_INTERNAL_ERROR);
    assert!(!played.settle());
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_client_may_not_open_a_push_stream() {
    let mut played = played(Role::Server);
    // The type 0x01, Push ID 0 and the head of an empty HEADERS frame.
    let _push = played.peer_stream(&[0x01, 0x00, 0x01, 0x00]);
    assert!(played.settle());
    assert_eq!(
        played.closed_with(),
        Some(ErrorCode::H3_STREAM_CREATION_ERROR)
    );
}

#[test]
fn a_push_stream_is_h3_id_error_as_no_max_push_id_was_sent() {
    let mut played = played(Role::Client);
    // The type 0x01, Push ID 0 and the head of an empty HEADERS frame: the
    // start of a push stream is read to its first frame.
    let _push = played.peer_stream(&[0x01, 0x00, 0x01, 0x00]);
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_ID_ERROR));
}

#[test]
fn a_push_stream_that_ends_after_its_push_id_is_h3_id_error_too() {
    let mut played = played(Role::Client);
    let push = played.peer_stream(&[0x01, 0x00]);
    push.finish();
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_ID_ERROR));
}

#[test]
fn the_end_of_the_layer_ends_the_connection_without_an_error() {
    let mut played = played(Role::Server);
    played.settle();
    played.observer.reject_zero_rtt();
    assert!(played.settle());
    assert_eq!(played.observer.closed(), None);
    assert_eq!(
        played.end,
        Some(ConnectionEnd::LayerEnded {
            end: LayerEnd::ZeroRttRejected
        })
    );
}

#[test]
fn a_connection_closed_by_the_peer_ends_the_connection() {
    let (client_layer, server_layer) = memory_layers();
    let client_observer = client_layer.clone();
    let mut client = ConnectionDriver::new(client_layer, Role::Client);
    let mut server = ConnectionDriver::new(server_layer, Role::Server);
    settle(&mut [&mut client, &mut server]);
    // The client opens a second control stream whose first frame is not
    // SETTINGS. That frame is read before the stream is known to be a second
    // one, so the failure is the missing SETTINGS: the server closes, and the
    // client's layer ends with it.
    let raw = client_observer.open_unidirectional();
    raw.write(&[0x00, 0x07, 0x01, 0x08]);
    let ended = settle(&mut [&mut client, &mut server]);
    assert_eq!(
        ended,
        [
            Some(ConnectionEnd::LayerEnded {
                end: LayerEnd::ConnectionClosed
            }),
            Some(ConnectionEnd::Failed {
                error: ConnectionError::ControlStream {
                    code: ErrorCode::H3_MISSING_SETTINGS
                }
            }),
        ]
    );
    assert_eq!(
        client_observer.closed().map(|(_, code)| code),
        Some(ErrorCode::H3_MISSING_SETTINGS)
    );
}
