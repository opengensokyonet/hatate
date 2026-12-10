//! SETTINGS and GOAWAY between two connections (RFC 9114 §7.2.4, §5.2).
mod common;

use common::{CONTROL_WITH_SETTINGS, Connection, played, settle};
use hatate_connection::{
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, SendGoawayError},
    test_support::memory_layers,
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use sakuya_var_int::VarInt;

/// The type of the control stream and the SETTINGS frame a connection
/// starts it with.
const CONTROL_START: [u8; 13] = [
    0x00, 0x04, 0x0a, 0x01, 0x50, 0x00, 0x06, 0x80, 0x00, 0x40, 0x00, 0x07, 0x10,
];

fn id(value: u32) -> GoawayId {
    GoawayId::new(VarInt::from_u32(value))
}

#[test]
fn the_settings_of_two_connections_arrive_at_each_other() {
    let (client_layer, server_layer) = memory_layers();
    let (client_observer, server_observer) = (client_layer.clone(), server_layer.clone());
    let mut client = Connection::new(client_layer, Role::Client);
    let mut server = Connection::new(server_layer, Role::Server);
    assert_eq!(settle(&mut [&mut client, &mut server]), [None, None]);
    for driver in [&mut client, &mut server] {
        assert!(driver.peer_settings_received());
        // SETTINGS_QPACK_MAX_TABLE_CAPACITY is sent as 4096,
        // SETTINGS_QPACK_BLOCKED_STREAMS as 16, and
        // SETTINGS_MAX_FIELD_SECTION_SIZE as 16384.
        let capacity = driver.peer_qpack_max_table_capacity().expect("sent");
        assert_eq!(capacity.value().get().get(), 4096);
        let blocked = driver.peer_qpack_blocked_streams().expect("sent");
        assert_eq!(blocked.value().get().get(), 16);
        let maximum = driver.peer_max_field_section_size().expect("sent");
        assert_eq!(maximum.value().get().get(), 16384);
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
    // The type 0x00, then SETTINGS of length 10: QPACK_MAX_TABLE_CAPACITY
    // 4096 (in two bytes), SETTINGS_MAX_FIELD_SECTION_SIZE 16384 (in four
    // bytes, the shortest) and QPACK_BLOCKED_STREAMS 16.
    assert_eq!(control.read_available(), CONTROL_START);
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
    let mut client = Connection::new(client_layer, Role::Client);
    let mut server = Connection::new(server_layer, Role::Server);
    settle(&mut [&mut client, &mut server]);
    server.send_goaway(id(8)).unwrap();
    settle(&mut [&mut client, &mut server]);
    assert_eq!(client.peer_goaway(), Some(id(8)));
    // A later frame may lower the identifier.
    server.send_goaway(id(4)).unwrap();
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

#[test]
fn only_the_goaway_frame_asked_for_last_is_sent() {
    let mut played = played(Role::Server);
    // Asked for before the control stream is open to take either.
    played.driver.send_goaway(id(12)).unwrap();
    played.driver.send_goaway(id(8)).unwrap();
    played.settle();
    let control = played
        .peer
        .accept_unidirectional()
        .expect("the control stream");
    assert_eq!(
        control.read_available(),
        [CONTROL_START.as_slice(), &[0x07, 0x01, 0x08]].concat()
    );
}

#[test]
fn a_goaway_frame_asked_for_may_not_raise_the_identifier() {
    let mut played = played(Role::Server);
    played.driver.send_goaway(id(8)).unwrap();
    assert_eq!(
        played.driver.send_goaway(id(12)),
        Err(SendGoawayError::Increased {
            previous: id(8),
            requested: id(12)
        })
    );
    // The same identifier, and a lower one, are no rise.
    played.driver.send_goaway(id(8)).unwrap();
    played.driver.send_goaway(id(4)).unwrap();
    played.settle();
    let control = played
        .peer
        .accept_unidirectional()
        .expect("the control stream");
    assert_eq!(control.read_available().last(), Some(&0x04));
}

#[test]
fn a_server_names_a_request_stream_in_a_goaway_frame_and_a_client_a_push_id() {
    let server = played(Role::Server);
    assert_eq!(
        server.driver.send_goaway(id(6)),
        Err(SendGoawayError::NotRequestStream { id: id(6) })
    );
    let client = played(Role::Client);
    client.driver.send_goaway(id(6)).unwrap();
}

#[test]
fn a_goaway_frame_is_refused_once_the_connection_ended() {
    let mut played = played(Role::Server);
    played.settle();
    let control = played
        .peer
        .accept_unidirectional()
        .expect("the control stream");
    let written = control.read_available();
    // The first frame of the peer's control stream is not SETTINGS.
    let _peer_control = played.peer_stream(&[0x00, 0x07, 0x01, 0x08]);
    assert!(played.settle());
    assert_eq!(
        played.driver.send_goaway(id(4)),
        Err(ConnectionEndedError {
            end: ConnectionEnd::Failed {
                error: ConnectionError::ControlStream {
                    code: ErrorCode::H3_MISSING_SETTINGS
                }
            }
        }
        .into())
    );
    played.settle();
    assert_eq!(
        control.read_available(),
        [] as [u8; 0],
        "nothing more after {written:?}"
    );
}

#[test]
fn a_client_goaway_frame_names_a_push_id_and_is_kept_by_a_server() {
    let mut played = played(Role::Server);
    let mut wire = CONTROL_WITH_SETTINGS.to_vec();
    // GOAWAY with the Push ID 3, which is no request stream.
    wire.extend([0x07, 0x01, 0x03]);
    let _control = played.peer_stream(&wire);
    assert!(!played.settle());
    assert_eq!(played.driver.peer_goaway(), Some(id(3)));
    assert_eq!(played.closed_with(), None);
}

/// A client whose peer's control stream carries SETTINGS and then `frame`.
fn client_after_settings(frame: &[u8]) -> common::Played {
    let mut played = played(Role::Client);
    let mut wire = CONTROL_WITH_SETTINGS.to_vec();
    wire.extend(frame);
    // Letting the stream go does not end it.
    let _control = played.peer_stream(&wire);
    played.settle();
    played
}

#[test]
fn a_max_push_id_frame_to_a_client_is_h3_frame_unexpected() {
    let played = client_after_settings(&[0x0d, 0x01, 0x04]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn a_second_settings_frame_is_h3_frame_unexpected() {
    let played = client_after_settings(&[0x04, 0x00]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn a_settings_identifier_that_repeats_is_h3_settings_error() {
    let mut played = played(Role::Client);
    // SETTINGS of length 4: SETTINGS_QPACK_MAX_TABLE_CAPACITY twice.
    let _control = played.peer_stream(&[0x00, 0x04, 0x04, 0x01, 0x00, 0x01, 0x00]);
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_SETTINGS_ERROR));
}

#[test]
fn a_data_frame_or_an_http2_frame_on_the_control_stream_is_h3_frame_unexpected() {
    // DATA (0x00), and the HTTP/2 PRIORITY (0x02), PING (0x06),
    // WINDOW_UPDATE (0x08) and CONTINUATION (0x09), with empty payloads.
    for frame_type in [0x00, 0x02, 0x06, 0x08, 0x09] {
        let played = client_after_settings(&[frame_type, 0x00]);
        assert_eq!(
            played.closed_with(),
            Some(ErrorCode::H3_FRAME_UNEXPECTED),
            "frame type {frame_type:#x}"
        );
    }
}

#[test]
fn a_cancel_push_frame_whose_payload_is_not_a_push_id_is_h3_frame_error() {
    // CANCEL_PUSH with an empty payload.
    let played = client_after_settings(&[0x03, 0x00]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_ERROR));
}

#[test]
fn the_failure_that_ended_the_connection_is_what_it_completes_with() {
    let mut played = played(Role::Client);
    let _control = played.peer_stream(&[0x00, 0x07, 0x01, 0x08]);
    assert!(played.settle());
    assert_eq!(
        played.end,
        Some(ConnectionEnd::Failed {
            error: ConnectionError::ControlStream {
                code: ErrorCode::H3_MISSING_SETTINGS
            }
        })
    );
}

#[test]
fn peer_qpack_capacity_triggers_set_dynamic_table_capacity_on_encoder_stream() {
    let mut played = played(Role::Client);
    // Peer control stream with SETTINGS_QPACK_MAX_TABLE_CAPACITY = 220.
    let _control = played.peer_stream(&[0x00, 0x04, 0x03, 0x01, 0x40, 0xdc]);
    played.settle();
    let _local_control = played.peer.accept_unidirectional().expect("control");
    let local_encoder = played.peer.accept_unidirectional().expect("encoder");
    // Stream type 0x02 followed by SetDynamicTableCapacity(220) = [0x3f, 0xbd, 0x01].
    assert_eq!(local_encoder.read_available(), [0x02, 0x3f, 0xbd, 0x01]);
}

#[test]
fn custom_connection_choices_and_non_clone_policy_config_work() {
    use core::{
        future::Future,
        pin::Pin,
        task::{Context, Poll, Waker},
    };
    use hatate_connection::{
        ConnectionChoices, ConnectionConfig, ConnectionDriver, DynamicTablePolicy, InsertCandidate,
        QpackConfig,
        test_support::{MemoryLayer, memory_layers},
    };

    // Custom ConnectionChoices relying on associated type default NameListPolicy,
    // without implementing Clone/Debug/PartialEq/Eq/Default on itself.
    struct DefaultPolicyChoices;
    impl ConnectionChoices for DefaultPolicyChoices {
        type Layer = MemoryLayer;
    }

    let cfg: ConnectionConfig<DefaultPolicyChoices> = ConnectionConfig::default();
    let cloned = cfg.clone();
    assert_eq!(cfg, cloned);
    assert!(!format!("{cfg:?}").is_empty());

    // Custom choices with a !Clone policy and capped encoder_table_capacity.
    struct NonClonePolicy;
    impl DynamicTablePolicy for NonClonePolicy {
        fn should_insert(&mut self, _candidate: InsertCandidate<'_>) -> bool {
            false
        }
    }
    struct CustomChoices;
    impl ConnectionChoices for CustomChoices {
        type Layer = MemoryLayer;
        type EncoderPolicy = NonClonePolicy;
    }

    let (client_layer, server_layer) = memory_layers();
    let config = ConnectionConfig::<CustomChoices> {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::from_u32(128),
            encoder_policy: NonClonePolicy,
        },
    };
    let mut driver =
        ConnectionDriver::<CustomChoices>::with_config(client_layer, Role::Client, config);
    let control = server_layer.open_unidirectional();
    control.write(&[0x00, 0x04, 0x03, 0x01, 0x40, 0xdc]);
    for _ in 0..30 {
        let polled = Pin::new(&mut driver).poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(polled, Poll::Pending);
    }
    let _local_control = server_layer.accept_unidirectional().expect("control");
    let local_encoder = server_layer.accept_unidirectional().expect("encoder");
    // Negotiated capacity = min(220, 128) = 128 -> SetDynamicTableCapacity(128) = [0x3f, 0x61].
    assert_eq!(local_encoder.read_available(), [0x02, 0x3f, 0x61]);
}
