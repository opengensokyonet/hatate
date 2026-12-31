//! SETTINGS and GOAWAY between two connections (RFC 9114 §7.2.4, §5.2).
mod common;

use common::{CONTROL_WITH_SETTINGS, Connection, played, settle};
use hatate_connection::{
    HeadersFrame,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, SendGoawayError},
    test_support::memory_layers,
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId, registry::is_reserved};
use nitori_codec::EncodeInto as _;
use sakuya_var_int::VarInt;

/// The settings of HTTP/3 that a connection sends.
const OWN_SETTINGS: [u8; 10] = [0x01, 0x50, 0x00, 0x06, 0x80, 0x00, 0x40, 0x00, 0x07, 0x10];

/// Checks the type of the control stream and the SETTINGS frame that a
/// connection starts it with, the settings of HTTP/3 and one reserved
/// setting. Returns what follows them.
fn after_own_settings(wire: &[u8]) -> &[u8] {
    let [0x00, 0x04, length, rest @ ..] = wire else {
        panic!("no SETTINGS frame starts the control stream: {wire:?}");
    };
    // The length and the values here take one byte each.
    let (settings, rest) = rest.split_at(usize::from(*length));
    let reserved = settings.strip_prefix(&OWN_SETTINGS).expect("comes first");
    let (identifier, value) = reserved.split_at(1 << (reserved[0] >> 6));
    let identifier = identifier
        .iter()
        .skip(1)
        .fold(u64::from(identifier[0] & 0x3f), |read, byte| {
            read << 8 | u64::from(*byte)
        });
    assert!(
        is_reserved(VarInt::new(identifier).unwrap()),
        "{identifier}"
    );
    assert_eq!(value, [0x00]);
    rest
}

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
fn unselected_extended_connect_setting_is_ignored_on_both_roles() {
    for role in [Role::Client, Role::Server] {
        for value in [1, 2] {
            let mut played = played(role);
            // SETTINGS with QPACK_MAX_TABLE_CAPACITY 32, setting 0x08, and
            // QPACK_BLOCKED_STREAMS 4.
            let _peer_control =
                played.peer_stream(&[0x00, 0x04, 0x06, 0x01, 32, 0x08, value, 0x07, 4]);
            assert!(!played.settle(), "{role:?} closed on setting 0x08={value}");
            assert!(played.driver.peer_settings_received());
            let capacity = played.driver.peer_qpack_max_table_capacity().expect("sent");
            assert_eq!(capacity.value().get().get(), 32);
            let blocked = played.driver.peer_qpack_blocked_streams().expect("sent");
            assert_eq!(blocked.value().get().get(), 4);

            let control = played.peer.accept_unidirectional().expect("control");
            assert_eq!(after_own_settings(&control.read_available()), []);
            assert_eq!(played.closed_with(), None);
        }
    }
}

#[test]
fn a_base_client_writes_requests_before_and_after_the_ignored_setting() {
    use common::{open, request_headers, run};
    use iku_semantics::method::Method;

    let mut played = played(Role::Client);
    let client = played.driver.handle();
    assert!(!client.peer_settings_received());

    let control = played.peer_stream(&[0x00, 0x04, 0x02, 0x08]);
    for received in [false, true] {
        if received {
            control.write(&[0x01]);
        }
        assert!(!played.settle());
        assert_eq!(client.peer_settings_received(), received);
        run(
            &mut [&mut played.driver],
            vec![Box::pin(async {
                let (_reader, mut writer) = open(&client).await;
                HeadersFrame(&request_headers(Method::GET, "/", &[]))
                    .encode_into(&mut writer)
                    .await
                    .unwrap();
                writer.finish().unwrap();
            })],
        );
    }
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_connection_opens_its_control_and_qpack_streams_with_their_types() {
    let mut played = played(Role::Server);
    played.settle();
    let peer = &played.peer;
    let control = peer.accept_unidirectional().expect("the control stream");
    // The type 0x00, then SETTINGS: QPACK_MAX_TABLE_CAPACITY 4096 (in two
    // bytes), SETTINGS_MAX_FIELD_SECTION_SIZE 16384 (in four bytes, the
    // shortest), QPACK_BLOCKED_STREAMS 16 and a reserved setting.
    assert_eq!(after_own_settings(&control.read_available()), []);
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
        after_own_settings(&control.read_available()),
        [0x07, 0x01, 0x08]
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

/// An endpoint in `role` whose peer's control stream carries SETTINGS and then `frame`.
fn after_settings(role: Role, frame: &[u8]) -> common::Played {
    let mut played = played(role);
    let mut wire = CONTROL_WITH_SETTINGS.to_vec();
    wire.extend(frame);
    // Letting the stream go does not end it.
    let _control = played.peer_stream(&wire);
    played.settle();
    played
}

/// A client whose peer's control stream carries SETTINGS and then `frame`.
fn client_after_settings(frame: &[u8]) -> common::Played {
    after_settings(Role::Client, frame)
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
fn malformed_or_http2_settings_parameters_close_the_connection() {
    for role in [Role::Client, Role::Server] {
        // Identifiers reserved from HTTP/2 (RFC 9114 §7.2.4.1).
        for identifier in [0x02, 0x03, 0x04, 0x05] {
            let mut played = played(role);
            let _control = played.peer_stream(&[0x00, 0x04, 0x02, identifier, 0x00]);
            assert!(played.settle(), "{role:?} setting {identifier:#x}");
            assert_eq!(
                played.closed_with(),
                Some(ErrorCode::H3_SETTINGS_ERROR),
                "{role:?} setting {identifier:#x}"
            );
        }
        // A parameter cut off after its identifier (RFC 9114 §7.1).
        let mut played = played(role);
        let _control = played.peer_stream(&[0x00, 0x04, 0x01, 0x06]);
        assert!(played.settle(), "{role:?} truncated SETTINGS");
        assert_eq!(
            played.closed_with(),
            Some(ErrorCode::H3_FRAME_ERROR),
            "{role:?} truncated SETTINGS"
        );
    }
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
fn a_goaway_or_max_push_id_frame_whose_payload_is_not_one_integer_is_h3_frame_error() {
    // GOAWAY with an empty payload or trailing bytes (RFC 9114 §7.1, §7.2.6).
    for role in [Role::Client, Role::Server] {
        for frame in [&[0x07u8, 0x00][..], &[0x07u8, 0x02, 0x00, 0x00][..]] {
            let played = after_settings(role, frame);
            assert_eq!(
                played.closed_with(),
                Some(ErrorCode::H3_FRAME_ERROR),
                "{role:?} GOAWAY {frame:?}"
            );
        }
    }
    // MAX_PUSH_ID with an empty payload or trailing bytes (RFC 9114 §7.1, §7.2.7).
    for frame in [&[0x0du8, 0x00][..], &[0x0du8, 0x02, 0x00, 0x00][..]] {
        let played = after_settings(Role::Server, frame);
        assert_eq!(
            played.closed_with(),
            Some(ErrorCode::H3_FRAME_ERROR),
            "Server MAX_PUSH_ID {frame:?}"
        );
    }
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
        ConnectionChoices, ConnectionConfig, ConnectionCore, DynamicTablePolicy, InsertCandidate,
        QpackConfig,
        test_support::{MemoryLayer, memory_layers},
    };
    use nitori_bytes::AsBuf;

    // Custom ConnectionChoices relying on associated type default NameListPolicy,
    // without implementing Clone/Debug/PartialEq/Eq/Default on itself.
    struct DefaultPolicyChoices;
    impl ConnectionChoices for DefaultPolicyChoices {
        type Layer = MemoryLayer;
    }

    let cfg: ConnectionConfig<DefaultPolicyChoices> = ConnectionConfig::default();
    let _: &() = &cfg.qpack.decoder_origins;
    let cloned = cfg.clone();
    assert_eq!(cfg, cloned);
    assert!(!format!("{cfg:?}").is_empty());

    // Custom choices with a !Clone policy and capped encoder_table_capacity.
    struct NonClonePolicy;
    impl DynamicTablePolicy for NonClonePolicy {
        fn should_insert<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
            &mut self,
            _candidate: InsertCandidate<'_, N, V>,
        ) -> bool {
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
            decoder_origins: (),
        },
        reserved_values: Default::default(),
    };
    let mut driver =
        hatate_connection::ConnectionDriver::new(nitori_sync::Exclusive::new(ConnectionCore::<
            CustomChoices,
        >::with_config(
            client_layer,
            Role::Client,
            config,
        )))
        .unwrap();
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

#[test]
fn each_connection_owns_its_decoder_origins_until_its_tables_are_dropped() {
    use std::{cell::Cell, rc::Rc};

    use hatate_connection::{
        ConnectionChoices, ConnectionConfig, ConnectionCore, DecoderOriginsOf, EncoderEntryMeta,
        LayerChoices, NameListPolicy, QpackConfig, test_support::MemoryLayer,
    };
    use nitori_buffer::record_queue::ring::RingRecordQueue;

    // Construction with explicit state needs none of the configuration's
    // optional Clone, Default, Debug or comparison implementations.
    struct Origins(Rc<Cell<bool>>);
    impl hatate_connection::DecoderOrigins<()> for Origins {
        type Entry = ();
        type Line = ();
        type Capture = hatate_connection::RangesOnly;

        fn insert<S: AsRef<[u8]>>(&mut self, _: hatate_connection::Insertion<'_, S, (), ()>) {}

        fn field(&mut self, _: hatate_connection::DecodedField<'_, (), ()>) {}
    }

    impl Drop for Origins {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    struct Choices;
    impl ConnectionChoices for Choices {
        type Layer = MemoryLayer;
        type DecoderOrigins = Origins;
    }
    type Explicit =
        LayerChoices<MemoryLayer, NameListPolicy, RingRecordQueue<EncoderEntryMeta>, Origins>;

    fn config<T: ConnectionChoices<DecoderOrigins = Origins>>(
        dropped: &Rc<Cell<bool>>,
    ) -> ConnectionConfig<T>
    where
        T::EncoderPolicy: Default,
        T::ReservedValuePolicy: Default,
    {
        let decoder_origins: DecoderOriginsOf<T> = Origins(dropped.clone());
        ConnectionConfig {
            qpack: QpackConfig {
                encoder_table_capacity: VarInt::ZERO,
                encoder_policy: T::EncoderPolicy::default(),
                decoder_origins,
            },
            reserved_values: T::ReservedValuePolicy::default(),
        }
    }

    let (client, server) = memory_layers();
    let client_dropped = Rc::new(Cell::new(false));
    let server_dropped = Rc::new(Cell::new(false));
    let client =
        ConnectionCore::<Choices>::with_config(client, Role::Client, config(&client_dropped));
    let server =
        ConnectionCore::<Explicit>::with_config(server, Role::Server, config(&server_dropped));
    assert!(!client_dropped.get() && !server_dropped.get());
    drop(client);
    assert!(client_dropped.get());
    assert!(!server_dropped.get());
    drop(server);
    assert!(server_dropped.get());
}

#[test]
fn encoder_table_storage_chosen_by_the_choices_is_built_for_the_negotiated_capacity() {
    use core::{
        future::Future,
        pin::Pin,
        task::{Context, Poll, Waker},
    };
    use hatate_connection::{
        ConnectionChoices, ConnectionConfig, ConnectionCore, EncoderEntryMeta, LayerChoices,
        NameListPolicy, QpackConfig,
        test_support::{MemoryLayer, memory_layers},
    };
    use nitori_buffer::record_queue::{block::BlockRecordQueue, boxed::BoxedRecordQueue};

    // A host names the storage in its own choices, or as the third parameter
    // of `LayerChoices`.
    struct BoxedChoices;
    impl ConnectionChoices for BoxedChoices {
        type Layer = MemoryLayer;
        type EncoderTableStorage = BoxedRecordQueue<EncoderEntryMeta>;
    }
    type BlockChoices =
        LayerChoices<MemoryLayer, NameListPolicy, BlockRecordQueue<EncoderEntryMeta, 1024>>;

    fn written_by_the_encoder<T: ConnectionChoices<Layer = MemoryLayer>>(
        config: ConnectionConfig<T>,
    ) -> Vec<u8> {
        let (client_layer, server_layer) = memory_layers();
        let mut driver = hatate_connection::ConnectionDriver::new(nitori_sync::Exclusive::new(
            ConnectionCore::<T>::with_config(client_layer, Role::Client, config),
        ))
        .unwrap();
        let control = server_layer.open_unidirectional();
        control.write(&[0x00, 0x04, 0x03, 0x01, 0x40, 0xdc]);
        for _ in 0..30 {
            let polled = Pin::new(&mut driver).poll(&mut Context::from_waker(Waker::noop()));
            assert_eq!(polled, Poll::Pending);
        }
        let _local_control = server_layer.accept_unidirectional().expect("control");
        let local_encoder = server_layer.accept_unidirectional().expect("encoder");
        local_encoder.read_available()
    }

    let qpack = || QpackConfig {
        encoder_table_capacity: VarInt::from_u32(2048),
        encoder_policy: NameListPolicy::default(),
        decoder_origins: (),
    };
    // The negotiated capacity is min(220, 2048) = 220, as SetDynamicTableCapacity(220).
    let expected = [0x02, 0x3f, 0xbd, 0x01];
    assert_eq!(
        written_by_the_encoder::<BoxedChoices>(ConnectionConfig {
            qpack: qpack(),
            reserved_values: Default::default(),
        }),
        expected
    );
    assert_eq!(
        written_by_the_encoder::<BlockChoices>(ConnectionConfig {
            qpack: qpack(),
            reserved_values: Default::default(),
        }),
        expected
    );
}

#[test]
fn encoder_table_storage_chosen_by_the_choices_holds_the_inserted_entries() {
    use std::{
        cell::RefCell,
        rc::Rc,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use common::{
        Connection, Task, accept, poll_once, read_all, response_headers,
        spy::{SpyLayer, decode_encoder_instructions, first_headers_prefix_and_lines, make_req},
        yield_now,
    };
    use hatate_connection::{
        ConnectionConfig, ConnectionCore, ConnectionDriver, ConnectionHandle, EncoderEntryMeta,
        LayerChoices, NameListPolicy, QpackConfig, quic::BidirectionalStream,
    };
    use hatate_qpack::{
        encoder_instruction::EncoderInstruction,
        field_line::{FieldLine as WireFieldLine, TableIndex},
    };
    use iku_semantics::field::FieldIndexing;
    use nitori_buffer::record_queue::{
        IndexedRecordQueue, Record, RecordPushError, RecordQueue, RecordWriter, WithByteCapacity,
        ring::RingRecordQueue,
    };

    static PUSHES: AtomicUsize = AtomicUsize::new(0);
    static READS: AtomicUsize = AtomicUsize::new(0);

    /// A ring that counts the records it takes in and gives out by position,
    /// to show that the encoder keeps its entries in the queue the choices
    /// name.
    struct Watched(RingRecordQueue<EncoderEntryMeta>);

    impl WithByteCapacity for Watched {
        fn with_byte_capacity(byte_capacity: usize) -> Self {
            Self(RingRecordQueue::with_byte_capacity(byte_capacity))
        }
    }

    impl RecordQueue for Watched {
        type Meta = EncoderEntryMeta;
        type Owned = <RingRecordQueue<EncoderEntryMeta> as RecordQueue>::Owned;

        fn push_with<F: FnOnce(&mut RecordWriter<'_>)>(
            &mut self,
            meta: EncoderEntryMeta,
            len: usize,
            fill: F,
        ) -> Result<(), RecordPushError<EncoderEntryMeta>> {
            let pushed = self.0.push_with(meta, len, fill);
            if pushed.is_ok() {
                PUSHES.fetch_add(1, Ordering::Relaxed);
            }
            pushed
        }

        fn pop_front(&mut self) -> Option<Record<EncoderEntryMeta, Self::Owned>> {
            self.0.pop_front()
        }

        fn discard_front(&mut self) -> Option<EncoderEntryMeta> {
            self.0.discard_front()
        }

        fn fits_after_discard_front(&self, count: usize, len: usize) -> bool {
            self.0.fits_after_discard_front(count, len)
        }

        fn len(&self) -> usize {
            self.0.len()
        }

        fn held_bytes(&self) -> usize {
            self.0.held_bytes()
        }
    }

    impl IndexedRecordQueue for Watched {
        type RecordBytes<'a> =
            <RingRecordQueue<EncoderEntryMeta> as IndexedRecordQueue>::RecordBytes<'a>;

        fn get(&self, index: usize) -> Option<Record<&EncoderEntryMeta, Self::RecordBytes<'_>>> {
            READS.fetch_add(1, Ordering::Relaxed);
            self.0.get(index)
        }

        fn meta_mut(&mut self, index: usize) -> Option<&mut EncoderEntryMeta> {
            self.0.meta_mut(index)
        }
    }

    type WatchedChoices = LayerChoices<SpyLayer, NameListPolicy, Watched>;
    type ClientShared = Rc<RefCell<ConnectionCore<WatchedChoices>>>;

    let (client_layer, server_layer) = memory_layers();
    let client_spy = SpyLayer::new(client_layer);
    let config: ConnectionConfig<WatchedChoices> = ConnectionConfig {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::from_u32(4096),
            encoder_policy: NameListPolicy::default(),
            decoder_origins: (),
        },
        reserved_values: Default::default(),
    };
    let shared: ClientShared = Rc::new(RefCell::new(ConnectionCore::with_config(
        client_spy.clone(),
        Role::Client,
        config,
    )));
    let mut client_driver = ConnectionDriver::new(shared.clone()).unwrap();
    let client = ConnectionHandle::new(shared.clone()).unwrap();
    let mut server_connection = Connection::new(server_layer, Role::Server);
    let server = server_connection.handle();

    let first = make_req(
        "/1",
        &[("user-agent", "storage-probe", FieldIndexing::Allow)],
    );
    let second = make_req(
        "/2",
        &[("user-agent", "storage-probe", FieldIndexing::Allow)],
    );
    let mut ids = Vec::new();
    let mut readers = Vec::new();
    let mut tasks: Vec<Task<'_>> = vec![
        Box::pin(async {
            for _ in 0..2 {
                let (mut reader, mut writer) = accept(&server).await;
                let _ = read_all(&mut reader).await;
                HeadersFrame(&response_headers(200, &[]))
                    .encode_into(&mut writer)
                    .await
                    .unwrap();
                writer.finish().unwrap();
            }
        }),
        Box::pin(async {
            // SETTINGS and SetDynamicTableCapacity are exchanged first
            for _ in 0..8 {
                yield_now().await;
            }
            for request in [&first, &second] {
                let BidirectionalStream { receive, send } = client.open_request().await.unwrap();
                let mut send = send;
                ids.push(send.id());
                readers.push(receive);
                HeadersFrame(request)
                    .encode_into(send.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                send.take::<hatate_connection::Http>()
                    .value
                    .finish()
                    .unwrap();
                // the decoder acknowledges what the first request inserted
                for _ in 0..12 {
                    yield_now().await;
                }
            }
        }),
    ];
    for _ in 0..400 {
        let _ = poll_once(&mut client_driver);
        let _ = poll_once(&mut server_connection);
        tasks.retain_mut(|task| poll_once(task).is_pending());
        if tasks.is_empty() {
            break;
        }
    }
    assert!(tasks.is_empty(), "{} tasks are stuck", tasks.len());
    drop(tasks);

    // the first request inserted its `:authority` and its `user-agent` into the
    // storage the choices name, and the second inserted nothing
    let instructions =
        decode_encoder_instructions(&client_spy.encoder_bytes()[1..], VarInt::from_u32(4096));
    assert_eq!(instructions.len(), 3, "{instructions:?}");
    assert!(matches!(
        instructions[1..],
        [
            EncoderInstruction::InsertWithNameReference(_),
            EncoderInstruction::InsertWithNameReference(_)
        ]
    ));
    assert_eq!(PUSHES.load(Ordering::Relaxed), 2);
    // and the second refers to that entry, which the encoder found in it
    assert!(READS.load(Ordering::Relaxed) > 0);
    let (prefix, _) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[0]));
    assert_eq!(prefix.encoded_insert_count().value().get(), 0);
    let (prefix, lines) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[1]));
    assert!(prefix.encoded_insert_count().value().get() > 0);
    assert!(matches!(
        lines.last(),
        Some(WireFieldLine::Indexed {
            index: TableIndex::Relative { .. }
        })
    ));
}
