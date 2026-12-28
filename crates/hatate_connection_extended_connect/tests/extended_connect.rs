#[path = "extended_connect/advertisement.rs"]
mod advertisement;
#[path = "extended_connect/hooks.rs"]
mod hooks;
#[path = "extended_connect/tunnel.rs"]
mod tunnel;
#[path = "extended_connect/waiting.rs"]
mod waiting;

use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll, Waker},
};

use hatate_connection::{
    ConnectionComposition, ConnectionConfig, ConnectionDriver, ConnectionHandle, HeadersFrame,
    Http, LayerChoices, PseudoHeaders, ReadRequestStreamError, RequestStreamFrame,
    SharedConnectionDriver, WriteRequestStreamError,
    error::MalformedMessageError,
    quic::BidirectionalStream,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_connection_extended_connect::{
    ConnectProtocolExt as _, Headers, Part, Settings, headers_from_request, into_request,
};
use hatate_qpack::{
    field_line::FieldLine as WireFieldLine,
    integer::{PrefixedField, PrefixedInt},
    section::{FieldSectionPayload, SectionPrefix},
    string_literal::StringLiteral,
};
use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{Frame, HeadersFrameType},
    settings::codec::SettingParameter,
};
use hatate_wire_extended_connect::EnableConnectProtocol;
use iku_semantics::{
    field::{FieldIndexing, FieldLine, FieldName, FieldSection, FieldValue, WithIndexing},
    head::RequestControl as _,
    method::Method,
    protocol::Protocol,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_codec::{
    EncodeInto as _,
    host::{DecodeHostExt as _, EncodeHostExt as _},
};
use nitori_driver::nitori_hetero::{
    list::list,
    sum::{Sum2, Sum4},
};

/// HTTP/3 with extended CONNECT on the in-memory layer.
struct Selected;
hatate_connection::composition!(impl for Selected: LayerChoices<MemoryLayer>, [Http, Part]);

type Shared<T> = Rc<RefCell<ConnectionDriver<T>>>;

fn share<T: ConnectionComposition>(
    driver: ConnectionDriver<T>,
) -> (
    SharedConnectionDriver<Shared<T>>,
    ConnectionHandle<Shared<T>>,
) {
    let shared = Rc::new(RefCell::new(driver));
    (
        SharedConnectionDriver::new(shared.clone()),
        ConnectionHandle::new(shared),
    )
}

fn drive<T: ConnectionComposition, F: Future>(
    drivers: &mut [&mut SharedConnectionDriver<Shared<T>>],
    task: F,
) -> F::Output {
    let mut task = pin!(task);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100 {
        for driver in &mut *drivers {
            assert!(Pin::new(&mut **driver).poll(&mut cx).is_pending());
        }
        if let Poll::Ready(result) = task.as_mut().poll(&mut cx) {
            return result;
        }
    }
    panic!("the operation did not complete");
}

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

fn extended(authority: &[u8]) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(
            iku_pseudo_headers_extended_connect::ExtendedConnect {
                method_indexing: FieldIndexing::Allow,
                protocol: allow(Protocol::from_static("websocket").unwrap()),
                scheme: allow(Scheme::HTTPS),
                authority: Some(allow(Authority::new(authority).unwrap())),
                path: allow(PathAndQuery::from_static("/chat").unwrap()),
            },
        )),
        fields: FieldSection::new(),
    }
}

fn ordinary() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V0(
            hatate_connection::RequestPseudoHeaders::Standard {
                method: allow(Method::GET),
                scheme: allow(Scheme::HTTPS),
                authority: Some(allow(Authority::new(b"example.com").unwrap())),
                path: allow(PathAndQuery::ROOT),
            },
        )),
        fields: FieldSection::new(),
    }
}

fn extended_setting(peer: &MemoryLayer) -> Option<u64> {
    let control = peer.accept_unidirectional().unwrap().read_available();
    let [0x00, 0x04, len, payload @ ..] = control.as_slice() else {
        panic!("expected the control stream and its initial SETTINGS");
    };
    assert_eq!(usize::from(*len), payload.len());
    let mut payload = payload;
    let mut result = None;
    while !payload.is_empty() {
        let parameter = payload.sync_decode_unpin::<SettingParameter>().unwrap();
        if parameter.identifier.value.get().get() == 0x08 {
            assert!(result.replace(parameter.value.value.get().get()).is_none());
        }
    }
    result
}

fn wire_headers(lines: &[(&[u8], &[u8])]) -> Vec<u8> {
    let zero = PrefixedField::shortest(PrefixedInt::from(0u8));
    let prefix = SectionPrefix::new(zero, false, zero).unwrap();
    let lines = lines
        .iter()
        .map(|&(name, value)| WireFieldLine::LiteralWithLiteralName {
            never_index: false,
            name: StringLiteral::<_, &[u8]>::raw(name).unwrap(),
            value: StringLiteral::<_, &[u8]>::raw(value).unwrap(),
        });
    let payload = FieldSectionPayload::new(prefix, lines).unwrap();
    let frame = Frame::new(HeadersFrameType, payload).unwrap();
    let mut wire = Vec::new();
    wire.sync_encode_unpin(frame).unwrap();
    wire
}

const WEBSOCKET: &[(&[u8], &[u8])] = &[
    (b":method", b"CONNECT"),
    (b":protocol", b"websocket"),
    (b":scheme", b"https"),
    (b":path", b"/chat"),
    (b":authority", b"server.example.com"),
    (b"sec-websocket-version", b"13"),
];

#[test]
fn incomplete_setting_defers_extended_connect_without_writing_and_the_same_stream_retries() {
    let (client, peer) = memory_layers();
    let (mut driver, handle) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
    let control = peer.open_unidirectional();
    control.write(&[0x00, 0x04, 0x02, 0x08]);
    let BidirectionalStream {
        receive: _reader,
        send: mut writer,
    } = drive(&mut [&mut driver], handle.open_request()).unwrap();
    let raw = peer.accept_bidirectional().unwrap();

    assert!(!handle.peer_settings_received());
    assert!(handle.peer_enable_connect_protocol().is_none());
    let refused = drive(
        &mut [&mut driver],
        HeadersFrame(extended(b"example.com"))
            .encode_into(writer.part_mut::<hatate_connection::Http>()),
    );
    assert!(
        matches!(refused, Err(WriteRequestStreamError::SettingsPending)),
        "{refused:?}"
    );
    assert!(raw.receive.read_available().is_empty());

    control.write(&[0x01]);
    let ready = poll_fn(|_| match handle.peer_enable_connect_protocol() {
        Some(setting) => Poll::Ready(setting),
        None => Poll::Pending,
    });
    assert!(drive(&mut [&mut driver], ready).enabled());
    assert!(handle.peer_settings_received());
    let sent = into_request(extended(b"example.com")).unwrap();
    let headers = headers_from_request(&sent);
    assert!(matches!(
        &headers.pseudo,
        PseudoHeaders::Request(Sum2::V1(_))
    ));
    drive(
        &mut [&mut driver],
        HeadersFrame(&headers).encode_into(writer.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    writer
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();

    let wire = raw.receive.read_available();
    let [0x01, len, payload @ ..] = wire.as_slice() else {
        panic!("expected one initial HEADERS frame");
    };
    assert_eq!(usize::from(*len), payload.len());
    let mut payload = payload;
    // The peer advertised no dynamic-table capacity.
    let prefix = payload.sync_decode_unpin::<SectionPrefix>().unwrap();
    assert_eq!(prefix.encoded_insert_count().value().get(), 0);

    let (source, server) = memory_layers();
    let (mut driver, handle) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
    let stream = source.open_bidirectional();
    stream.send.write(&wire);
    stream.send.end();
    let BidirectionalStream {
        receive: mut reader,
        send: _writer,
    } = drive(&mut [&mut driver], handle.accept_request()).unwrap();
    let received = drive(&mut [&mut driver], async {
        let Some(RequestStreamFrame::Headers(Ok(headers))) = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("expected extended CONNECT HEADERS");
        };
        assert!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
                .is_none()
        );
        into_request(headers).unwrap()
    });
    assert_eq!(received, sent);
}

#[test]
fn absent_or_disabled_setting_rejects_without_writing_and_allows_get_on_the_same_stream() {
    for (wire, enabled) in [
        (&[0x00, 0x04, 0x00][..], None),
        (&[0x00, 0x04, 0x02, 0x08, 0x00][..], Some(false)),
    ] {
        let (client, peer) = memory_layers();
        let (mut driver, handle) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
        let control = peer.open_unidirectional();
        control.write(wire);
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
        assert_eq!(
            handle
                .peer_enable_connect_protocol()
                .map(|setting| setting.enabled()),
            enabled
        );

        let BidirectionalStream {
            receive: _reader,
            send: mut writer,
        } = drive(&mut [&mut driver], handle.open_request()).unwrap();
        let raw = peer.accept_bidirectional().unwrap();
        let refused = drive(
            &mut [&mut driver],
            HeadersFrame(extended(b"example.com"))
                .encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
        assert!(
            matches!(
                refused,
                Err(WriteRequestStreamError::ExtendedConnectNotEnabled)
            ),
            "{refused:?}"
        );
        assert!(raw.receive.read_available().is_empty());

        drive(
            &mut [&mut driver],
            HeadersFrame(ordinary()).encode_into(writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        writer
            .take::<hatate_connection::Http>()
            .value
            .finish()
            .unwrap();
        assert_eq!(raw.receive.read_available().first(), Some(&0x01));
        assert_eq!(peer.closed(), None);
    }
}

#[test]
fn invalid_or_repeated_setting_is_a_connection_error() {
    for wire in [
        &[0x00, 0x04, 0x02, 0x08, 0x02][..],
        &[0x00, 0x04, 0x04, 0x08, 0x01, 0x08, 0x01][..],
    ] {
        let (client, peer) = memory_layers();
        let observer = client.clone();
        let (mut driver, _handle) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
        let control = peer.open_unidirectional();
        control.write(wire);
        let mut cx = Context::from_waker(Waker::noop());
        let ended = (0..100).any(|_| Pin::new(&mut driver).poll(&mut cx).is_ready());
        assert!(
            ended,
            "invalid SETTINGS did not end the connection: {wire:?}"
        );
        assert_eq!(
            observer.closed(),
            Some((true, ErrorCode::H3_SETTINGS_ERROR))
        );
    }
}

#[test]
fn default_server_advertises_and_a_configured_client_does_not() {
    let (server, peer) = memory_layers();
    let (mut driver, _handle) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
    drive(&mut [&mut driver], async {});
    assert_eq!(extended_setting(&peer), Some(1));

    let (client, peer) = memory_layers();
    let (mut driver, _handle) = share(ConnectionDriver::<Selected>::with_settings(
        client,
        Role::Client,
        ConnectionConfig::default(),
        hatate_connection::protocol::PartLocals(list![(), Settings::default()]),
    ));
    drive(&mut [&mut driver], async {});
    assert_eq!(extended_setting(&peer), None);
}

#[test]
fn the_slot_of_the_part_decides_what_each_role_sends() {
    let sent = |role, setting: Option<bool>| {
        let (local, peer) = memory_layers();
        let (mut driver, _handle) = share(ConnectionDriver::<Selected>::with_settings(
            local,
            role,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                Settings {
                    enable_connect_protocol: setting.map(EnableConnectProtocol::new),
                }
            ]),
        ));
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
        let (mut driver, handle) = share(ConnectionDriver::<Selected>::with_settings(
            server,
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                Settings {
                    enable_connect_protocol: advertised.map(EnableConnectProtocol::new),
                }
            ]),
        ));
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

#[test]
fn raw_websocket_request_preserves_protocol_target_and_regular_field() {
    let (peer, server) = memory_layers();
    let (mut driver, handle) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
    drive(&mut [&mut driver], async {});
    let raw = peer.open_bidirectional();
    raw.send.write(&wire_headers(WEBSOCKET));
    raw.send.end();
    let BidirectionalStream {
        receive: mut reader,
        send: _writer,
    } = drive(&mut [&mut driver], handle.accept_request()).unwrap();
    let request = drive(&mut [&mut driver], async {
        let Some(RequestStreamFrame::Headers(Ok(headers))) = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("expected request HEADERS");
        };
        assert!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
                .is_none()
        );
        into_request(headers).unwrap()
    });
    assert_eq!(request.method(), &Method::CONNECT);
    let Sum4::V3(control) = &request.control else {
        panic!("expected extended CONNECT control");
    };
    assert_eq!(control.protocol.value.as_bytes(), b"websocket");
    let target = control.target();
    assert_eq!(target.scheme.value.as_bytes(), b"https");
    assert_eq!(
        target.authority.unwrap().value.host_bytes(),
        b"server.example.com"
    );
    assert_eq!(target.path_and_query.value.as_bytes(), b"/chat");
    let field = request.fields.iter().next().unwrap();
    assert_eq!(field.name.as_bytes(), b"sec-websocket-version");
    assert_eq!(field.value.as_bytes(), b"13");
    assert_eq!(request.fields.len(), 1);
}

#[test]
fn selected_peers_round_trip_extended_indexing_and_ordinary_requests_on_one_connection() {
    let (client, server) = memory_layers();
    let (mut client, client_handle) =
        share(ConnectionDriver::<Selected>::new(client, Role::Client));
    let (mut server, server_handle) =
        share(ConnectionDriver::<Selected>::new(server, Role::Server));
    let drivers = &mut [&mut client, &mut server];
    drive(
        drivers,
        poll_fn(|_| {
            if client_handle.peer_settings_received() && server_handle.peer_settings_received() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    );
    assert!(
        client_handle
            .peer_enable_connect_protocol()
            .unwrap()
            .enabled()
    );
    assert!(server_handle.peer_enable_connect_protocol().is_none());

    let mut headers = extended(b"Server.Example.COM");
    let PseudoHeaders::Request(Sum2::V1(pseudo)) = &mut headers.pseudo else {
        panic!("expected extended CONNECT pseudo-headers");
    };
    pseudo.method_indexing = FieldIndexing::Never;
    pseudo.protocol.indexing = FieldIndexing::Never;
    pseudo.authority.as_mut().unwrap().indexing = FieldIndexing::Never;
    pseudo.path.indexing = FieldIndexing::Never;
    headers.fields.append(FieldLine::with_default_indexing(
        FieldName::from_static("sec-websocket-version").unwrap(),
        FieldValue::from_static("13").unwrap(),
    ));
    let sent = into_request(headers).unwrap();
    let headers = headers_from_request(&sent);
    let PseudoHeaders::Request(Sum2::V1(pseudo)) = &headers.pseudo else {
        panic!("expected extended CONNECT pseudo-headers");
    };
    assert_eq!(
        pseudo.authority.as_ref().unwrap().value.host_bytes(),
        b"Server.Example.COM"
    );

    for (headers, expected) in [
        (headers, sent),
        (ordinary(), into_request(ordinary()).unwrap()),
    ] {
        let BidirectionalStream {
            receive: _answer,
            send: mut writer,
        } = drive(drivers, client_handle.open_request()).unwrap();
        drive(
            drivers,
            HeadersFrame(headers).encode_into(writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        writer
            .take::<hatate_connection::Http>()
            .value
            .finish()
            .unwrap();
        let BidirectionalStream {
            receive: mut reader,
            send: _response,
        } = drive(drivers, server_handle.accept_request()).unwrap();
        let received = drive(drivers, async {
            let Some(RequestStreamFrame::Headers(Ok(headers))) = reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("expected request HEADERS");
            };
            assert!(
                reader
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
                    .await
                    .unwrap()
                    .is_none()
            );
            into_request(headers).unwrap()
        });
        assert_eq!(received, expected);
        if let Sum4::V3(control) = received.control {
            assert_eq!(
                control.target().authority.unwrap().value.host_bytes(),
                b"server.example.com"
            );
        }
    }
}

#[test]
fn malformed_extended_request_retains_the_exact_rule_or_qpack_line() {
    type Check = fn(MalformedMessageError) -> bool;
    type Lines = &'static [(&'static [u8], &'static [u8])];
    let cases: &[(Lines, Check)] = &[
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"a"),
                (b":protocol", b"b"),
                (b":scheme", b"https"),
                (b":path", b"/"),
                (b":authority", b"example.com"),
            ],
            |error| {
                matches!(
                    error,
                    MalformedMessageError::DuplicatePseudoHeader { line: 2 }
                )
            },
        ),
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"web socket"),
                (b":scheme", b"https"),
                (b":path", b"/"),
                (b":authority", b"example.com"),
            ],
            |error| matches!(error, MalformedMessageError::InvalidProtocol { .. }),
        ),
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"websocket"),
                (b":authority", b"example.com"),
            ],
            |error| matches!(error, MalformedMessageError::MissingScheme),
        ),
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"websocket"),
                (b":scheme", b"https"),
                (b":authority", b"example.com"),
            ],
            |error| matches!(error, MalformedMessageError::MissingPath),
        ),
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"websocket"),
                (b":scheme", b"https"),
                (b":authority", b"example.com"),
                (b":path", b""),
            ],
            |error| matches!(error, MalformedMessageError::EmptyPath),
        ),
        (
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"example.com"),
                (b":path", b"/index.html"),
                (b":protocol", b"websocket"),
            ],
            |error| matches!(error, MalformedMessageError::ProtocolWithoutConnect),
        ),
    ];
    let (peer, server) = memory_layers();
    let observer = server.clone();
    let (mut driver, handle) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
    drive(&mut [&mut driver], async {});
    for &(lines, check) in cases {
        let raw = peer.open_bidirectional();
        raw.send.write(&wire_headers(lines));
        let BidirectionalStream {
            receive: mut reader,
            send: _writer,
        } = drive(&mut [&mut driver], handle.accept_request()).unwrap();
        drive(&mut [&mut driver], async {
            let result = reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await;
            let Err(ReadRequestStreamError::Malformed { source }) = result else {
                panic!("expected a malformed request for {lines:?}, got {result:?}");
            };
            let error = format!("{source:?}");
            assert!(check(source), "incorrect rule for {lines:?}: {error}");
        });
        assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(observer.closed(), None);
    }
}

#[test]
fn an_empty_path_is_for_other_schemes_than_http() {
    let pathless = |scheme: &'static [u8]| {
        let mut headers = extended(b"example.com");
        let PseudoHeaders::Request(Sum2::V1(request)) = &mut headers.pseudo else {
            unreachable!()
        };
        request.scheme = allow(Scheme::new(bytes::Bytes::from_static(scheme)).unwrap());
        request.path = allow(PathAndQuery::EMPTY);
        headers
    };
    let (client, server) = memory_layers();
    let (mut client, ch) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
    let (mut server, sh) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
    let drivers = &mut [&mut client, &mut server];
    drive(
        drivers,
        poll_fn(|_| {
            if ch.peer_settings_received() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    );
    let mut request = drive(drivers, ch.open_request()).unwrap();
    for scheme in [&b"http"[..], b"HTTPS"] {
        let refused = drive(
            drivers,
            HeadersFrame(pathless(scheme))
                .encode_into(request.send.part_mut::<hatate_connection::Http>()),
        );
        assert!(
            matches!(
                refused,
                Err(WriteRequestStreamError::Malformed {
                    source: MalformedMessageError::EmptyPath
                })
            ),
            "{refused:?}"
        );
    }
    drive(
        drivers,
        HeadersFrame(pathless(b"coap"))
            .encode_into(request.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    let mut stream = drive(drivers, sh.accept_request()).unwrap();
    let Some(RequestStreamFrame::Headers(Ok(headers))) = drive(
        drivers,
        stream
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    )
    .unwrap() else {
        panic!("expected headers")
    };
    assert!(
        matches!(&headers.pseudo, PseudoHeaders::Request(Sum2::V1(p)) if p.path.value.is_empty())
    );
}

#[test]
fn protocol_pseudo_header_in_a_response_keeps_its_line_number() {
    let (client, peer) = memory_layers();
    let observer = client.clone();
    let (mut driver, handle) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
    let BidirectionalStream {
        receive: mut reader,
        send: mut writer,
    } = drive(&mut [&mut driver], handle.open_request()).unwrap();
    drive(
        &mut [&mut driver],
        HeadersFrame(ordinary()).encode_into(writer.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    writer
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
    let raw = peer.accept_bidirectional().unwrap();
    raw.send
        .write(&wire_headers(&[(b":status", b"200"), (b":protocol", b"x")]));
    drive(&mut [&mut driver], async {
        let received = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await;
        assert!(
            matches!(
                received,
                Err(ReadRequestStreamError::Malformed {
                    source: MalformedMessageError::RequestPseudoHeaderInResponse { line: 1 },
                })
            ),
            "{received:?}"
        );
    });
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(observer.closed(), None);
}

#[test]
fn borrowed_extended_request_keeps_its_host_fallback_when_forwarded() {
    use iku_pseudo_headers::Uniform;
    use iku_semantics::{
        field::SetField,
        host::{HostField, HostKey},
    };
    let (client, server) = memory_layers();
    let (mut client, ch) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
    let (mut server, sh) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
    let drivers = &mut [&mut client, &mut server];
    drive(
        drivers,
        poll_fn(|_| {
            if ch.peer_settings_received() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    );
    let token = *b"WeBsOcKeT";
    let input: hatate_connection::Headers<
        FieldSection,
        hatate_connection_extended_connect::RequestPseudoHeaders<Uniform<&[u8]>>,
    > = hatate_connection::Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(
            iku_pseudo_headers_extended_connect::ExtendedConnect {
                method_indexing: FieldIndexing::Allow,
                protocol: WithIndexing {
                    value: Protocol::new(token.as_slice()).unwrap(),
                    indexing: FieldIndexing::Never,
                },
                scheme: allow(Scheme::new(b"HtTpS".as_slice()).unwrap()),
                authority: None,
                path: allow(PathAndQuery::new(b"/Chat".as_slice()).unwrap()),
            },
        )),
        fields: [FieldLine {
            name: FieldName::HOST,
            value: FieldValue::from_static("Server.EXAMPLE:0443").unwrap(),
            indexing: FieldIndexing::Never,
        }]
        .into_iter()
        .collect(),
    };
    let first = drive(drivers, ch.open_request()).unwrap();
    let second = drive(drivers, ch.open_request()).unwrap();
    let mut borrowed = first.send;
    let mut owned = second.send;
    drive(
        drivers,
        HeadersFrame(&input).encode_into(borrowed.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    drive(
        drivers,
        HeadersFrame(input).encode_into(owned.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    borrowed
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
    owned
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
    for _ in 0..2 {
        let mut stream = drive(drivers, sh.accept_request()).unwrap();
        let Some(RequestStreamFrame::Headers(Ok(headers))) = drive(
            drivers,
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        )
        .unwrap() else {
            panic!("expected headers")
        };
        assert!(
            matches!(&headers.pseudo,PseudoHeaders::Request(Sum2::V1(p)) if p.authority.is_none())
        );
        let mut head = into_request(headers).unwrap();
        head.set_field(
            HostKey,
            HostField::Authority(Authority::new(b"changed.example").unwrap()),
        )
        .unwrap();
        let generated = headers_from_request(&head);
        assert!(generated.fields.is_empty());
        assert_eq!(head.fields.len(), 1);
        let PseudoHeaders::Request(Sum2::V1(p)) = generated.pseudo else {
            panic!("expected extended CONNECT")
        };
        let authority = p.authority.unwrap();
        assert_eq!(authority.value.host_bytes(), b"Server.EXAMPLE");
        assert_eq!(authority.indexing, FieldIndexing::Never);
        assert_eq!(p.protocol.value.as_bytes(), token);
        assert_eq!(p.protocol.indexing, FieldIndexing::Never);
        assert_eq!(p.path.value.as_bytes(), b"/Chat");
        assert_eq!(p.scheme.value.as_bytes(), b"https");
    }
}
