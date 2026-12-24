//! The checks of the message that the reader makes.
use super::*;

/// A reader on `bytes`, which ends there, and the error of reading frames
/// until one fails.
fn error_of(role: Role, bytes: &[u8]) -> (Rig, ReadError, MemorySendStream) {
    match role {
        Role::Client => read_error(Client, bytes),
        Role::Server => read_error(Server, bytes),
    }
}

fn read_error(role: impl RequestStreamRole, bytes: &[u8]) -> (Rig, ReadError, MemorySendStream) {
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.reader_on(role, bytes);
    raw.end();
    let error = loop {
        match rig.run(read_frame(&mut reader)) {
            Ok(Seen::End) => panic!("no error"),
            Ok(_) => {}
            Err(error) => break error,
        }
    };
    rig.settle();
    (rig, error, raw)
}

#[test]
fn a_frame_out_of_order_fails_the_connection_with_h3_frame_unexpected() {
    let end_of_head = [get(), data_frame(b"x")].concat();
    let after_trailers = [get(), trailers(&[("x-t", "v")])];
    let cases: [(Role, Vec<u8>, FrameOrderError); 6] = [
        // DATA before the head.
        (
            Role::Server,
            [data_frame(b"x"), get()].concat(),
            FrameOrderError::RequestWithoutHeaders,
        ),
        (
            Role::Client,
            [data_frame(b"x"), response("200", &[])].concat(),
            FrameOrderError::ResponseWithoutHeaders,
        ),
        // DATA or HEADERS after the trailers.
        (
            Role::Server,
            [after_trailers.concat(), data_frame(b"x")].concat(),
            FrameOrderError::FrameAfterTrailers,
        ),
        (
            Role::Server,
            [after_trailers.concat(), trailers(&[("x-u", "v")])].concat(),
            FrameOrderError::FrameAfterTrailers,
        ),
        (
            Role::Client,
            [
                response("200", &[]),
                trailers(&[("x-t", "v")]),
                data_frame(b"x"),
            ]
            .concat(),
            FrameOrderError::FrameAfterTrailers,
        ),
        // HEADERS in the tunnel of a CONNECT.
        (
            Role::Server,
            [
                headers_frame(&section(&[
                    (":method", "CONNECT"),
                    (":authority", "example.com:443"),
                ])),
                data_frame(b"x"),
                trailers(&[("x-t", "v")]),
            ]
            .concat(),
            FrameOrderError::FrameInTunnel,
        ),
    ];
    let _ = end_of_head;
    for (role, bytes, expected) in cases {
        let (rig, error, _raw) = error_of(role, &bytes);
        match &error {
            ReadRequestStreamError::UnexpectedFrame { source } => assert_eq!(*source, expected),
            other => panic!("{other:?}"),
        }
        assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
        assert_eq!(
            rig.closed_with(),
            Some(ErrorCode::H3_FRAME_UNEXPECTED),
            "{expected:?}"
        );
        // The failure of the connection says which rule it is as well.
        assert_eq!(
            rig.end,
            Some(ConnectionEnd::Failed {
                error: ConnectionError::FrameOrder { source: expected }
            }),
            "{expected:?}"
        );
    }
}

#[test]
fn a_frame_of_a_type_a_request_stream_may_not_have_fails_the_connection_with_its_code() {
    // SETTINGS, which only the control stream has, after the head.
    let bytes = [get(), frame(0x04, &[])].concat();
    let (rig, error, _raw) = error_of(Role::Server, &bytes);
    assert!(
        matches!(error, ReadRequestStreamError::UnexpectedFrameType { .. }),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    assert_eq!(rig.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    // The connection records the code, and not a rule of the order of frames.
    assert_eq!(
        rig.end,
        Some(ConnectionEnd::Failed {
            error: ConnectionError::RequestStream {
                code: ErrorCode::H3_FRAME_UNEXPECTED
            }
        })
    );
}

#[test]
fn a_push_promise_fails_the_connection_with_h3_id_error() {
    // The frame of a PUSH_PROMISE of the push 0 and no field section, which
    // only a client may receive.
    let bytes = [response("200", &[]), frame(0x05, &[0x00])].concat();
    let (rig, error, _raw) = error_of(Role::Client, &bytes);
    assert!(
        matches!(error, ReadRequestStreamError::PushNotAllowed),
        "{error:?}"
    );
    assert_eq!(rig.closed_with(), Some(ErrorCode::H3_ID_ERROR));
    // Before the response too.
    let (rig, error, _raw) = error_of(Role::Client, &frame(0x05, &[0x00]));
    assert!(
        matches!(error, ReadRequestStreamError::PushNotAllowed),
        "{error:?}"
    );
    assert_eq!(rig.closed_with(), Some(ErrorCode::H3_ID_ERROR));
}

#[test]
fn a_malformed_message_stops_the_peer_with_h3_message_error_and_the_connection_goes_on() {
    let big = "a".repeat(20_000);
    let cases: [(Role, Vec<u8>); 6] = [
        // No `:path`.
        (
            Role::Server,
            headers_frame(&section(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
            ])),
        ),
        // An uppercase name, a connection-specific field.
        (Role::Server, request_with(&[("X-Upper", "v")])),
        (Role::Server, request_with(&[("connection", "close")])),
        // A pseudo-header field of a request in a response.
        (
            Role::Client,
            headers_frame(&section(&[(":status", "200"), (":method", "GET")])),
        ),
        // A response without `:status`.
        (Role::Client, headers_frame(&section(&[("server", "x")]))),
        // A field section over the size limit.
        (Role::Server, request_with(&[("x-big", &big)])),
    ];
    for (role, bytes) in cases {
        let (rig, error, raw) = error_of(role, &bytes);
        assert!(
            matches!(error, ReadRequestStreamError::Malformed { .. }),
            "{error:?}"
        );
        assert_eq!(error.error_code(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(rig.closed_with(), None, "{bytes:?}");
    }
}

#[test]
fn a_payload_over_the_limit_is_not_read() {
    let mut payload = vec![0x00, 0x00];
    payload.extend(vec![0xc1; 70_000 - 2]);
    let mut bytes = vec![0x01, 0x80, 0x01, 0x11, 0x70];
    bytes.extend(payload);
    let (rig, error, raw) = error_of(Role::Server, &bytes);
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_head_that_qpack_cannot_read_fails_the_connection() {
    // An Encoded Insert Count over twice the maximum number of entries.
    let bytes = headers_frame(&[0xff, 0x02, 0x00, 0xd1]);
    let (rig, error, _raw) = error_of(Role::Server, &bytes);
    assert!(
        matches!(error, ReadRequestStreamError::Decompression { .. }),
        "{error:?}"
    );
    assert_eq!(
        rig.closed_with(),
        Some(ErrorCode::new(VarInt::from_u32(0x0200)))
    );
    // A payload that ends inside the prefix.
    let (rig, error, _raw) = error_of(Role::Server, &headers_frame(&[0x00]));
    assert!(
        matches!(error, ReadRequestStreamError::Decompression { .. }),
        "{error:?}"
    );
    assert_eq!(
        rig.closed_with(),
        Some(ErrorCode::new(VarInt::from_u32(0x0200)))
    );
}

#[test]
fn the_lengths_of_the_data_frames_are_counted_against_the_content_length() {
    // More than announced: the frame that goes over is refused at its head,
    // with its whole length counted.
    let over = [
        request_with(&[("content-length", "4")]),
        data_frame(b"abc"),
        data_frame(b"de"),
    ]
    .concat();
    let (rig, error, raw) = error_of(Role::Server, &over);
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(rig.closed_with(), None);
    // Fewer than announced: found when the stream ends.
    let under = [request_with(&[("content-length", "4")]), data_frame(b"abc")].concat();
    let (rig, error, _raw) = error_of(Role::Server, &under);
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
    assert_eq!(rig.closed_with(), None);
    // As announced, with the payloads read in part or not at all: only the
    // lengths count.
    let mut rig = Rig::new();
    let exact = [
        request_with(&[("content-length", "5")]),
        data_frame(b"abc"),
        data_frame(b"de"),
    ]
    .concat();
    let (mut reader, raw) = rig.reader_on(Server, &exact);
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    rig.run(async {
        // Not read: the payload is dropped.
        let _ = reader
            .next_frame::<crate::RequestStreamFrame<_>>()
            .await
            .unwrap()
            .unwrap();
        let _ = reader
            .next_frame::<crate::RequestStreamFrame<_>>()
            .await
            .unwrap()
            .unwrap();
    });
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
}

#[test]
fn a_response_to_head_or_without_content_may_announce_a_length() {
    let mut rig = Rig::new();
    for status in ["204", "304"] {
        let bytes = response(status, &[("content-length", "10")]);
        let (mut reader, raw) = rig.reader_on(Client, &bytes);
        raw.end();
        rig.run(read_frame(&mut reader)).unwrap();
        assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
    }
    let bytes = response("200", &[("content-length", "10")]);
    let slot = RequestRecord::new();
    slot.set(&Method::HEAD);
    let (mut reader, raw) = rig.reader_on_sharing(Client, &bytes, &slot);
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
    // Without those, the length is counted.
    let (mut reader, raw) = rig.reader_on(Client, &bytes);
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    assert!(matches!(
        rig.run(read_frame(&mut reader)),
        Err(ReadRequestStreamError::Malformed { .. })
    ));
}

#[test]
fn a_response_without_content_has_no_octets_in_its_data_frames() {
    let head = |status| {
        // An informational response says nothing about the content.
        let early = response("103", &[]);
        [early, response(status, &[("content-length", "3")])].concat()
    };
    for (method, status, refused) in [
        (Method::HEAD, "200", true),
        (Method::GET, "204", true),
        (Method::GET, "304", true),
        (Method::GET, "200", false),
        // The content of a tunnel is not that of the response.
        (Method::CONNECT, "204", false),
    ] {
        let slot = RequestRecord::new();
        slot.set(&method);
        let mut rig = Rig::new();
        let bytes = [head(status), data_frame(b""), data_frame(b"abc")].concat();
        let (mut reader, raw) = rig.reader_on_sharing(Client, &bytes, &slot);
        for _ in 0..2 {
            let head = rig.run(read_frame(&mut reader)).unwrap();
            assert!(matches!(head, Seen::Headers(_)));
        }
        let empty = rig.run(read_frame(&mut reader)).unwrap();
        assert_eq!(empty, Seen::Data(Vec::new()));
        let seen = rig.run(read_frame(&mut reader));
        rig.settle();
        if refused {
            assert!(
                matches!(seen, Err(ReadRequestStreamError::Malformed { .. })),
                "{method:?} {status}: {seen:?}"
            );
            assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        } else {
            assert_eq!(seen.unwrap(), Seen::Data(b"abc".to_vec()));
            assert_eq!(raw.stopped(), None);
        }
        assert_eq!(rig.closed_with(), None);
    }
}

#[test]
fn informational_responses_come_before_the_final_one_and_101_is_malformed() {
    let mut rig = Rig::new();
    let bytes = [
        response("103", &[("link", "</a>")]),
        response("200", &[]),
        data_frame(b"x"),
    ]
    .concat();
    let (mut reader, raw) = rig.reader_on(Client, &bytes);
    raw.end();
    for status in [103, 200] {
        let Seen::Headers(Headers {
            pseudo: PseudoHeaders::Response(response),
            ..
        }) = rig.run(read_frame(&mut reader)).unwrap()
        else {
            panic!("a response head");
        };
        assert_eq!(response.value, StatusCode::new(status).unwrap());
    }
    assert_eq!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Data(b"x".to_vec())
    );
    let (rig, error, raw) = error_of(Role::Client, &response("101", &[]));
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(rig.closed_with(), None);
}

fn extended_connect() -> Vec<u8> {
    headers_frame(&section(&[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/chat"),
    ]))
}

#[test]
fn a_base_server_rejects_protocol_as_an_unknown_pseudo_header() {
    let extended = extended_connect();
    let (rig, error, raw) = error_of(Role::Server, &extended);
    assert!(
        matches!(
            error,
            ReadRequestStreamError::Malformed {
                source: MalformedMessageError::UnknownPseudoHeader { line: 1 }
            }
        ),
        "{error:?}"
    );
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_peer_setting_does_not_enable_extended_connect_for_a_base_server() {
    let mut rig = Rig::new();
    let control = rig.peer.open_unidirectional();
    control.write(&[0x00, 0x04, 0x02, 0x08, 0x01]);
    rig.settle();
    let handle = crate::ConnectionHandle::new(rig.shared.clone());
    assert!(handle.peer_settings_received());

    let raw = rig.peer.open_bidirectional();
    raw.send.write(&extended_connect());
    let mut reader = rig
        .run(handle.accept_request())
        .expect("the request stream")
        .receive;
    let result = rig.run(read_frame(&mut reader));
    assert!(
        matches!(
            result,
            Err(ReadRequestStreamError::Malformed {
                source: MalformedMessageError::UnknownPseudoHeader { line: 1 }
            })
        ),
        "{result:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(rig.closed_with(), None);
}

/// Without an authority a path that starts with `//` would be taken for one
/// (RFC 3986 §3.3).
#[test]
fn a_path_that_starts_with_two_slashes_is_malformed_without_an_authority() {
    let request_of = |scheme, more: &[(&str, &str)], path| {
        let head = [(":method", "GET"), (":scheme", scheme), (":path", path)];
        headers_frame(&section(&[&head[..], more].concat()))
    };
    let request = |more: &[(&str, &str)], path| request_of("coap", more, path);
    // An empty Host field gives no authority, and is not what is reported.
    for more in [&[][..], &[("host", "")]] {
        for path in ["//", "//a", "//a?b"] {
            let (rig, error, raw) = error_of(Role::Server, &request(more, path));
            assert!(
                matches!(
                    error,
                    ReadRequestStreamError::Malformed {
                        source: MalformedMessageError::DoubleSlashPath { .. }
                    }
                ),
                "{path} {error:?}"
            );
            assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
            assert_eq!(rig.closed_with(), None);
        }
        // A scheme that needs an authority comes first.
        let (_, error, _) = error_of(Role::Server, &request_of("https", more, "//a"));
        assert!(
            matches!(
                error,
                ReadRequestStreamError::Malformed {
                    source: MalformedMessageError::SchemeWithoutAuthority { .. }
                }
            ),
            "{error:?}"
        );
    }
    // An authority, in either place, or a single slash makes it a target.
    let accepted = [
        request(&[(":authority", "example.com")], "//a"),
        request(&[("host", "example.com")], "//a"),
        request(&[], "/a//b"),
        request(&[], "/?//"),
        request(&[], ""),
    ];
    for bytes in accepted {
        let mut rig = Rig::new();
        let (mut reader, _raw) = rig.reader_on(Server, &bytes);
        let seen = rig.run(read_frame(&mut reader));
        let Ok(Seen::Headers(headers)) = seen else {
            panic!("expected a request, got {seen:?}");
        };
        crate::RequestHead::try_from(headers).unwrap();
    }
}
