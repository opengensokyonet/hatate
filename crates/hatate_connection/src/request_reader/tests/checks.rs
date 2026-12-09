//! The checks of the message that the reader makes.
use super::*;

/// A reader on `bytes`, which ends there, and the error of reading frames
/// until one fails.
fn error_of(role: Role, bytes: &[u8]) -> (Rig, ReadError, MemorySendStream) {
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
    let (mut reader, raw) = rig.reader_on(Role::Server, &exact);
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    rig.run(async {
        // Not read: the payload is dropped.
        let _ = reader.next_frame().await.unwrap().unwrap();
        let _ = reader.next_frame().await.unwrap().unwrap();
    });
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
}

#[test]
fn a_response_to_head_or_without_content_has_no_length_to_count() {
    let mut rig = Rig::new();
    for status in ["204", "304"] {
        let bytes = response(status, &[("content-length", "10")]);
        let (mut reader, raw) = rig.reader_on(Role::Client, &bytes);
        raw.end();
        rig.run(read_frame(&mut reader)).unwrap();
        assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
    }
    let bytes = response("200", &[("content-length", "10")]);
    let (mut reader, raw) = rig.reader_on(Role::Client, &bytes);
    reader.set_request_method(Method::HEAD);
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
    // Without those, the length is counted.
    let (mut reader, raw) = rig.reader_on(Role::Client, &bytes);
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    assert!(matches!(
        rig.run(read_frame(&mut reader)),
        Err(ReadRequestStreamError::Malformed { .. })
    ));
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
    let (mut reader, raw) = rig.reader_on(Role::Client, &bytes);
    raw.end();
    for status in [103, 200] {
        let Seen::Headers(Headers {
            pseudo: PseudoHeaders::Response(response),
            ..
        }) = rig.run(read_frame(&mut reader)).unwrap()
        else {
            panic!("a response head");
        };
        assert_eq!(response.status, StatusCode::new(status).unwrap());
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

#[test]
fn a_request_with_a_protocol_is_malformed_unless_extended_connect_is_enabled() {
    let extended = headers_frame(&section(&[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/chat"),
    ]));
    let (rig, error, raw) = error_of(Role::Server, &extended);
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(rig.closed_with(), None);
    // Enabled, it is an extended CONNECT, whose stream is a tunnel.
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.reader_on(Role::Server, &extended);
    reader.enable_extended_connect();
    raw.end();
    let Seen::Headers(Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::ExtendedConnect { protocol, path, .. }),
        ..
    }) = rig.run(read_frame(&mut reader)).unwrap()
    else {
        panic!("an extended CONNECT");
    };
    assert_eq!(protocol, Protocol::from_static("websocket").unwrap());
    assert_eq!(path.as_bytes(), b"/chat");
}
