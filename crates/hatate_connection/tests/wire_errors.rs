//! What a reader does with what a peer sends that the rules of HTTP/3 do not
//! allow, and with reads that are dropped: the peer is played by the test with
//! the bytes of the frames (RFC 9114 §4.1, §4.4, §7).
mod common;

use common::{
    Played, ReadError, Reader, Seen, Writer, accept, connect_head, content, open, played,
    poll_once, qpack::headers_frame, read_all, read_frame, read_head, request_headers, run, settle,
    status_of,
};
use hatate_connection::{
    AcceptRequestError, Client, HeadersFrame, ReadRequestStreamError, RequestStreamRole, Server,
    error::{
        ConnectionEnd, ConnectionEndedError, ConnectionError, FrameOrderError,
        MalformedMessageError,
    },
    test_support::MemoryBidirectionalStream,
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::method::Method;
use nitori_codec::EncodeInto as _;

/// A HEADERS frame with ":method GET, :scheme https, :authority x, :path /".
fn get_request_bytes() -> Vec<u8> {
    // :method GET (17), :scheme https (23), :path / (1), :authority literal
    // with the name index 0 and the value "x".
    let payload = [0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'x'];
    let mut frame = vec![0x01, u8::try_from(payload.len()).unwrap()];
    frame.extend(payload);
    frame
}

/// The HEADERS frame of a response with the static status of the index
/// `index_byte`: 200 is 0xd9, 103 is 0xd8, 404 is 0xdb.
fn status_frame(index_byte: u8) -> Vec<u8> {
    vec![0x01, 0x03, 0x00, 0x00, index_byte]
}

/// A HEADERS frame whose field section is empty: trailers, or what is no
/// head of a response.
const EMPTY_HEADERS: [u8; 4] = [0x01, 0x02, 0x00, 0x00];

/// The bytes of a HEADERS frame whose payload is longer than any this
/// endpoint reads, of which none is sent.
const HEADERS_OVER_THE_LIMIT: [u8; 5] = [0x01, 0x80, 0x01, 0x00, 0x01];

/// The bytes of a request stream of `CONNECT example.com:443`, with the
/// frames after it.
fn connect_request_bytes(after: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x00, 0x00, 0xcf, 0x50, 0x0f];
    payload.extend(b"example.com:443");
    let mut bytes = vec![0x01, u8::try_from(payload.len()).unwrap()];
    bytes.extend(payload);
    bytes.extend(after);
    bytes
}

/// A server whose peer wrote `bytes` to a request stream: the connection,
/// the ends of the stream the application accepted, and the stream of the
/// peer.
fn server_sent(
    bytes: &[u8],
) -> (
    Played,
    Reader<Server>,
    Writer<Server>,
    MemoryBidirectionalStream,
) {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let raw = played.peer.open_bidirectional();
    raw.send.write(bytes);
    let mut ends = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            ends = Some(accept(&handle).await);
        })],
    );
    let (reader, writer) = ends.expect("the request is accepted");
    (played, reader, writer, raw)
}

/// A client that opened a request stream with `request`, whose server wrote
/// `bytes` to it: the connection, the ends of the stream, and the stream of
/// the server.
fn client_answered_with(
    request: &hatate_connection::Headers,
    bytes: &[u8],
) -> (
    Played,
    Reader<Client>,
    Writer<Client>,
    MemoryBidirectionalStream,
) {
    let mut played = played(Role::Client);
    let handle = played.driver.handle();
    let mut ends = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let (reader, mut writer) = open(&handle).await;
            // The request is written first: the reader of the response
            // learns its method from the writer.
            HeadersFrame(request)
                .encode_into(&mut writer)
                .await
                .unwrap();
            ends = Some((reader, writer));
        })],
    );
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    raw.send.write(bytes);
    let (reader, writer) = ends.unwrap();
    (played, reader, writer, raw)
}

fn get() -> hatate_connection::Headers {
    request_headers(Method::GET, "/", &[])
}

/// Reads the frames of `reader` as the connection is polled, to the end or
/// to the first error.
fn read_through<R: RequestStreamRole>(
    played: &mut Played,
    reader: &mut Reader<R>,
) -> (Vec<Seen>, Result<(), ReadError>) {
    let mut outcome = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            outcome = Some(read_all(reader).await);
        })],
    );
    outcome.unwrap()
}

#[test]
fn a_frame_after_the_trailers_fails_the_connection_with_h3_frame_unexpected() {
    for frame in [&[0x00u8, 0x01, b'x'][..], &status_frame(0xd9)[..]] {
        let mut wire = get_request_bytes();
        // Trailers: a literal field "a: b" with the literal name (0x21 is
        // the literal with a name of 1 octet), and then `frame`.
        wire.extend([0x01, 0x06, 0x00, 0x00, 0x21, b'a', 0x01, b'b']);
        wire.extend(frame);
        let (mut played, mut reader, _writer, _raw) = server_sent(&wire);
        let (seen, end) = read_through(&mut played, &mut reader);
        assert_eq!(seen.len(), 2, "the head and the trailers: {seen:?}");
        assert!(
            matches!(
                end,
                Err(ReadRequestStreamError::UnexpectedFrame {
                    source: FrameOrderError::FrameAfterTrailers
                })
            ),
            "{end:?}"
        );
        settle(&mut [&mut played.driver]);
        assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    }
}

#[test]
fn a_push_promise_in_a_response_fails_the_connection_with_h3_id_error() {
    // PUSH_PROMISE with the Push ID 0 and an empty section.
    let (mut played, mut reader, _writer, _raw) =
        client_answered_with(&get(), &[0x05, 0x03, 0x00, 0x00, 0x00]);
    let (_, end) = read_through(&mut played, &mut reader);
    assert!(
        matches!(end, Err(ReadRequestStreamError::PushNotAllowed)),
        "{end:?}"
    );
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_ID_ERROR));
}

#[test]
fn a_push_promise_on_the_request_stream_of_a_server_fails_the_connection() {
    let mut wire = get_request_bytes();
    // PUSH_PROMISE with the Push ID 0 and an empty section: a client sends
    // none (RFC 9114 §7.2.5).
    wire.extend([0x05, 0x03, 0x00, 0x00, 0x00]);
    let (mut played, mut reader, _writer, _raw) = server_sent(&wire);
    let (seen, end) = read_through(&mut played, &mut reader);
    assert_eq!(seen.len(), 1, "the head: {seen:?}");
    // A server fails the connection with H3_FRAME_UNEXPECTED
    // (RFC 9114 §7.2.5); a client, which may receive a push, would fail it
    // with H3_ID_ERROR as no push is allowed.
    assert!(
        matches!(end, Err(ReadRequestStreamError::UnexpectedFrameType { .. })),
        "{end:?}"
    );
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn a_read_dropped_while_it_waits_for_a_frame_loses_nothing() {
    let (mut played, mut reader, _writer, raw) = server_sent(&get_request_bytes());
    let mut seen = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            read_head(&mut reader).await;
            // Nothing arrives: the read is pending, and is dropped.
            {
                let mut read = Box::pin(read_frame(&mut reader));
                assert!(poll_once(&mut read).is_pending());
            }
            raw.send.write(&[0x00, 0x02, b'h', b'i']);
            seen = Some(read_frame(&mut reader).await);
        })],
    );
    assert!(
        matches!(seen, Some(Ok(Seen::Data(ref data))) if data == b"hi"),
        "{seen:?}"
    );
}

#[test]
fn a_read_dropped_inside_the_head_of_a_frame_leaves_the_reader_abandoned() {
    let (mut played, mut reader, _writer, raw) = server_sent(&get_request_bytes());
    let mut later = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            read_head(&mut reader).await;
            // The type of a DATA frame, and no length: the read is pending
            // inside the head of the frame, and is dropped.
            raw.send.write(&[0x00]);
            {
                let mut read = Box::pin(read_frame(&mut reader));
                assert!(poll_once(&mut read).is_pending());
            }
            raw.send.write(&[0x02, b'h', b'i']);
            later = Some(read_frame(&mut reader).await);
        })],
    );
    assert!(
        matches!(later, Some(Err(ReadRequestStreamError::Interrupted))),
        "{later:?}"
    );
}

#[test]
fn a_headers_frame_in_the_tunnel_of_a_connect_request_fails_the_connection() {
    let mut after = vec![0x00, 0x02, b'h', b'i'];
    after.extend(EMPTY_HEADERS);
    let (mut played, mut reader, _writer, _raw) = server_sent(&connect_request_bytes(&after));
    let (seen, end) = read_through(&mut played, &mut reader);
    assert_eq!(content(&seen), b"hi");
    assert!(
        matches!(
            end,
            Err(ReadRequestStreamError::UnexpectedFrame {
                source: FrameOrderError::FrameInTunnel
            })
        ),
        "{end:?}"
    );
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn a_headers_frame_in_the_tunnel_of_a_connect_response_fails_the_connection() {
    let mut bytes = status_frame(0xd9);
    bytes.extend([0x00, 0x02, b'h', b'i']);
    bytes.extend(EMPTY_HEADERS);
    let (mut played, mut reader, _writer, _raw) =
        client_answered_with(&hatate_connection::Headers::from(&connect_head()), &bytes);
    let (seen, end) = read_through(&mut played, &mut reader);
    let Some(Seen::Headers(head)) = seen.first() else {
        panic!("the response comes first: {seen:?}");
    };
    assert_eq!(status_of(head.clone()), 200);
    assert_eq!(content(&seen), b"hi");
    assert!(
        matches!(
            end,
            Err(ReadRequestStreamError::UnexpectedFrame {
                source: FrameOrderError::FrameInTunnel
            })
        ),
        "{end:?}"
    );
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn a_headers_frame_after_the_content_of_a_refused_connect_is_the_trailers() {
    // A CONNECT whose response is not 2xx is a message, with trailers.
    // :status 404 is line 27 of the static table.
    let mut bytes = status_frame(0xdb);
    bytes.extend(EMPTY_HEADERS);
    let (mut played, mut reader, _writer, raw) =
        client_answered_with(&hatate_connection::Headers::from(&connect_head()), &bytes);
    raw.send.end();
    let (seen, end) = read_through(&mut played, &mut reader);
    end.unwrap();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let [Seen::Headers(head), Seen::Headers(trailers)] = &seen[..] else {
        panic!("the head and the trailers: {seen:?}");
    };
    assert_eq!(status_of(head.clone()), 404);
    assert_eq!(trailers.pseudo, hatate_connection::PseudoHeaders::Trailers);
    assert!(trailers.fields.is_empty());
}

#[test]
fn protocol_is_an_unknown_pseudo_header_on_a_base_request_stream() {
    // CONNECT, https, example.com, /chat, and the literal :protocol (9
    // octets, with 7 in the three-bit prefix and 2 in the extension).
    let mut payload = vec![0x00, 0x00, 0xcf, 0xd7, 0x50, 0x0b];
    payload.extend(b"example.com");
    payload.extend([0x51, 0x05]);
    payload.extend(b"/chat");
    payload.extend([0x27, 0x02]);
    payload.extend(b":protocol");
    payload.push(0x09);
    payload.extend(b"websocket");
    let (mut played, mut reader, _writer, raw) = server_sent(&headers_frame(&payload));
    let (seen, end) = read_through(&mut played, &mut reader);
    assert!(seen.is_empty());
    assert!(
        matches!(
            end,
            Err(ReadRequestStreamError::Malformed {
                source: MalformedMessageError::UnknownPseudoHeader { line: 4 },
            })
        ),
        "{end:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_response_head_that_is_malformed_or_too_large_is_a_message_error() {
    // No `:status`: an empty section.
    let (mut played, mut reader, _writer, raw) = client_answered_with(&get(), &EMPTY_HEADERS);
    let (_, end) = read_through(&mut played, &mut reader);
    assert!(
        matches!(end, Err(ReadRequestStreamError::Malformed { .. })),
        "{end:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(played.closed_with(), None);

    let (mut played, mut reader, _writer, raw) =
        client_answered_with(&get(), &HEADERS_OVER_THE_LIMIT);
    let (_, end) = read_through(&mut played, &mut reader);
    assert!(
        matches!(end, Err(ReadRequestStreamError::Malformed { .. })),
        "{end:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_101_response_is_malformed() {
    // :status with the name index 24 (the line of 103) and the value 101.
    let (mut played, mut reader, _writer, raw) = client_answered_with(
        &get(),
        &[0x01, 0x08, 0x00, 0x00, 0x5f, 0x09, 0x03, b'1', b'0', b'1'],
    );
    let (_, end) = read_through(&mut played, &mut reader);
    assert!(
        matches!(end, Err(ReadRequestStreamError::Malformed { .. })),
        "{end:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(played.closed_with(), None);
}

#[test]
fn data_before_the_final_response_fails_the_connection_with_h3_frame_unexpected() {
    let (mut played, mut reader, _writer, _raw) = client_answered_with(&get(), &[0x00, 0x01, b'x']);
    let (seen, end) = read_through(&mut played, &mut reader);
    assert!(seen.is_empty());
    assert!(
        matches!(
            end,
            Err(ReadRequestStreamError::UnexpectedFrame {
                source: FrameOrderError::ResponseWithoutHeaders
            })
        ),
        "{end:?}"
    );
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn trailers_that_are_malformed_or_too_large_are_a_message_error() {
    // The trailers have `:status`, which trailers cannot.
    let mut bytes = status_frame(0xd9);
    bytes.extend([0x01, 0x03, 0x00, 0x00, 0xd9]);
    let (mut played, mut reader, _writer, raw) = client_answered_with(&get(), &bytes);
    let (seen, end) = read_through(&mut played, &mut reader);
    assert_eq!(seen.len(), 1, "only the response is given: {seen:?}");
    assert!(
        matches!(end, Err(ReadRequestStreamError::Malformed { .. })),
        "{end:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));

    let mut bytes = status_frame(0xd9);
    bytes.extend(HEADERS_OVER_THE_LIMIT);
    let (mut played, mut reader, _writer, raw) = client_answered_with(&get(), &bytes);
    let (seen, end) = read_through(&mut played, &mut reader);
    assert_eq!(seen.len(), 1, "only the response is given: {seen:?}");
    assert!(
        matches!(end, Err(ReadRequestStreamError::Malformed { .. })),
        "{end:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_request_that_starts_with_data_fails_the_connection_before_it_is_accepted() {
    // The first frame of the stream is read when the stream is dispatched,
    // and a DATA frame is no frame to start a request with (RFC 9114 §4.1).
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let raw = played.peer.open_bidirectional();
    raw.send.write(&[0x00, 0x01, b'a']);
    let mut accepted = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            accepted = Some(handle.accept_request().await.map(|_| ()));
        })],
    );
    let Some(Err(error)) = accepted else {
        panic!("the request is not accepted");
    };
    assert_eq!(
        error,
        AcceptRequestError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Failed {
                    error: ConnectionError::FrameOrder {
                        source: FrameOrderError::RequestWithoutHeaders
                    }
                }
            }
        }
    );
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}
