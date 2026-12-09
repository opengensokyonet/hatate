//! Requests and responses between a client and a server, and against a peer
//! the test plays (RFC 9114 §4).
mod common;

use std::{cell::Cell, future::Future, num::NonZeroUsize, task::Poll};

use bytes::{Buf, Bytes};
use common::{Connection, Shared, fields, played, request, response, run, settle, yield_now};
use hatate_connection::{
    AcceptRequestError, BodyReadError, BodyReader, CloseError, ConnectionHandle, FinalResponseHead,
    InterimResponseHead, InterimResponseHeadError, ReceiveResponseError, ReceivedRequest,
    SendRequestError,
    error::{
        ConnectionEnd, ConnectionEndedError, ConnectionError, SendGoawayError, StreamWriteError,
    },
    quic::{LayerEnd, StreamId},
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use iku_semantics::{
    field::{FieldName, FieldSection},
    head::RequestHead,
    method::Method,
    status::StatusCode,
    target::RequestTarget,
};
use iku_uri::Authority;
use sakuya_var_int::VarInt;

type Handle = ConnectionHandle<Shared>;

/// A client and a server on a pair of layers, with their connections.
struct Pair {
    client: Connection,
    server: Connection,
    client_layer: MemoryLayer,
}

fn pair() -> Pair {
    let (client_layer, server_layer) = memory_layers();
    Pair {
        client: Connection::new(client_layer.clone(), Role::Client),
        server: Connection::new(server_layer, Role::Server),
        client_layer,
    }
}

impl Pair {
    fn run(&mut self, tasks: Vec<common::Task<'_>>) {
        run(&mut [&mut self.client, &mut self.server], tasks);
    }

    fn settle(&mut self) {
        settle(&mut [&mut self.client, &mut self.server]);
    }
}

fn ended(end: ConnectionEnd) -> ConnectionEndedError {
    ConnectionEndedError { end }
}

fn chunk_size(size: usize) -> NonZeroUsize {
    NonZeroUsize::new(size).unwrap()
}

/// Reads the content to its end, a few octets at a time.
async fn read_all(body: &mut BodyReader<Shared>) -> Result<Vec<u8>, BodyReadError> {
    let mut content = Vec::new();
    while let Some(mut chunk) = body.read_chunk(chunk_size(4)).await? {
        while chunk.has_remaining() {
            let part = chunk.chunk().to_vec();
            chunk.advance(part.len());
            content.extend(part);
        }
    }
    Ok(content)
}

fn field(fields: &FieldSection, name: &'static str) -> Option<Vec<u8>> {
    let name = FieldName::from_static(name).unwrap();
    fields
        .get_all(&name)
        .next()
        .map(|value| value.as_bytes().to_vec())
}

fn get_status(status: u16) -> StatusCode {
    StatusCode::new(status).unwrap()
}

#[test]
fn a_get_without_content_is_answered() {
    let mut pair = pair();
    let (client, server): (Handle, Handle) = (pair.client.handle(), pair.server.handle());
    let mut served = None;
    let mut answered = None;
    pair.run(vec![
        Box::pin(async {
            let ReceivedRequest {
                id,
                head,
                mut body,
                response,
            } = server.accept_request().await.unwrap();
            served = Some((id, head));
            assert_eq!(read_all(&mut body).await.unwrap(), b"");
            assert!(body.trailers().is_none());
            let writer = response
                .send(final_head(200, &[("content-length", "0")]))
                .await
                .unwrap();
            writer.finish(None).await.unwrap();
        }),
        Box::pin(async {
            let sent = client
                .send_request(request(Method::GET, "/index", &[("accept", "*/*")]))
                .await
                .unwrap();
            sent.body.finish(None).await.unwrap();
            let mut response = sent.response.receive().await.unwrap();
            assert_eq!(read_all(&mut response.body).await.unwrap(), b"");
            answered = Some((sent.id, response.head));
        }),
    ]);
    let (id, head) = served.unwrap();
    assert_eq!(id, StreamId::new(VarInt::from_u32(0)));
    assert_eq!(head.method(), &Method::GET);
    assert_eq!(field(head.fields(), "accept"), Some(b"*/*".to_vec()));
    let (sent_id, response) = answered.unwrap();
    assert_eq!(sent_id, id);
    assert_eq!(response.status(), get_status(200));
}

fn response_head(
    status: u16,
    list: &[(&'static str, &'static str)],
) -> iku_semantics::head::ResponseHead {
    response(status, list)
}

fn final_head(status: u16, list: &[(&'static str, &'static str)]) -> FinalResponseHead {
    FinalResponseHead::try_from(response_head(status, list)).unwrap()
}

fn interim_head(status: u16, list: &[(&'static str, &'static str)]) -> InterimResponseHead {
    InterimResponseHead::try_from(response_head(status, list)).unwrap()
}

#[test]
fn a_post_with_content_and_trailers_is_answered_with_the_same() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut request_content = Vec::new();
    let mut request_trailers = None;
    let mut response_content = Vec::new();
    let mut response_trailers = None;
    let mut request_head = None;
    pair.run(vec![
        Box::pin(async {
            let ReceivedRequest {
                head,
                mut body,
                response,
                ..
            } = server.accept_request().await.unwrap();
            request_head = Some(head);
            request_content = read_all(&mut body).await.unwrap();
            request_trailers = body.trailers().cloned();
            let mut writer = response
                .send(final_head(200, &[("content-length", "5")]))
                .await
                .unwrap();
            writer.send_data(Bytes::from_static(b"he")).await.unwrap();
            // Empty data writes no frame.
            writer.send_data(Bytes::new()).await.unwrap();
            writer.send_data(Bytes::from_static(b"llo")).await.unwrap();
            writer
                .finish(Some(fields(&[("checksum", "abc")])))
                .await
                .unwrap();
        }),
        Box::pin(async {
            let sent = client
                .send_request(request(
                    Method::POST,
                    "/upload",
                    &[
                        ("content-length", "11"),
                        // Not carried by HTTP/3, except TE with trailers
                        // (RFC 9114 §4.2).
                        ("connection", "keep-alive"),
                        ("keep-alive", "timeout=5"),
                        ("te", "trailers"),
                    ],
                ))
                .await
                .unwrap();
            let mut writer = sent.body;
            writer
                .send_data(Bytes::from_static(b"hello "))
                .await
                .unwrap();
            writer
                .send_data(Bytes::from_static(b"world"))
                .await
                .unwrap();
            writer
                .finish(Some(fields(&[("digest", "xyz"), ("connection", "close")])))
                .await
                .unwrap();
            let mut response = sent.response.receive().await.unwrap();
            response_content = read_all(&mut response.body).await.unwrap();
            response_trailers = response.body.trailers().cloned();
        }),
    ]);
    let head = request_head.unwrap();
    assert_eq!(head.method(), &Method::POST);
    assert_eq!(field(head.fields(), "connection"), None);
    assert_eq!(field(head.fields(), "keep-alive"), None);
    assert_eq!(field(head.fields(), "te"), Some(b"trailers".to_vec()));
    assert_eq!(request_content, b"hello world");
    let trailers = request_trailers.unwrap();
    assert_eq!(field(&trailers, "digest"), Some(b"xyz".to_vec()));
    assert_eq!(field(&trailers, "connection"), None);
    assert_eq!(response_content, b"hello");
    assert_eq!(
        field(&response_trailers.unwrap(), "checksum"),
        Some(b"abc".to_vec())
    );
}

#[test]
fn a_te_that_is_not_trailers_is_not_sent() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut head = None;
    let done = Cell::new(false);
    pair.run(vec![
        Box::pin(async {
            let request = server.accept_request().await.unwrap();
            head = Some(request.head.clone());
            done.set(true);
        }),
        Box::pin(async {
            let _sent = client
                .send_request(request(Method::GET, "/", &[("te", "gzip, trailers")]))
                .await
                .unwrap();
            // Kept until the server has the request: a request dropped is reset.
            while !done.get() {
                yield_now().await;
            }
        }),
    ]);
    assert_eq!(field(head.unwrap().fields(), "te"), None);
}

#[test]
fn the_status_of_a_response_head_says_whether_it_is_final_or_interim() {
    for status in [200, 204, 304, 404, 503] {
        let head = response_head(status, &[("x", "y")]);
        let final_head = FinalResponseHead::try_from(head.clone()).unwrap();
        assert_eq!(final_head.head(), &head);
        assert_eq!(final_head.into_head(), head);
        let Err(InterimResponseHeadError::NotInformational { status: refused }) =
            InterimResponseHead::try_from(head)
        else {
            panic!("{status} is no informational status");
        };
        assert_eq!(refused.get(), get_status(status));
    }
    for status in [100, 102, 103, 199] {
        let head = response_head(status, &[]);
        let interim = InterimResponseHead::try_from(head.clone()).unwrap();
        assert_eq!(interim.into_head(), head);
        let Err(error) = FinalResponseHead::try_from(head) else {
            panic!("a 1xx is no final response");
        };
        assert_eq!(error.status.get(), get_status(status));
        assert_eq!(
            error.to_string(),
            format!("the status {status} of the final response is informational")
        );
    }
    // HTTP/3 has no 101.
    assert_eq!(
        InterimResponseHead::try_from(response_head(101, &[])),
        Err(InterimResponseHeadError::SwitchingProtocols)
    );
}

#[test]
fn informational_responses_come_before_the_final_one_and_are_skipped() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut received = None;
    pair.run(vec![
        Box::pin(async {
            let request = server.accept_request().await.unwrap();
            let mut sender = request.response;
            sender
                .send_interim(interim_head(103, &[("link", "</style.css>; rel=preload")]))
                .await
                .unwrap();
            sender.send_interim(interim_head(102, &[])).await.unwrap();
            // A head that is not final is refused before the sender is
            // given: the sender is still there to send the final response.
            assert!(FinalResponseHead::try_from(response_head(100, &[])).is_err());
            let writer = sender
                .send(final_head(200, &[("content-length", "0")]))
                .await
                .unwrap();
            writer.finish(None).await.unwrap();
        }),
        Box::pin(async {
            let sent = client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .unwrap();
            sent.body.finish(None).await.unwrap();
            let response = sent.response.receive().await.unwrap();
            received = Some(response.head.status());
        }),
    ]);
    assert_eq!(received, Some(get_status(200)));
}

#[test]
fn a_final_response_follows_informational_ones() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut received = None;
    pair.run(vec![
        Box::pin(async {
            let mut sender = server.accept_request().await.unwrap().response;
            sender.send_interim(interim_head(103, &[])).await.unwrap();
            sender.send_interim(interim_head(102, &[])).await.unwrap();
            let writer = sender
                .send(final_head(404, &[("content-length", "0")]))
                .await
                .unwrap();
            writer.finish(None).await.unwrap();
        }),
        Box::pin(async {
            let sent = client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .unwrap();
            received = Some(sent.response.receive().await.unwrap().head);
        }),
    ]);
    assert_eq!(received.unwrap().status(), get_status(404));
}

fn connect_head() -> RequestHead {
    RequestHead::new(
        Method::CONNECT,
        RequestTarget::Authority(Authority::new(b"example.com:443").unwrap()),
        None,
        FieldSection::new(),
    )
    .unwrap()
}

#[test]
fn a_connect_tunnel_carries_bytes_both_ways() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut at_server = Vec::new();
    let mut at_client = Vec::new();
    let mut target = None;
    pair.run(vec![
        Box::pin(async {
            let ReceivedRequest {
                head,
                mut body,
                response,
                ..
            } = server.accept_request().await.unwrap();
            target = Some(head);
            // No Content-Length: a tunnel (RFC 9114 §4.4).
            let mut writer = response.send(final_head(200, &[])).await.unwrap();
            writer
                .send_data(Bytes::from_static(b"220 ready"))
                .await
                .unwrap();
            at_server = read_all(&mut body).await.unwrap();
            writer
                .send_data(Bytes::from_static(b"221 bye"))
                .await
                .unwrap();
            writer.finish(None).await.unwrap();
        }),
        Box::pin(async {
            let sent = client.send_request(connect_head()).await.unwrap();
            let mut writer = sent.body;
            let mut response = sent.response.receive().await.unwrap();
            assert_eq!(response.head.status(), get_status(200));
            writer.send_data(Bytes::from_static(b"HELO")).await.unwrap();
            writer.finish(None).await.unwrap();
            at_client = read_all(&mut response.body).await.unwrap();
        }),
    ]);
    let head = target.unwrap();
    assert_eq!(head.method(), &Method::CONNECT);
    assert!(matches!(head.target(), RequestTarget::Authority(_)));
    assert_eq!(at_server, b"HELO");
    assert_eq!(at_client, b"220 ready221 bye");
}

#[test]
fn content_that_is_longer_than_content_length_is_a_message_error() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut read = None;
    let mut later = None;
    let done = Cell::new(false);
    pair.run(vec![
        Box::pin(async {
            let mut request = server.accept_request().await.unwrap();
            read = Some(read_all(&mut request.body).await);
            // The reader is done for.
            later = Some(request.body.read_chunk(chunk_size(1)).await.map(|_| ()));
            done.set(true);
        }),
        Box::pin(async {
            let sent = client
                .send_request(request(Method::POST, "/", &[("content-length", "5")]))
                .await
                .unwrap();
            let mut writer = sent.body;
            writer
                .send_data(Bytes::from_static(b"abcdef"))
                .await
                .unwrap();
            // Kept until the server has read.
            while !done.get() {
                yield_now().await;
            }
            // The server stopped the stream: more cannot be written.
            assert_eq!(
                writer.send_data(Bytes::from_static(b"x")).await,
                Err(StreamWriteError.into())
            );
        }),
    ]);
    let Some(Err(BodyReadError::ContentLengthMismatch {
        announced: 5,
        received: 6,
    })) = read
    else {
        panic!("expected a mismatch, got {read:?}");
    };
    assert!(matches!(later, Some(Err(BodyReadError::Failed))));
}

#[test]
fn content_that_is_shorter_than_content_length_is_a_message_error_at_its_end() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut read = None;
    pair.run(vec![
        Box::pin(async {
            let mut request = server.accept_request().await.unwrap();
            read = Some(read_all(&mut request.body).await);
        }),
        Box::pin(async {
            let sent = client
                .send_request(request(Method::POST, "/", &[("content-length", "5")]))
                .await
                .unwrap();
            let mut writer = sent.body;
            writer.send_data(Bytes::from_static(b"abc")).await.unwrap();
            writer.finish(None).await.unwrap();
        }),
    ]);
    assert!(matches!(
        read,
        Some(Err(BodyReadError::ContentLengthMismatch {
            announced: 5,
            received: 3
        }))
    ));
}

#[test]
fn a_head_response_may_announce_content_it_does_not_carry() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut content = None;
    pair.run(vec![
        Box::pin(async {
            let sender = server.accept_request().await.unwrap().response;
            let writer = sender
                .send(final_head(200, &[("content-length", "1000")]))
                .await
                .unwrap();
            writer.finish(None).await.unwrap();
        }),
        Box::pin(async {
            let sent = client
                .send_request(request(Method::HEAD, "/", &[]))
                .await
                .unwrap();
            let mut response = sent.response.receive().await.unwrap();
            content = Some(read_all(&mut response.body).await);
        }),
    ]);
    assert!(matches!(content, Some(Ok(content)) if content.is_empty()));
}

#[test]
fn a_rejected_request_is_a_reset_stream_to_the_client() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut outcome = None;
    pair.run(vec![
        Box::pin(async {
            server.accept_request().await.unwrap().reject();
        }),
        Box::pin(async {
            let sent = client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .unwrap();
            outcome = Some(sent.response.receive().await.map(|_| ()));
        }),
    ]);
    assert!(matches!(
        outcome,
        Some(Err(ReceiveResponseError::Stream { .. }))
    ));
}

#[test]
fn a_client_does_not_send_after_a_goaway_frame() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    pair.settle();
    assert_eq!(client.peer_goaway(), None);
    server
        .send_goaway(GoawayId::new(VarInt::from_u32(4)))
        .unwrap();
    pair.settle();
    assert_eq!(
        client.peer_goaway(),
        Some(GoawayId::new(VarInt::from_u32(4)))
    );
    let mut outcome = None;
    pair.run(vec![Box::pin(async {
        outcome = Some(
            client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .map(|_| ()),
        );
    })]);
    assert_eq!(
        outcome,
        Some(Err(SendRequestError::Goaway {
            goaway: GoawayId::new(VarInt::from_u32(4))
        }))
    );
}

#[test]
fn a_request_after_the_goaway_frame_of_a_server_is_turned_away() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    // The server will take no request on the first stream or above.
    server
        .send_goaway(GoawayId::new(VarInt::from_u32(0)))
        .unwrap();
    pair.settle();
    // The client sent the request before it knew, as it would on a stream
    // opened at once: the stream is the first of the client.
    let raw = pair.client_layer.open_bidirectional();
    raw.send.write(&[0x01, 0x03, 0x00, 0x00, 0xd1]);
    pair.settle();
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_REJECTED)
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
    // Nothing for the application to accept.
    let mut outcome = None;
    let mut pending = Box::pin(async {
        outcome = Some(server.accept_request().await.map(|_| ()));
    });
    let _ = common::poll_once(&mut pending);
    drop(pending);
    assert!(outcome.is_none());
    let _ = client;
}

#[test]
fn a_client_accepts_no_request_and_a_server_sends_none() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut outcomes = Vec::new();
    pair.run(vec![Box::pin(async {
        outcomes.push(client.accept_request().await.map(|_| ()).err());
        outcomes.push(None);
        let sent = server
            .send_request(request(Method::GET, "/", &[]))
            .await
            .map(|_| ())
            .err();
        assert_eq!(sent, Some(SendRequestError::NotClient));
    })]);
    assert_eq!(outcomes[0], Some(AcceptRequestError::NotServer));
}

#[test]
fn what_waits_fails_once_the_connection_ended_and_says_how() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut sent = None;
    pair.run(vec![Box::pin(async {
        sent = Some(
            client
                .send_request(request(Method::POST, "/", &[]))
                .await
                .unwrap(),
        );
    })]);
    let sent = sent.unwrap();
    let mut body = sent.body;
    let mut accepted = None;
    let mut response = None;
    pair.run(vec![
        Box::pin(async {
            // The request of the client is there; the next waits for ever.
            let _request = server.accept_request().await.unwrap();
            accepted = Some(server.accept_request().await.map(|_| ()));
        }),
        Box::pin(async {
            // Waits for a response that does not come.
            response = Some(sent.response.receive().await.map(|_| ()));
        }),
        Box::pin(async {
            yield_now().await;
            yield_now().await;
            client.close(ErrorCode::H3_NO_ERROR).unwrap();
        }),
    ]);
    let closed = ConnectionEnd::Closed {
        code: ErrorCode::H3_NO_ERROR,
    };
    let layer_ended = ConnectionEnd::LayerEnded {
        end: LayerEnd::ConnectionClosed,
    };
    assert_eq!(client.end(), Some(closed.clone()));
    assert_eq!(server.end(), Some(layer_ended.clone()));
    assert_eq!(accepted, Some(Err(ended(layer_ended).into())));
    assert!(matches!(
        response,
        Some(Err(ReceiveResponseError::ConnectionEnded { source })) if source.end == closed
    ));
    let mut written = None;
    let mut sending = None;
    pair.run(vec![Box::pin(async {
        written = Some(body.send_data(Bytes::from_static(b"late")).await);
        sending = Some(
            client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .map(|_| ()),
        );
    })]);
    assert_eq!(written, Some(Err(ended(closed.clone()).into())));
    assert_eq!(sending, Some(Err(ended(closed.clone()).into())));
    assert_eq!(
        client.close(ErrorCode::H3_NO_ERROR),
        Err(CloseError::from(ended(closed.clone())))
    );
    assert_eq!(
        client.send_goaway(GoawayId::new(VarInt::from_u32(0))),
        Err(ended(closed).into())
    );
}

#[test]
fn a_read_that_waits_for_the_peer_fails_with_the_end_of_the_connection() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut read = None;
    let mut kept = None;
    pair.run(vec![
        Box::pin(async {
            let mut request = server.accept_request().await.unwrap();
            // The client writes no more: the read waits, and the server closes
            // the connection meanwhile.
            read = Some(read_all(&mut request.body).await);
        }),
        Box::pin(async {
            kept = Some(
                client
                    .send_request(request(Method::POST, "/", &[]))
                    .await
                    .unwrap(),
            );
            yield_now().await;
            yield_now().await;
            yield_now().await;
            server.close(ErrorCode::H3_NO_ERROR).unwrap();
        }),
    ]);
    assert!(matches!(
        read,
        Some(Err(BodyReadError::ConnectionEnded { source }))
            if matches!(source.end, ConnectionEnd::Closed { .. })
    ));
    drop(kept);
}

// Against a peer the test plays.

/// A HEADERS frame with ":method GET, :scheme https, :authority x, :path /".
fn get_request_bytes() -> Vec<u8> {
    // :method GET (17), :scheme https (23), :path / (1), :authority literal
    // with the name index 0 and the value "x".
    let payload = [0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'x'];
    let mut frame = vec![0x01, u8::try_from(payload.len()).unwrap()];
    frame.extend(payload);
    frame
}

/// The HEADERS frame of a response with the static status 200 (index 25),
/// or 103 (index 24).
fn status_frame(index_byte: u8) -> Vec<u8> {
    vec![0x01, 0x03, 0x00, 0x00, index_byte]
}

#[test]
fn a_server_that_drops_what_answers_the_request_resets_the_stream() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let raw = played.peer.open_bidirectional();
    raw.send.write(&get_request_bytes());
    let mut dropped = false;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let request = handle.accept_request().await.unwrap();
            drop(request.response);
            dropped = true;
            // The body is not read: it stops the client when it is dropped,
            // and the request was not answered.
            drop(request.body);
        })],
    );
    assert!(dropped);
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn a_server_that_rejects_the_request_resets_the_stream_with_h3_request_rejected() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let raw = played.peer.open_bidirectional();
    raw.send.write(&get_request_bytes());
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            handle.accept_request().await.unwrap().reject();
        })],
    );
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_REJECTED)
    );
    // The client is told to stop sending with the same code.
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
}

#[test]
fn a_request_body_dropped_after_the_final_response_stops_the_client_with_h3_no_error() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let raw = played.peer.open_bidirectional();
    raw.send.write(&get_request_bytes());
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let request = handle.accept_request().await.unwrap();
            let writer = request
                .response
                .send(final_head(200, &[("content-length", "0")]))
                .await
                .unwrap();
            // The final response is not whole before it is finished.
            let body = request.body;
            writer.finish(None).await.unwrap();
            drop(body);
        })],
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_NO_ERROR));
    assert_eq!(raw.receive.reset_code(), None);
}

#[test]
fn a_request_body_dropped_before_the_final_response_was_finished_abandons_the_request() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let raw = played.peer.open_bidirectional();
    raw.send.write(&get_request_bytes());
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let request = handle.accept_request().await.unwrap();
            let mut writer = request.response.send(final_head(200, &[])).await.unwrap();
            writer.send_data(Bytes::from_static(b"part")).await.unwrap();
            drop(request.body);
            // Still not finished: dropped, it resets the response as well.
            drop(writer);
        })],
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
}

#[test]
fn a_response_writer_dropped_before_it_finished_resets_the_stream() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let raw = played.peer.open_bidirectional();
    raw.send.write(&get_request_bytes());
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let request = handle.accept_request().await.unwrap();
            let mut writer = request.response.send(final_head(200, &[])).await.unwrap();
            writer.send_data(Bytes::from_static(b"par")).await.unwrap();
            drop(writer);
        })],
    );
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    // What was sent before is on the stream: HEADERS, and DATA of 3 octets.
    let sent = raw.receive.read_available();
    assert!(sent.ends_with(&[0x00, 0x03, b'p', b'a', b'r']), "{sent:?}");
}

#[test]
fn a_client_that_drops_the_response_or_the_request_content_ends_both_ways() {
    // The response is dropped: the server is stopped with H3_REQUEST_CANCELLED.
    let mut played = played(Role::Client);
    let handle = played.driver.handle();
    let mut kept = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            kept = Some(
                handle
                    .send_request(request(Method::POST, "/", &[]))
                    .await
                    .unwrap(),
            );
        })],
    );
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    let sent = kept.take().unwrap();
    drop(sent.response);
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    // The request content is dropped before it finished: the stream is reset.
    drop(sent.body);
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
}

#[test]
fn a_response_body_dropped_before_its_end_stops_the_server_with_h3_request_cancelled() {
    let mut played = played(Role::Client);
    let handle = played.driver.handle();
    let mut sent = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            sent = Some(
                handle
                    .send_request(request(Method::GET, "/", &[]))
                    .await
                    .unwrap(),
            );
        })],
    );
    let sent = sent.unwrap();
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    // 200, and a DATA frame of 5 octets of which 2 arrive.
    raw.send.write(&status_frame(0xd9));
    raw.send.write(&[0x00, 0x05, b'h', b'e']);
    let mut body = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let mut response = sent.response.receive().await.unwrap();
            let chunk = response.body.read_chunk(chunk_size(8)).await.unwrap();
            assert_eq!(chunk.unwrap().remaining(), 2);
            body = Some(response.body);
        })],
    );
    assert_eq!(raw.send.stopped(), None);
    drop(body);
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn a_frame_after_the_trailers_fails_the_connection_with_h3_frame_unexpected() {
    for frame in [&[0x00u8, 0x01, b'x'][..], &status_frame(0xd9)[..]] {
        let mut played = played(Role::Server);
        let handle = played.driver.handle();
        let raw = played.peer.open_bidirectional();
        let mut wire = get_request_bytes();
        // Trailers: a literal field "a: b" with the literal name (0x21 is
        // the literal with a name of 1 octet), and then `frame`.
        wire.extend([0x01, 0x06, 0x00, 0x00, 0x21, b'a', 0x01, b'b']);
        wire.extend(frame);
        raw.send.write(&wire);
        let mut read = None;
        run(
            &mut [&mut played.driver],
            vec![Box::pin(async {
                let mut request = handle.accept_request().await.unwrap();
                read = Some(read_all(&mut request.body).await);
            })],
        );
        assert!(
            matches!(
                read,
                Some(Err(BodyReadError::Connection {
                    source: ConnectionError::FrameAfterTrailers
                }))
            ),
            "{read:?}"
        );
        settle(&mut [&mut played.driver]);
        assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    }
}

#[test]
fn a_push_promise_in_a_response_fails_the_connection_with_h3_id_error() {
    let mut played = played(Role::Client);
    let handle = played.driver.handle();
    let mut sent = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            sent = Some(
                handle
                    .send_request(request(Method::GET, "/", &[]))
                    .await
                    .unwrap(),
            );
        })],
    );
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    // PUSH_PROMISE with the Push ID 0 and an empty section.
    raw.send.write(&[0x05, 0x03, 0x00, 0x00, 0x00]);
    let mut outcome = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            outcome = Some(sent.unwrap().response.receive().await.map(|_| ()));
        })],
    );
    assert!(matches!(
        outcome,
        Some(Err(ReceiveResponseError::Connection {
            source: ConnectionError::PushNotAllowed
        }))
    ));
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_ID_ERROR));
}

#[test]
fn a_read_dropped_before_it_completed_leaves_the_reader_abandoned() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut kept = None;
    let mut later = None;
    let done = Cell::new(false);
    pair.run(vec![
        Box::pin(async {
            let mut request = server.accept_request().await.unwrap();
            // Nothing arrives: the read is pending, and is dropped.
            {
                let mut read = Box::pin(request.body.read_chunk(chunk_size(4)));
                assert!(common::poll_once(&mut read).is_pending());
            }
            later = Some(request.body.read_chunk(chunk_size(4)).await.map(|_| ()));
            done.set(true);
        }),
        Box::pin(async {
            kept = Some(
                client
                    .send_request(request(Method::POST, "/", &[]))
                    .await
                    .unwrap(),
            );
            while !done.get() {
                yield_now().await;
            }
        }),
    ]);
    assert!(matches!(later, Some(Err(BodyReadError::Abandoned { .. }))));
    drop(kept);
}

#[test]
fn several_tasks_accept_requests_and_each_request_goes_to_one() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let accepted = std::cell::RefCell::new(Vec::new());
    let done = Cell::new(0);
    let mut tasks: Vec<common::Task<'_>> = Vec::new();
    for _ in 0..3 {
        tasks.push(Box::pin(async {
            let request = server.accept_request().await.unwrap();
            accepted.borrow_mut().push(request.id);
            // Kept until all are accepted.
            done.set(done.get() + 1);
            while done.get() < 3 {
                yield_now().await;
            }
        }));
    }
    tasks.push(Box::pin(async {
        let mut sent = Vec::new();
        for _ in 0..3 {
            sent.push(
                client
                    .send_request(request(Method::GET, "/", &[]))
                    .await
                    .unwrap(),
            );
        }
        while done.get() < 3 {
            yield_now().await;
        }
    }));
    pair.run(tasks);
    let mut ids: Vec<u64> = accepted.borrow().iter().map(|id| id.get().get()).collect();
    ids.sort_unstable();
    assert_eq!(ids, [0, 4, 8]);
}

#[test]
fn a_request_waits_for_the_server_to_allow_another_stream() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    // The server lets the client open one stream.
    pair.client_layer.limit_bidirectional_streams(1);
    let layer = pair.client_layer.clone();
    let sent = Cell::new(0);
    let mut tasks: Vec<common::Task<'_>> = Vec::new();
    for _ in 0..3 {
        tasks.push(Box::pin(async {
            let kept = client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .unwrap();
            sent.set(sent.get() + 1);
            while sent.get() < 3 {
                yield_now().await;
            }
            drop(kept);
        }));
    }
    tasks.push(Box::pin(async {
        for _ in 0..5 {
            yield_now().await;
        }
        // One has the stream, and the others wait.
        assert_eq!(sent.get(), 1);
        layer.limit_bidirectional_streams(3);
        // The server is unused: it only holds the other end.
        let _ = &server;
    }));
    pair.run(tasks);
    assert_eq!(sent.get(), 3);
}

/// A waker that counts how often it is woken.
struct Counting(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Counting {
    fn wake(self: std::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn counting() -> (std::sync::Arc<Counting>, std::task::Waker) {
    let counter = std::sync::Arc::new(Counting(std::sync::atomic::AtomicUsize::new(0)));
    (counter.clone(), std::task::Waker::from(counter))
}

fn woken(counter: &Counting) -> usize {
    counter.0.load(std::sync::atomic::Ordering::SeqCst)
}

#[test]
fn a_task_that_waits_to_accept_is_woken_by_the_request_and_by_the_end() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    pair.settle();
    let (counter, waker) = counting();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut accepting = std::pin::pin!(server.accept_request());
    assert!(accepting.as_mut().poll(&mut cx).is_pending());
    assert_eq!(woken(&counter), 0);
    let mut kept = None;
    pair.run(vec![Box::pin(async {
        kept = Some(
            client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .unwrap(),
        );
    })]);
    pair.settle();
    assert!(woken(&counter) > 0, "the request wakes the waiting task");
    let Poll::Ready(Ok(request)) = accepting.as_mut().poll(&mut cx) else {
        panic!("the request is there");
    };
    drop((request, kept));
    // And a task that waits when the connection ends.
    let (counter, waker) = counting();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut accepting = std::pin::pin!(server.accept_request());
    assert!(accepting.as_mut().poll(&mut cx).is_pending());
    client.close(ErrorCode::H3_NO_ERROR).unwrap();
    pair.settle();
    assert!(woken(&counter) > 0, "the end wakes the waiting task");
    assert!(matches!(
        accepting.as_mut().poll(&mut cx),
        Poll::Ready(Err(AcceptRequestError::ConnectionEnded { .. }))
    ));
}

#[test]
fn a_task_that_waits_to_open_a_stream_is_woken_when_the_peer_allows_one() {
    let mut pair = pair();
    let client = pair.client.handle();
    pair.client_layer.limit_bidirectional_streams(1);
    let mut first = None;
    pair.run(vec![Box::pin(async {
        first = Some(
            client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .unwrap(),
        );
    })]);
    let (counter, waker) = counting();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut second = std::pin::pin!(client.send_request(request(Method::GET, "/", &[])));
    assert!(second.as_mut().poll(&mut cx).is_pending());
    pair.client_layer.limit_bidirectional_streams(2);
    assert!(woken(&counter) > 0, "the limit wakes the waiting task");
    assert!(second.as_mut().poll(&mut cx).is_ready());
    drop(first);
}

#[test]
fn every_task_that_waits_to_accept_is_woken_by_a_request() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    pair.settle();
    let (first_counter, first_waker) = counting();
    let (second_counter, second_waker) = counting();
    let mut first_cx = std::task::Context::from_waker(&first_waker);
    let mut second_cx = std::task::Context::from_waker(&second_waker);
    let mut first = std::pin::pin!(server.accept_request());
    let mut second = std::pin::pin!(server.accept_request());
    assert!(first.as_mut().poll(&mut first_cx).is_pending());
    assert!(second.as_mut().poll(&mut second_cx).is_pending());
    let mut kept = None;
    pair.run(vec![Box::pin(async {
        kept = Some(
            client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .unwrap(),
        );
    })]);
    pair.settle();
    assert!(woken(&first_counter) > 0, "the first task is woken");
    assert!(woken(&second_counter) > 0, "the second task is woken");
    // The request goes to one of them, and the other goes on waiting.
    let taken = [
        first.as_mut().poll(&mut first_cx),
        second.as_mut().poll(&mut second_cx),
    ];
    assert_eq!(taken.iter().filter(|polled| polled.is_ready()).count(), 1);
    drop((taken, kept));
}

#[test]
fn every_task_that_waits_to_open_a_stream_is_woken_when_the_peer_allows_more() {
    let mut pair = pair();
    let client = pair.client.handle();
    pair.client_layer.limit_bidirectional_streams(1);
    let mut first = None;
    pair.run(vec![Box::pin(async {
        first = Some(
            client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .unwrap(),
        );
    })]);
    // Two tasks wait for the limit, each with the layer's wake of its own.
    let (earlier_counter, earlier_waker) = counting();
    let (later_counter, later_waker) = counting();
    let mut earlier_cx = std::task::Context::from_waker(&earlier_waker);
    let mut later_cx = std::task::Context::from_waker(&later_waker);
    let mut earlier = std::pin::pin!(client.send_request(request(Method::GET, "/a", &[])));
    let mut later = std::pin::pin!(client.send_request(request(Method::GET, "/b", &[])));
    assert!(earlier.as_mut().poll(&mut earlier_cx).is_pending());
    assert!(later.as_mut().poll(&mut later_cx).is_pending());
    assert_eq!(woken(&earlier_counter), 0);
    assert_eq!(woken(&later_counter), 0);
    pair.client_layer.limit_bidirectional_streams(3);
    assert!(woken(&earlier_counter) > 0, "the earlier task is woken");
    assert!(woken(&later_counter) > 0, "the later task is woken");
    assert!(earlier.as_mut().poll(&mut earlier_cx).is_ready());
    assert!(later.as_mut().poll(&mut later_cx).is_ready());
    drop(first);
}

#[test]
fn a_task_that_gives_up_waiting_to_open_a_stream_leaves_the_stream_to_the_other() {
    let mut pair = pair();
    let client = pair.client.handle();
    pair.client_layer.limit_bidirectional_streams(1);
    let mut first = None;
    pair.run(vec![Box::pin(async {
        first = Some(
            client
                .send_request(request(Method::GET, "/", &[]))
                .await
                .unwrap(),
        );
    })]);
    let (earlier_counter, earlier_waker) = counting();
    let (_later_counter, later_waker) = counting();
    let mut earlier_cx = std::task::Context::from_waker(&earlier_waker);
    let mut later_cx = std::task::Context::from_waker(&later_waker);
    let mut earlier = std::pin::pin!(client.send_request(request(Method::GET, "/a", &[])));
    let mut later = Box::pin(client.send_request(request(Method::GET, "/b", &[])));
    assert!(earlier.as_mut().poll(&mut earlier_cx).is_pending());
    assert!(later.as_mut().poll(&mut later_cx).is_pending());
    // The later task gives up waiting; the earlier is woken by the limit and
    // takes the stream.
    drop(later);
    pair.client_layer.limit_bidirectional_streams(2);
    assert!(woken(&earlier_counter) > 0, "the earlier task is woken");
    assert!(earlier.as_mut().poll(&mut earlier_cx).is_ready());
    drop(first);
}

/// The bytes of a request stream of `CONNECT example.com:443`, with the
/// content the frames after it give.
fn connect_request_bytes(after: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x00, 0x00, 0xcf, 0x50, 0x0f];
    payload.extend(b"example.com:443");
    let mut bytes = vec![0x01, u8::try_from(payload.len()).unwrap()];
    bytes.extend(payload);
    bytes.extend(after);
    bytes
}

/// A HEADERS frame whose field section is empty: trailers, or what is no
/// trailers in a tunnel.
const EMPTY_HEADERS: [u8; 4] = [0x01, 0x02, 0x00, 0x00];

#[test]
fn a_headers_frame_in_the_tunnel_of_a_connect_request_fails_the_connection() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let raw = played.peer.open_bidirectional();
    let mut after = vec![0x00, 0x02, b'h', b'i'];
    after.extend(EMPTY_HEADERS);
    raw.send.write(&connect_request_bytes(&after));
    let mut read = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let mut request = handle.accept_request().await.unwrap();
            read = Some(read_all(&mut request.body).await);
        })],
    );
    assert!(
        matches!(
            read,
            Some(Err(BodyReadError::Connection {
                source: ConnectionError::FrameInTunnel
            }))
        ),
        "{read:?}"
    );
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn a_headers_frame_in_the_tunnel_of_a_connect_response_fails_the_connection() {
    let mut played = played(Role::Client);
    let handle = played.driver.handle();
    let mut sent = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            sent = Some(handle.send_request(connect_head()).await.unwrap());
        })],
    );
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    let mut bytes = status_frame(0xd9);
    bytes.extend([0x00, 0x02, b'h', b'i']);
    bytes.extend(EMPTY_HEADERS);
    raw.send.write(&bytes);
    let mut read = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let mut response = sent.unwrap().response.receive().await.unwrap();
            assert_eq!(response.head.status(), get_status(200));
            read = Some(read_all(&mut response.body).await);
        })],
    );
    assert!(
        matches!(
            read,
            Some(Err(BodyReadError::Connection {
                source: ConnectionError::FrameInTunnel
            }))
        ),
        "{read:?}"
    );
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn a_headers_frame_after_the_content_of_a_refused_connect_is_the_trailers() {
    // A CONNECT whose response is not 2xx is a message, with trailers.
    let mut played = played(Role::Client);
    let handle = played.driver.handle();
    let mut sent = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            sent = Some(handle.send_request(connect_head()).await.unwrap());
        })],
    );
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    // :status 404 is line 27 of the static table.
    let mut bytes = status_frame(0xdb);
    bytes.extend(EMPTY_HEADERS);
    raw.send.write(&bytes);
    raw.send.end();
    let mut outcome = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let mut response = sent.unwrap().response.receive().await.unwrap();
            let content = read_all(&mut response.body).await;
            outcome = Some((
                response.head.status(),
                content,
                response.body.trailers().cloned(),
            ));
        })],
    );
    let (status, content, trailers) = outcome.expect("the task finished");
    assert_eq!(status, get_status(404));
    assert_eq!(content.unwrap(), b"");
    assert!(trailers.unwrap().is_empty());
}

#[test]
fn a_goaway_frame_turns_away_a_request_that_waits_to_be_accepted() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let first = played.peer.open_bidirectional();
    first.send.write(&get_request_bytes());
    let second = played.peer.open_bidirectional();
    second.send.write(&get_request_bytes());
    played.settle();
    // Both heads were read; none is taken. A GOAWAY frame names the second.
    handle
        .send_goaway(GoawayId::new(VarInt::from_u32(4)))
        .unwrap();
    played.settle();
    let mut accepted = Vec::new();
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            accepted.push(handle.accept_request().await.unwrap().id);
            // Nothing else comes: the second request was turned away.
            let mut again = std::pin::pin!(handle.accept_request());
            yield_now().await;
            assert!(poll_ready(again.as_mut()).is_none());
        })],
    );
    assert_eq!(
        accepted,
        [hatate_connection::quic::SendStream::stream_id(&first.send)]
    );
    assert_eq!(
        second.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_REJECTED)
    );
    assert_eq!(second.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
}

fn poll_ready<F: Future>(future: std::pin::Pin<&mut F>) -> Option<F::Output> {
    match future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

#[test]
fn a_goaway_frame_may_not_name_a_request_the_application_took() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut sent = None;
    let mut taken = None;
    pair.run(vec![
        Box::pin(async {
            taken = Some(server.accept_request().await.unwrap());
        }),
        Box::pin(async {
            sent = Some(
                client
                    .send_request(request(Method::GET, "/", &[]))
                    .await
                    .unwrap(),
            );
        }),
    ]);
    let id = taken.as_ref().unwrap().id;
    let zero = GoawayId::new(VarInt::from_u32(0));
    assert_eq!(
        server.send_goaway(zero),
        Err(SendGoawayError::Accepted {
            id: zero,
            accepted: id
        })
    );
    assert_eq!(
        server.send_goaway(GoawayId::new(VarInt::from_u32(4))),
        Ok(())
    );
    drop((sent, taken));
}

#[test]
fn a_client_does_not_send_a_request_with_a_protocol() {
    let mut pair = pair();
    let client = pair.client.handle();
    let head = RequestHead::new(
        Method::CONNECT,
        RequestTarget::Uri(
            iku_semantics::target::TargetUri::new(
                iku_uri::Scheme::from_static("https").unwrap(),
                Some(Authority::new(b"example.com").unwrap()),
                iku_uri::PathAndQuery::from_static("/chat").unwrap(),
            )
            .unwrap(),
        ),
        Some(iku_semantics::protocol::Protocol::new(Bytes::from_static(b"websocket")).unwrap()),
        FieldSection::new(),
    )
    .unwrap();
    let mut outcome = None;
    pair.run(vec![Box::pin(async {
        outcome = Some(client.send_request(head).await.map(|_| ()));
    })]);
    assert_eq!(outcome, Some(Err(SendRequestError::ExtendedConnect)));
    // No stream was opened for it.
    assert!(pair.server.handle().end().is_none());
}

#[test]
fn the_host_field_is_not_sent_with_an_authority() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut served = None;
    let mut kept = None;
    pair.run(vec![
        Box::pin(async {
            let request = server.accept_request().await.unwrap();
            served = Some(request.head);
            // Held until the client is done with the stream.
            yield_now().await;
        }),
        Box::pin(async {
            // A Host that differs from the authority would make the request
            // malformed for the server, and it is not written.
            let sent = client
                .send_request(request(
                    Method::GET,
                    "/",
                    &[("host", "other.example"), ("accept", "*/*")],
                ))
                .await
                .unwrap();
            kept = Some(sent);
        }),
    ]);
    let head = served.expect("the request is accepted");
    assert_eq!(field(head.fields(), "host"), None);
    assert_eq!(field(head.fields(), "accept"), Some(b"*/*".to_vec()));
}

#[test]
fn the_driver_dropped_before_the_connection_ended_ends_it_and_wakes_what_waits() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    played.settle();
    let (counter, waker) = counting();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut accepting = std::pin::pin!(handle.accept_request());
    assert!(accepting.as_mut().poll(&mut cx).is_pending());
    drop(played.driver);
    assert!(woken(&counter) > 0, "what waits is woken");
    assert!(matches!(
        accepting.as_mut().poll(&mut cx),
        Poll::Ready(Err(AcceptRequestError::ConnectionEnded { source }))
            if source.end == ConnectionEnd::DriverDropped
    ));
    assert_eq!(handle.end(), Some(ConnectionEnd::DriverDropped));
    assert_eq!(
        played.observer.closed(),
        Some((true, ErrorCode::H3_INTERNAL_ERROR))
    );
}

#[test]
fn the_driver_dropped_after_the_connection_ended_changes_nothing() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    played
        .driver
        .handle()
        .close(ErrorCode::H3_NO_ERROR)
        .unwrap();
    assert!(played.settle());
    drop(played.driver);
    assert!(matches!(handle.end(), Some(ConnectionEnd::Closed { .. })));
    assert_eq!(
        played.observer.closed(),
        Some((true, ErrorCode::H3_NO_ERROR))
    );
}

/// A client that sent a request, whose server wrote `bytes` to the request
/// stream: the connection, the request, and the stream of the server.
fn client_answered_with(
    bytes: &[u8],
) -> (
    common::Played,
    hatate_connection::SentRequest<Shared>,
    hatate_connection::test_support::MemoryBidirectionalStream,
) {
    let mut played = played(Role::Client);
    let handle = played.driver.handle();
    let mut sent = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            sent = Some(
                handle
                    .send_request(request(Method::GET, "/", &[]))
                    .await
                    .unwrap(),
            );
        })],
    );
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    raw.send.write(bytes);
    (played, sent.unwrap(), raw)
}

/// The bytes of a HEADERS frame whose payload is longer than any this
/// endpoint reads, of which none is sent.
const HEADERS_OVER_THE_LIMIT: [u8; 5] = [0x01, 0x80, 0x01, 0x00, 0x01];

#[test]
fn a_response_head_that_is_malformed_or_too_large_is_a_message_error() {
    // No `:status`: an empty section.
    let (mut played, sent, raw) = client_answered_with(&EMPTY_HEADERS);
    let mut outcome = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            outcome = Some(sent.response.receive().await.map(|_| ()));
        })],
    );
    assert!(matches!(
        outcome,
        Some(Err(ReceiveResponseError::MalformedResponse { .. }))
    ));
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(played.closed_with(), None);

    let (mut played, sent, raw) = client_answered_with(&HEADERS_OVER_THE_LIMIT);
    let mut outcome = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            outcome = Some(sent.response.receive().await.map(|_| ()));
        })],
    );
    assert!(matches!(
        outcome,
        Some(Err(ReceiveResponseError::HeadTooLarge))
    ));
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_101_response_is_a_message_error() {
    // :status with the name index 24 (the line of 103) and the value 101.
    let (mut played, sent, raw) =
        client_answered_with(&[0x01, 0x08, 0x00, 0x00, 0x5f, 0x09, 0x03, b'1', b'0', b'1']);
    let mut outcome = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            outcome = Some(sent.response.receive().await.map(|_| ()));
        })],
    );
    assert!(matches!(
        outcome,
        Some(Err(ReceiveResponseError::SwitchingProtocols))
    ));
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
}

#[test]
fn data_before_the_final_response_fails_the_connection_with_h3_frame_unexpected() {
    let (mut played, sent, _raw) = client_answered_with(&[0x00, 0x01, b'x']);
    let mut outcome = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            outcome = Some(sent.response.receive().await.map(|_| ()));
        })],
    );
    assert!(matches!(
        outcome,
        Some(Err(ReceiveResponseError::Connection {
            source: ConnectionError::ResponseWithoutHeaders
        }))
    ));
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn trailers_that_are_malformed_or_too_large_are_a_message_error() {
    // The trailers have `:status`, which trailers cannot.
    let mut bytes = status_frame(0xd9);
    bytes.extend([0x01, 0x03, 0x00, 0x00, 0xd9]);
    let (mut played, sent, raw) = client_answered_with(&bytes);
    let mut outcome = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let mut response = sent.response.receive().await.unwrap();
            outcome = Some(read_all(&mut response.body).await);
        })],
    );
    assert!(
        matches!(outcome, Some(Err(BodyReadError::MalformedTrailers { .. }))),
        "{outcome:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));

    let mut bytes = status_frame(0xd9);
    bytes.extend(HEADERS_OVER_THE_LIMIT);
    let (mut played, sent, raw) = client_answered_with(&bytes);
    let mut outcome = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let mut response = sent.response.receive().await.unwrap();
            outcome = Some(read_all(&mut response.body).await);
        })],
    );
    assert!(
        matches!(outcome, Some(Err(BodyReadError::TrailersTooLarge))),
        "{outcome:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_push_promise_on_the_request_stream_of_a_server_fails_the_connection() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let raw = played.peer.open_bidirectional();
    let mut bytes = get_request_bytes();
    // PUSH_PROMISE with the Push ID 0 and an empty section: a client sends
    // none (RFC 9114 §7.2.5).
    bytes.extend([0x05, 0x03, 0x00, 0x00, 0x00]);
    raw.send.write(&bytes);
    let mut read = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let mut request = handle.accept_request().await.unwrap();
            read = Some(read_all(&mut request.body).await);
        })],
    );
    assert!(
        matches!(
            read,
            Some(Err(BodyReadError::Connection {
                source: ConnectionError::RequestStream { code }
            })) if code == ErrorCode::H3_FRAME_UNEXPECTED
        ),
        "{read:?}"
    );
    settle(&mut [&mut played.driver]);
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}
