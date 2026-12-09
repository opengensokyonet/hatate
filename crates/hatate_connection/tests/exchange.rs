//! Requests and responses between a client and a server, through the two ends
//! of a request stream (RFC 9114 §4).
mod common;

use std::cell::Cell;

use common::{
    Seen, accept, content, data_lengths, field, open, pair, read_all, read_frame, read_head,
    request, request_headers, request_of, response_headers, status_of, trailers, write_data,
    yield_now,
};
use hatate_connection::{
    Headers, PseudoHeaders, ReadRequestStreamError, RequestPseudoHeaders, WriteRequestStreamError,
    quic::StreamId,
};
use hatate_wire::error_code::ErrorCode;
use iku_semantics::{
    field::FieldSection,
    head::{RequestHead, ResponseHead},
    method::Method,
    target::RequestTarget,
};
use iku_uri::Authority;
use sakuya_var_int::VarInt;

#[test]
fn a_get_without_content_is_answered() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut served = None;
    let mut answered = None;
    pair.run(vec![
        Box::pin(async {
            let (mut reader, mut writer) = accept(&server).await;
            let head = request_of(read_head(&mut reader).await);
            assert_eq!(read_frame(&mut reader).await.unwrap(), Seen::End);
            served = Some((reader.id(), head));
            writer
                .write_headers(&response_headers(200, &[("content-length", "0")]))
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let (mut reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(
                    Method::GET,
                    "/index",
                    &[("accept", "*/*")],
                ))
                .await
                .unwrap();
            writer.finish().unwrap();
            let (seen, end) = read_all(&mut reader).await;
            end.unwrap();
            assert_eq!(seen.len(), 1);
            let Seen::Headers(head) = seen.into_iter().next().unwrap() else {
                panic!("the head of the response");
            };
            answered = Some((reader.id(), head));
        }),
    ]);
    let (id, head) = served.unwrap();
    assert_eq!(id, StreamId::new(VarInt::from_u32(0)));
    assert_eq!(head.method(), &Method::GET);
    assert_eq!(field(head.fields(), "accept"), Some(b"*/*".to_vec()));
    let (client_id, response) = answered.unwrap();
    assert_eq!(client_id, id);
    assert_eq!(status_of(response), 200);
}

#[test]
fn a_post_with_content_and_trailers_is_answered_with_the_same() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut request_seen = None;
    let mut response_seen = None;
    pair.run(vec![
        Box::pin(async {
            let (mut reader, mut writer) = accept(&server).await;
            let (seen, end) = read_all(&mut reader).await;
            end.unwrap();
            request_seen = Some(seen);
            writer
                .write_headers(&response_headers(200, &[("content-length", "5")]))
                .await
                .unwrap();
            write_data(&mut writer, b"he").await;
            // An empty payload is a DATA frame of the length 0.
            write_data(&mut writer, b"").await;
            write_data(&mut writer, b"llo").await;
            writer
                .write_headers(&trailers(&[("checksum", "abc")]))
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let (mut reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(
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
            write_data(&mut writer, b"hello ").await;
            write_data(&mut writer, b"world").await;
            // The writer does not remove a field that HTTP/3 does not
            // carry from what it is given, and it is as it was.
            let refused = writer
                .write_headers(&trailers(&[("digest", "xyz"), ("connection", "close")]))
                .await;
            assert!(
                matches!(
                    refused,
                    Err(WriteRequestStreamError::ConnectionSpecificField { .. })
                ),
                "{refused:?}"
            );
            writer
                .write_headers(&trailers(&[("digest", "xyz")]))
                .await
                .unwrap();
            writer.finish().unwrap();
            let (seen, end) = read_all(&mut reader).await;
            end.unwrap();
            response_seen = Some(seen);
        }),
    ]);
    let seen = request_seen.unwrap();
    let [
        Seen::Headers(head),
        Seen::Data(_),
        Seen::Data(_),
        Seen::Headers(request_trailers),
    ] = &seen[..]
    else {
        panic!("the head, two DATA frames and the trailers, got {seen:?}");
    };
    let head = request_of(head.clone());
    assert_eq!(head.method(), &Method::POST);
    assert_eq!(field(head.fields(), "connection"), None);
    assert_eq!(field(head.fields(), "keep-alive"), None);
    assert_eq!(field(head.fields(), "te"), Some(b"trailers".to_vec()));
    assert_eq!(content(&seen), b"hello world");
    assert_eq!(request_trailers.pseudo, PseudoHeaders::Trailers);
    assert_eq!(
        field(&request_trailers.fields, "digest"),
        Some(b"xyz".to_vec())
    );

    let seen = response_seen.unwrap();
    assert_eq!(content(&seen), b"hello");
    assert_eq!(data_lengths(&seen), [2, 0, 3]);
    let Some(Seen::Headers(response_trailers)) = seen.last() else {
        panic!("the trailers come last, got {seen:?}");
    };
    assert_eq!(response_trailers.pseudo, PseudoHeaders::Trailers);
    assert_eq!(
        field(&response_trailers.fields, "checksum"),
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
            let (mut reader, _writer) = accept(&server).await;
            head = Some(request_of(read_head(&mut reader).await));
            done.set(true);
        }),
        Box::pin(async {
            let (_reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(
                    Method::GET,
                    "/",
                    &[("te", "gzip, trailers")],
                ))
                .await
                .unwrap();
            // Kept until the server has the request: a writer dropped
            // before it finished resets the stream.
            while !done.get() {
                yield_now().await;
            }
        }),
    ]);
    assert_eq!(field(head.unwrap().fields(), "te"), None);
}

#[test]
fn informational_responses_come_before_the_final_one_and_are_all_given() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut statuses = Vec::new();
    pair.run(vec![
        Box::pin(async {
            let (mut reader, mut writer) = accept(&server).await;
            read_head(&mut reader).await;
            writer
                .write_headers(&response_headers(
                    103,
                    &[("link", "</style.css>; rel=preload")],
                ))
                .await
                .unwrap();
            writer
                .write_headers(&response_headers(102, &[]))
                .await
                .unwrap();
            // HTTP/3 has no 101; the writer is as it was.
            let refused = writer.write_headers(&response_headers(101, &[])).await;
            assert!(
                matches!(refused, Err(WriteRequestStreamError::SwitchingProtocols)),
                "{refused:?}"
            );
            writer
                .write_headers(&response_headers(404, &[("content-length", "0")]))
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let (mut reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(Method::GET, "/", &[]))
                .await
                .unwrap();
            writer.finish().unwrap();
            let (seen, end) = read_all(&mut reader).await;
            end.unwrap();
            for frame in seen {
                let Seen::Headers(head) = frame else {
                    panic!("only heads come, got {frame:?}");
                };
                statuses.push(status_of(head));
            }
        }),
    ]);
    // The reader skips none of them: telling the final response from the
    // interim ones is the application's.
    assert_eq!(statuses, [103, 102, 404]);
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
            let (mut reader, mut writer) = accept(&server).await;
            target = Some(request_of(read_head(&mut reader).await));
            // No Content-Length: a tunnel (RFC 9114 §4.4).
            writer
                .write_headers(&response_headers(200, &[]))
                .await
                .unwrap();
            write_data(&mut writer, b"220 ready").await;
            let (seen, end) = read_all(&mut reader).await;
            end.unwrap();
            at_server = content(&seen);
            write_data(&mut writer, b"221 bye").await;
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let (mut reader, mut writer) = open(&client).await;
            writer
                .write_headers(&Headers::from(&connect_head()))
                .await
                .unwrap();
            let response = read_head(&mut reader).await;
            assert_eq!(status_of(response), 200);
            write_data(&mut writer, b"HELO").await;
            writer.finish().unwrap();
            let (seen, end) = read_all(&mut reader).await;
            end.unwrap();
            at_client = content(&seen);
        }),
    ]);
    let head = target.unwrap();
    assert_eq!(head.method(), &Method::CONNECT);
    assert!(matches!(head.target(), RequestTarget::Authority(_)));
    assert_eq!(at_server, b"HELO");
    assert_eq!(at_client, b"220 ready221 bye");
}

#[test]
fn content_that_is_longer_than_content_length_is_malformed() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut read = None;
    let mut later = None;
    let done = Cell::new(false);
    pair.run(vec![
        Box::pin(async {
            let (mut reader, _writer) = accept(&server).await;
            read_head(&mut reader).await;
            read = Some(read_frame(&mut reader).await);
            // The reader is done for.
            later = Some(read_frame(&mut reader).await);
            done.set(true);
        }),
        Box::pin(async {
            let (_reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(
                    Method::POST,
                    "/",
                    &[("content-length", "5")],
                ))
                .await
                .unwrap();
            write_data(&mut writer, b"abcdef").await;
            // Kept until the server has read.
            while !done.get() {
                yield_now().await;
            }
            // The server stopped the stream: more cannot be written.
            let written = writer.write_data(bytes::Bytes::from_static(b"x")).await;
            assert!(
                matches!(written, Err(WriteRequestStreamError::Stream { .. })),
                "{written:?}"
            );
        }),
    ]);
    assert!(
        matches!(read, Some(Err(ReadRequestStreamError::Malformed { .. }))),
        "{read:?}"
    );
    assert!(
        matches!(later, Some(Err(ReadRequestStreamError::Failed))),
        "{later:?}"
    );
}

#[test]
fn a_malformed_request_stops_the_reader_and_the_server_may_still_answer() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut read = None;
    let mut answered = None;
    pair.run(vec![
        Box::pin(async {
            let (mut reader, mut writer) = accept(&server).await;
            read_head(&mut reader).await;
            read = Some(read_frame(&mut reader).await);
            // The writer is not touched by the reader's failure: an error
            // response is written (RFC 9114 §4.1.2).
            writer
                .write_headers(&response_headers(400, &[("content-length", "0")]))
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let (mut reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(
                    Method::POST,
                    "/",
                    &[("content-length", "1")],
                ))
                .await
                .unwrap();
            write_data(&mut writer, b"ab").await;
            let (seen, end) = read_all(&mut reader).await;
            end.unwrap();
            let Some(Seen::Headers(head)) = seen.into_iter().next() else {
                panic!("the response");
            };
            answered = Some(status_of(head));
            drop(writer);
        }),
    ]);
    assert!(
        matches!(read, Some(Err(ReadRequestStreamError::Malformed { .. }))),
        "{read:?}"
    );
    assert_eq!(answered, Some(400));
}

#[test]
fn content_that_is_shorter_than_content_length_is_malformed_at_its_end() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut read = None;
    pair.run(vec![
        Box::pin(async {
            let (mut reader, _writer) = accept(&server).await;
            read = Some(read_all(&mut reader).await);
        }),
        Box::pin(async {
            let (_reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(
                    Method::POST,
                    "/",
                    &[("content-length", "5")],
                ))
                .await
                .unwrap();
            write_data(&mut writer, b"abc").await;
            writer.finish().unwrap();
        }),
    ]);
    let (seen, end) = read.unwrap();
    // What came before is given; the end is what is malformed.
    assert_eq!(content(&seen), b"abc");
    assert!(
        matches!(end, Err(ReadRequestStreamError::Malformed { .. })),
        "{end:?}"
    );
}

#[test]
fn a_head_response_may_announce_content_it_does_not_carry() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut seen = None;
    pair.run(vec![
        Box::pin(async {
            let (mut reader, mut writer) = accept(&server).await;
            // The writer learns the method from the reader of the stream.
            read_head(&mut reader).await;
            writer
                .write_headers(&response_headers(200, &[("content-length", "1000")]))
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let (mut reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(Method::HEAD, "/", &[]))
                .await
                .unwrap();
            writer.finish().unwrap();
            seen = Some(read_all(&mut reader).await);
        }),
    ]);
    let (seen, end) = seen.unwrap();
    end.unwrap();
    assert_eq!(seen.len(), 1);
    assert!(content(&seen).is_empty());
}

#[test]
fn a_request_the_server_rejects_is_a_reset_stream_to_the_client() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut outcome = None;
    let mut written = None;
    let done = Cell::new(false);
    pair.run(vec![
        Box::pin(async {
            // There is no method that rejects: the server stops the request
            // and resets the response with the code.
            let (mut reader, writer) = accept(&server).await;
            reader.stop_sending(ErrorCode::H3_REQUEST_REJECTED);
            writer.reset(ErrorCode::H3_REQUEST_REJECTED);
            done.set(true);
        }),
        Box::pin(async {
            let (mut reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(Method::GET, "/", &[]))
                .await
                .unwrap();
            outcome = Some(read_frame(&mut reader).await);
            while !done.get() {
                yield_now().await;
            }
            written = Some(writer.write_data(bytes::Bytes::from_static(b"x")).await);
        }),
    ]);
    assert!(
        matches!(outcome, Some(Err(ReadRequestStreamError::Stream { .. }))),
        "{outcome:?}"
    );
    assert!(
        matches!(written, Some(Err(WriteRequestStreamError::Stream { .. }))),
        "{written:?}"
    );
}

#[test]
fn a_host_field_is_not_written_for_a_request_with_an_authority() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut served = None;
    let done = Cell::new(false);
    pair.run(vec![
        Box::pin(async {
            let (mut reader, _writer) = accept(&server).await;
            served = Some(request_of(read_head(&mut reader).await));
            done.set(true);
        }),
        Box::pin(async {
            // A Host that differs from the authority would make the request
            // malformed for the server, and the conversion leaves it out.
            let (_reader, mut writer) = open(&client).await;
            writer
                .write_headers(&request_headers(
                    Method::GET,
                    "/",
                    &[("host", "other.example"), ("accept", "*/*")],
                ))
                .await
                .unwrap();
            while !done.get() {
                yield_now().await;
            }
        }),
    ]);
    let head = served.expect("the request is accepted");
    assert_eq!(field(head.fields(), "host"), None);
    assert_eq!(field(head.fields(), "accept"), Some(b"*/*".to_vec()));
}

#[test]
fn a_client_writes_no_request_with_a_protocol_the_server_did_not_enable() {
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
        Some(
            iku_semantics::protocol::Protocol::new(bytes::Bytes::from_static(b"websocket"))
                .unwrap(),
        ),
        FieldSection::new(),
    )
    .unwrap();
    let mut refused = None;
    let mut then = None;
    pair.run(vec![Box::pin(async {
        let (_reader, mut writer) = open(&client).await;
        let headers = Headers::from(&head);
        assert!(matches!(
            headers.pseudo,
            PseudoHeaders::Request(RequestPseudoHeaders::ExtendedConnect { .. })
        ));
        refused = Some(writer.write_headers(&headers).await);
        // The writer is as it was: a request without it is written.
        then = Some(
            writer
                .write_headers(&request_headers(Method::GET, "/", &[]))
                .await,
        );
    })]);
    assert!(
        matches!(
            refused,
            Some(Err(WriteRequestStreamError::ExtendedConnectNotEnabled))
        ),
        "{refused:?}"
    );
    assert!(matches!(then, Some(Ok(()))), "{then:?}");
}

#[test]
fn the_heads_of_iku_are_what_the_two_ends_give_back() {
    // A head goes through the conversions and the wire and comes back whole.
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let sent = request(
        Method::PUT,
        "/a/b?c=d",
        &[("accept", "text/plain"), ("x-a", "1"), ("x-a", "2")],
    );
    let mut served = None;
    let mut answered = None;
    pair.run(vec![
        Box::pin(async {
            let (mut reader, mut writer) = accept(&server).await;
            served = Some(request_of(read_head(&mut reader).await));
            writer
                .write_headers(&response_headers(201, &[("location", "/a/b")]))
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let (mut reader, mut writer) = open(&client).await;
            writer.write_headers(&Headers::from(&sent)).await.unwrap();
            writer.finish().unwrap();
            let response = ResponseHead::try_from(read_head(&mut reader).await).unwrap();
            answered = Some(response);
        }),
    ]);
    assert_eq!(served.unwrap(), sent);
    let answered = answered.unwrap();
    assert_eq!(answered.status().get(), 201);
    assert_eq!(field(answered.fields(), "location"), Some(b"/a/b".to_vec()));
}
