//! The frames a writer writes, and what a reader reads back of them.
use super::*;

#[test]
fn a_client_writes_a_request_and_a_server_reads_the_same_frames_back() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    let head = get(&[("accept", "*/*"), ("x-custom", "value")]);
    let tail = trailers(&[("x-trailer", "done")]);
    rig.run(async {
        open.writer.write_headers(&head).await.unwrap();
        open.writer.write_data(data(b"hello")).await.unwrap();
        open.writer
            .write_data(Bytes::from_static(b", world"))
            .await
            .unwrap();
        open.writer.write_headers(&tail).await.unwrap();
    });
    let bytes = open.written();
    let seen = read_back(&mut rig, Role::Server, &bytes);
    assert_eq!(
        seen,
        [
            Seen::Headers(head),
            Seen::Data(b"hello".to_vec()),
            Seen::Data(b", world".to_vec()),
            Seen::Headers(tail),
        ]
    );
}

#[test]
fn a_server_writes_responses_and_a_client_reads_the_same_frames_back() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Server);
    let frames = [
        response(103, &[("link", "</style.css>; rel=preload")]),
        response(200, &[("content-type", "text/plain")]),
    ];
    let tail = trailers(&[("x-trailer", "done")]);
    rig.run(async {
        for head in &frames {
            open.writer.write_headers(head).await.unwrap();
        }
        open.writer.write_data(data(b"body")).await.unwrap();
        open.writer.write_headers(&tail).await.unwrap();
    });
    let bytes = open.written();
    open.writer.finish().unwrap();
    assert!(open.peer_receive.finished());
    let seen = read_back(&mut rig, Role::Client, &bytes);
    let [interim, last] = frames;
    assert_eq!(
        seen,
        [
            Seen::Headers(interim),
            Seen::Headers(last),
            Seen::Data(b"body".to_vec()),
            Seen::Headers(tail),
        ]
    );
}

#[test]
fn the_bytes_on_the_wire_are_a_frame_head_and_a_static_field_section() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Server);
    rig.run(async {
        open.writer
            .write_headers(&response(200, &[]))
            .await
            .unwrap();
        open.writer.write_data(data(b"hello")).await.unwrap();
        open.writer.write_data(data(b"")).await.unwrap();
    });
    // HEADERS of 3 octets: a zero prefix and `:status: 200`, which is the
    // static entry 25.
    assert_eq!(
        open.written(),
        [
            &[0x01, 0x03, 0x00, 0x00, 0xd9][..],
            &[0x00, 0x05],
            b"hello",
            &[0x00, 0x00],
        ]
        .concat()
    );
}

#[test]
fn a_request_head_is_written_with_its_pseudo_header_fields_first() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    // `:method: GET`, `:scheme: https`, `:path: /` are static entries 17, 23
    // and 1, and `:authority` is a Huffman-encoded literal after the name of
    // entry 0.
    let expected = [
        0x01, 0x0f, 0x00, 0x00, 0xd1, 0xd7, 0x50, 0x88, 0x2f, 0x91, 0xd3, 0x5d, 0x05, 0x5c, 0x87,
        0xa7, 0xc1,
    ];
    assert_eq!(open.written(), expected);
}

#[test]
fn the_other_forms_of_a_request_are_written_and_read_back() {
    let mut rig = Rig::new();
    let asterisk = Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Asterisk {
            scheme: Scheme::HTTPS,
            authority: Some(authority("example.com")),
        }),
        fields: fields(&[]),
    };
    for head in [asterisk, connect()] {
        let mut open = rig.writer(Role::Client);
        rig.run(open.writer.write_headers(&head)).unwrap();
        let bytes = open.written();
        assert_eq!(
            read_back(&mut rig, Role::Server, &bytes),
            [Seen::Headers(head)]
        );
    }
    let mut open = rig.writer(Role::Client);
    open.writer.enable_extended_connect();
    let head = extended_connect();
    rig.run(open.writer.write_headers(&head)).unwrap();
    let bytes = open.written();
    assert_eq!(
        read_back_with_extended_connect(&mut rig, &bytes),
        [Seen::Headers(head)]
    );
}

/// As [`read_back`] for a server that enabled the extended CONNECT.
pub(super) fn read_back_with_extended_connect(rig: &mut Rig, bytes: &[u8]) -> Vec<Seen> {
    let (mut reader, peer) = rig.reader_on(Role::Server, bytes);
    reader.enable_extended_connect();
    peer.end();
    let mut seen = Vec::new();
    loop {
        match rig.run(read_frame(&mut reader)).unwrap() {
            Seen::End => return seen,
            frame => seen.push(frame),
        }
    }
}

#[test]
fn the_head_that_a_head_of_iku_makes_is_written_without_the_fields_http3_lacks() {
    let mut rig = Rig::new();
    let head = iku_semantics::head::RequestHead::new(
        Method::POST,
        iku_semantics::target::RequestTarget::Uri(
            iku_semantics::target::TargetUri::new(
                Scheme::HTTPS,
                Some(authority("example.com")),
                PathAndQuery::from_static("/submit").unwrap(),
            )
            .unwrap(),
        ),
        None,
        fields(&[
            ("host", "example.com"),
            ("connection", "keep-alive"),
            ("te", "trailers"),
            ("content-type", "text/plain"),
        ]),
    )
    .unwrap();
    let headers = Headers::from(&head);
    let mut open = rig.writer(Role::Client);
    rig.run(open.writer.write_headers(&headers)).unwrap();
    let bytes = open.written();
    let [Seen::Headers(read)] = &read_back(&mut rig, Role::Server, &bytes)[..] else {
        panic!("one HEADERS frame");
    };
    assert_eq!(read, &headers);
    let names: Vec<_> = read
        .fields
        .iter()
        .map(|line| line.name.as_bytes())
        .collect();
    assert_eq!(names, [&b"content-type"[..], b"te"]);
}

#[test]
fn a_payload_is_a_frame_of_the_length_it_tells_and_is_written_as_it_is() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    let body = [7u8; 300];
    rig.run(async {
        open.writer.write_headers(&get(&[])).await.unwrap();
        open.writer.write_data(&body[..]).await.unwrap();
    });
    let bytes = open.written();
    // The head, then a DATA frame whose Length is a two-octet integer.
    let frame = &bytes[bytes.len() - 303..];
    assert_eq!(&frame[..3], &[0x00, 0x41, 0x2c]);
    assert_eq!(&frame[3..], &body[..]);
}

#[test]
fn only_data_frames_follow_the_head_of_a_connect_request() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    rig.run(async {
        open.writer.write_headers(&connect()).await.unwrap();
        open.writer.write_data(data(b"tunnel")).await.unwrap();
        open.writer.write_data(data(b" bytes")).await.unwrap();
    });
    let bytes = open.written();
    open.writer.finish().unwrap();
    assert_eq!(
        read_back(&mut rig, Role::Server, &bytes),
        [
            Seen::Headers(connect()),
            Seen::Data(b"tunnel".to_vec()),
            Seen::Data(b" bytes".to_vec()),
        ]
    );
}
