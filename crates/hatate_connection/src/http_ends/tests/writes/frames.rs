//! The frames a writer writes, and what a reader reads back of them.
use super::*;

#[test]
fn a_late_invalid_line_consumes_a_one_pass_source_but_keeps_the_writer_usable() {
    use core::cell::Cell;

    struct Request<'a> {
        lines: &'a Cell<usize>,
    }

    impl<'a> frame::IntoHeaders for Request<'a> {
        type Fields = impl Iterator<Item = iku_semantics::field::FieldLine> + 'a;

        fn into_headers(self) -> Headers<Self::Fields> {
            let fields = fields(&[("user-agent", "example"), ("connection", "close")]);
            Headers {
                pseudo: get(&[]).pseudo,
                fields: fields
                    .into_iter()
                    .inspect(move |_| self.lines.set(self.lines.get() + 1)),
            }
        }
    }

    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    let lines = Cell::new(0);
    let result = rig.run(HeadersFrame(Request { lines: &lines }).encode_into(&mut open.writer));
    assert!(matches!(
        result,
        Err(WriteRequestStreamError::ConnectionSpecificField { .. })
    ));
    assert_eq!(lines.get(), 2);
    assert!(open.written().is_empty());

    let head = get(&[]);
    rig.run(HeadersFrame(&head).encode_into(&mut open.writer))
        .unwrap();
    assert_eq!(
        read_back(&mut rig, Server, &open.written()),
        [Seen::Headers(head)]
    );
}

#[test]
fn frames_take_owned_headers_or_a_reference_and_share_the_checks() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    let head = get(&[("x-test", "borrowed")]);
    let tail = trailers(&[("x-test", "owned")]);
    let expected_tail = tail.clone();
    let refused = rig.run(Data(data(b"early")).encode_into(&mut open.writer));
    assert!(matches!(
        refused,
        Err(WriteRequestStreamError::DataBeforeHead)
    ));
    let refused = rig.run(HeadersFrame(response(200, &[])).encode_into(&mut open.writer));
    assert!(matches!(
        refused,
        Err(WriteRequestStreamError::MisplacedPseudoHeaders { .. })
    ));
    assert!(open.written().is_empty());

    rig.run(async {
        HeadersFrame(&head)
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        Data(data(b"body"))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        HeadersFrame(tail)
            .encode_into(&mut open.writer)
            .await
            .unwrap();
    });
    let bytes = open.written();
    assert_eq!(
        read_back(&mut rig, Server, &bytes),
        [
            Seen::Headers(head),
            Seen::Data(b"body".to_vec()),
            Seen::Headers(expected_tail),
        ]
    );
}

#[test]
fn the_writer_accepts_segmented_field_lines_and_keeps_the_never_indexed_policy() {
    use bytes::{Buf, buf::Chain};
    use iku_semantics::field::FieldLine;
    use nitori_bytes::AsBuf;

    struct Segmented<'a>(&'a [u8], &'a [u8]);

    impl AsBuf for Segmented<'_> {
        type Buf<'a>
            = Chain<&'a [u8], &'a [u8]>
        where
            Self: 'a;

        fn as_buf(&self) -> Self::Buf<'_> {
            self.0.chain(self.1)
        }
    }

    let name = *b"accept";
    let value = *b"*/*";
    let input = Headers {
        pseudo: get(&[]).pseudo,
        fields: [
            FieldLine {
                name: FieldName::from_lowercase(Segmented(&name[..3], &name[3..])).unwrap(),
                value: FieldValue::new(Segmented(&value[..1], &value[1..])).unwrap(),
                indexing: FieldIndexing::Never,
            },
            FieldLine {
                name: FieldName::from_lowercase(Segmented(b"x-", b"test")).unwrap(),
                value: FieldValue::new(Segmented(b"sec", b"ond")).unwrap(),
                indexing: FieldIndexing::Allow,
            },
        ]
        .into_iter()
        .collect::<FieldSection<_>>(),
    };
    let mut expected = get(&[("accept", "*/*"), ("x-test", "second")]);
    expected.fields.iter_mut().next().unwrap().indexing = FieldIndexing::Never;

    let mut rig = Rig::new();
    let mut borrowed = rig.http_writer(Client);
    let mut owned = rig.http_writer(Client);
    rig.run(async {
        HeadersFrame(&input)
            .encode_into(&mut borrowed.writer)
            .await
            .unwrap();
        HeadersFrame(input)
            .encode_into(&mut owned.writer)
            .await
            .unwrap();
    });
    for bytes in [borrowed.written(), owned.written()] {
        assert_eq!(
            read_back(&mut rig, Server, &bytes),
            [Seen::Headers(expected.clone())]
        );
    }
}

#[test]
fn a_client_writes_a_request_and_a_server_reads_the_same_frames_back() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    let head = get(&[("accept", "*/*"), ("x-custom", "value")]);
    let tail = trailers(&[("x-trailer", "done")]);
    rig.run(async {
        HeadersFrame(&head)
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        Data(data(b"hello"))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        Data(nitori_call::DirectAccess(Bytes::from_static(b", world")))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        HeadersFrame(&tail)
            .encode_into(&mut open.writer)
            .await
            .unwrap();
    });
    let bytes = open.written();
    let seen = read_back(&mut rig, Server, &bytes);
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
    let mut open = rig.http_writer(Server);
    let frames = [
        response(103, &[("link", "</style.css>; rel=preload")]),
        response(200, &[("content-type", "text/plain")]),
    ];
    let tail = trailers(&[("x-trailer", "done")]);
    rig.run(async {
        for head in &frames {
            HeadersFrame(head)
                .encode_into(&mut open.writer)
                .await
                .unwrap();
        }
        Data(data(b"body"))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        HeadersFrame(&tail)
            .encode_into(&mut open.writer)
            .await
            .unwrap();
    });
    let bytes = open.written();
    open.writer.finish().unwrap();
    assert!(open.peer_receive.finished());
    let seen = read_back(&mut rig, Client, &bytes);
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
    let mut open = rig.http_writer(Server);
    rig.run(async {
        HeadersFrame(&response(200, &[]))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        Data(data(b"hello"))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        Data(data(b"")).encode_into(&mut open.writer).await.unwrap();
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
    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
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
            method_indexing: FieldIndexing::Allow,
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(authority("example.com"))),
            path_indexing: FieldIndexing::Allow,
        }),
        fields: fields(&[]),
    };
    for head in [asterisk, connect()] {
        let mut open = rig.http_writer(Client);
        rig.run(HeadersFrame(&head).encode_into(&mut open.writer))
            .unwrap();
        let bytes = open.written();
        assert_eq!(read_back(&mut rig, Server, &bytes), [Seen::Headers(head)]);
    }
}

#[test]
fn the_head_that_a_head_of_iku_makes_is_written_without_the_fields_http3_lacks() {
    use iku_semantics::{
        head::{IndexedHttpRequestControl, StandardRequests},
        target::TargetUri,
    };

    let mut rig = Rig::new();
    let target = TargetUri::new(
        Scheme::HTTPS,
        Some(authority("example.com")),
        PathAndQuery::from_static("/submit").unwrap(),
    )
    .unwrap();
    let head = crate::RequestHead {
        control: IndexedHttpRequestControl::standard(Method::POST, target).unwrap(),
        fields: fields(&[
            ("host", "example.com"),
            ("connection", "keep-alive"),
            ("te", "trailers"),
            ("content-type", "text/plain"),
        ]),
    };
    let headers = Headers::from(&head);
    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&headers).encode_into(&mut open.writer))
        .unwrap();
    let bytes = open.written();
    let [Seen::Headers(read)] = &read_back(&mut rig, Server, &bytes)[..] else {
        panic!("one HEADERS frame");
    };
    assert_eq!(read, &headers);
    let names: Vec<_> = read
        .fields
        .iter()
        .map(|line| line.name.as_bytes())
        .collect();
    // Removing Host and Connection must preserve the order of the surviving lines.
    assert_eq!(names, [&b"te"[..], b"content-type"]);
}

#[test]
fn a_payload_is_a_frame_of_the_length_it_tells_and_is_written_as_it_is() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    let body = [7u8; 300];
    rig.run(async {
        HeadersFrame(&get(&[]))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        Data(nitori_call::DirectAccess(&body[..]))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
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
    let mut open = rig.http_writer(Client);
    rig.run(async {
        HeadersFrame(&connect())
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        Data(data(b"tunnel"))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        Data(data(b" bytes"))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
    });
    let bytes = open.written();
    open.writer.finish().unwrap();
    assert_eq!(
        read_back(&mut rig, Server, &bytes),
        [
            Seen::Headers(connect()),
            Seen::Data(b"tunnel".to_vec()),
            Seen::Data(b" bytes".to_vec()),
        ]
    );
}

#[test]
fn borrowed_and_owned_pseudo_headers_keep_segmented_method_path_and_policies() {
    use bytes::{Buf, buf::Chain};
    use iku_pseudo_headers::{AuthorityField, MethodField, PathField, SchemeField, StorageFor};
    use iku_semantics::field::WithIndexing;

    struct Mixed<'a>(core::marker::PhantomData<&'a [u8]>);
    impl<'a> StorageFor<MethodField> for Mixed<'a> {
        type Data = Chain<&'a [u8], &'a [u8]>;
    }
    impl<'a> StorageFor<AuthorityField> for Mixed<'a> {
        type Data = &'a [u8];
    }
    impl StorageFor<SchemeField> for Mixed<'_> {
        type Data = Vec<u8>;
    }
    impl<'a> StorageFor<PathField> for Mixed<'a> {
        type Data = Chain<&'a [u8], &'a [u8]>;
    }

    let method = *b"CuSToM";
    let path = *b"/Path?X";
    let request = iku_pseudo_headers::RequestPseudoHeaders::<Mixed<'_>>::Standard {
        method: WithIndexing {
            value: Method::new(method[..2].chain(&method[2..])).unwrap(),
            indexing: FieldIndexing::Never,
        },
        scheme: marked(Scheme::new(b"HtTpS".to_vec()).unwrap()),
        authority: Some(marked(
            Authority::from_data(b"EXAMple.COM:0443".as_slice()).unwrap(),
        )),
        path: WithIndexing {
            value: PathAndQuery::new(path[..1].chain(&path[1..])).unwrap(),
            indexing: FieldIndexing::Never,
        },
    };
    let input = Headers {
        pseudo: PseudoHeaders::Request(request),
        fields: fields(&[]),
    };
    let mut rig = Rig::new();
    let mut borrowed = rig.http_writer(Client);
    let mut owned = rig.http_writer(Client);
    rig.run(HeadersFrame(&input).encode_into(&mut borrowed.writer))
        .unwrap();
    rig.run(HeadersFrame(input).encode_into(&mut owned.writer))
        .unwrap();
    for bytes in [borrowed.written(), owned.written()] {
        let seen = read_back(&mut rig, Server, &bytes);
        let [
            Seen::Headers(Headers {
                pseudo:
                    PseudoHeaders::Request(RequestPseudoHeaders::Standard {
                        method,
                        scheme,
                        authority: Some(authority),
                        path,
                    }),
                ..
            }),
        ] = seen.as_slice()
        else {
            panic!("expected a standard request")
        };
        assert_eq!(method.value.as_bytes(), b"CuSToM");
        assert_eq!(scheme.value.as_bytes(), b"https");
        assert_eq!(authority.value.host_bytes(), b"example.com");
        assert_eq!(authority.value.port(), Some(443));
        assert_eq!(path.value.as_bytes(), b"/Path?X");
        assert_eq!(method.indexing, FieldIndexing::Never);
        assert_eq!(path.indexing, FieldIndexing::Never);
    }
}

#[test]
fn data_from_values_and_accesses() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    let head = get(&[]);
    let mut body = *b"e";
    let mut source = nitori_call::DirectAccess(Bytes::from_static(b"hi"));
    rig.run(async {
        let writer = &mut open.writer;
        HeadersFrame(&head).encode_into(&mut *writer).await.unwrap();
        Data(Bytes::from_static(b"a"))
            .encode_into(&mut *writer)
            .await
            .unwrap();
        Data(BytesMut::from(&b"b"[..]))
            .encode_into(&mut *writer)
            .await
            .unwrap();
        Data(*b"c").encode_into(&mut *writer).await.unwrap();
        Data(&b"d"[..]).encode_into(&mut *writer).await.unwrap();
        Data(&mut body[..]).encode_into(&mut *writer).await.unwrap();
        Data(vec![b'f']).encode_into(&mut *writer).await.unwrap();
        Data(nitori_call::DirectAccess(&b"g"[..]))
            .encode_into(&mut *writer)
            .await
            .unwrap();
        Data(nitori_codec::payload::Chunks {
            source: &mut source,
            chunk_maximum: core::num::NonZeroUsize::MIN,
        })
        .encode_into(&mut *writer)
        .await
        .unwrap();
        Data(&b""[..]).encode_into(&mut *writer).await.unwrap();
        Data(nitori_call::DirectAccess(
            sakuya_var_int::VarInt::new(42).unwrap(),
        ))
        .encode_into(&mut *writer)
        .await
        .unwrap();
    });
    assert!(source.0.is_empty());
    assert_eq!(
        read_back(&mut rig, Server, &open.written()),
        [
            Seen::Headers(head),
            Seen::Data(vec![b'a']),
            Seen::Data(vec![b'b']),
            Seen::Data(vec![b'c']),
            Seen::Data(vec![b'd']),
            Seen::Data(vec![b'e']),
            Seen::Data(vec![b'f']),
            Seen::Data(vec![b'g']),
            Seen::Data(b"hi".to_vec()),
            Seen::Data(vec![]),
            Seen::Data(vec![42])
        ]
    );
}
