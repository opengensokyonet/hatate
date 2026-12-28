use std::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{Data, HeadersFrame, error::FrameOrderError};
use iku_semantics::{protocol::Protocol, status::StatusCode};
use iku_uri::{PathAndQuery, Scheme};
use nitori_codec::EncodeInto as _;

use super::{
    BidirectionalStream, ConnectionDriver, ErrorCode, FieldIndexing, FieldLine, FieldName,
    FieldSection, FieldValue, Headers, MalformedMessageError, Method, PseudoHeaders,
    ReadRequestStreamError, RequestStreamFrame, Role, Selected, Sum2, WriteRequestStreamError,
    allow, drive, extended, headers_from_request, into_request, memory_layers, share, wire_headers,
};

fn response(status: u16, extra: &[(&'static str, &'static str)]) -> Headers {
    let mut fields = FieldSection::new();
    for &(name, value) in extra {
        fields.append(FieldLine::with_default_indexing(
            FieldName::from_static(name).unwrap(),
            FieldValue::from_static(value).unwrap(),
        ));
    }
    Headers {
        pseudo: PseudoHeaders::Response(allow(StatusCode::new(status).unwrap())),
        fields,
    }
}

fn trailers(extra: &[(&'static str, &'static str)]) -> Headers {
    let mut fields = FieldSection::new();
    for &(name, value) in extra {
        fields.append(FieldLine::with_default_indexing(
            FieldName::from_static(name).unwrap(),
            FieldValue::from_static(value).unwrap(),
        ));
    }
    Headers {
        pseudo: PseudoHeaders::Trailers,
        fields,
    }
}

fn wire_data(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 64);
    let mut wire = Vec::with_capacity(2 + payload.len());
    wire.push(0x00);
    wire.push(u8::try_from(payload.len()).unwrap());
    wire.extend_from_slice(payload);
    wire
}

fn skip_short_frame(bytes: &[u8], expected_type: u8) -> &[u8] {
    let &[ty, len, ref rest @ ..] = bytes else {
        panic!("expected frame header, got {bytes:?}");
    };
    assert_eq!(ty, expected_type);
    let len = usize::from(len);
    assert!(len < 64 && rest.len() >= len);
    &rest[len..]
}

fn assert_single_data_frame(bytes: &[u8], expected: &[u8]) {
    let &[0x00, len, ref payload @ ..] = bytes else {
        panic!("expected DATA frame, got {bytes:?}");
    };
    assert_eq!(usize::from(len), expected.len());
    assert_eq!(payload, expected);
}

#[test]
fn a_successful_extended_connect_enters_a_tunnel_and_rejects_trailers() {
    let c2s = b"client-to-server";
    let s2c = b"server-to-client";

    // Paired endpoints exchange DATA both ways and neither writer allows trailers.
    {
        let (client, server) = memory_layers();
        let client_obs = client.clone();
        let server_obs = server.clone();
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

        let BidirectionalStream {
            receive: mut c_reader,
            send: mut c_writer,
        } = drive(drivers, ch.open_request()).unwrap();
        drive(
            drivers,
            HeadersFrame(extended(b"example.com"))
                .encode_into(c_writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();

        let BidirectionalStream {
            receive: mut s_reader,
            send: mut s_writer,
        } = drive(drivers, sh.accept_request()).unwrap();
        let req = drive(drivers, async {
            let Some(RequestStreamFrame::Headers(Ok(headers))) = s_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("expected extended CONNECT HEADERS");
            };
            into_request(headers).unwrap()
        });
        assert_eq!(req.method(), &Method::CONNECT);

        drive(
            drivers,
            HeadersFrame(response(200, &[]))
                .encode_into(s_writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        drive(drivers, async {
            let Some(RequestStreamFrame::Headers(Ok(headers))) = c_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("expected 200 OK HEADERS");
            };
            assert!(matches!(
                headers.pseudo,
                PseudoHeaders::Response(s) if s.value == StatusCode::new(200).unwrap()
            ));
        });

        drive(
            drivers,
            Data(Bytes::from_static(c2s))
                .encode_into(c_writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        drive(drivers, async {
            let Some(RequestStreamFrame::Data(data)) = s_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("expected DATA from client");
            };
            assert_eq!(data.header().length().get().get(), c2s.len() as u64);
        });

        drive(
            drivers,
            Data(Bytes::from_static(s2c))
                .encode_into(s_writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        drive(drivers, async {
            let Some(RequestStreamFrame::Data(data)) = c_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("expected DATA from server");
            };
            assert_eq!(data.header().length().get().get(), s2c.len() as u64);
        });

        let client_trailer = drive(
            drivers,
            HeadersFrame(trailers(&[("x-trailer", "c")]))
                .encode_into(c_writer.part_mut::<hatate_connection::Http>()),
        );
        assert!(
            matches!(
                client_trailer,
                Err(WriteRequestStreamError::HeadersInTunnel)
            ),
            "{client_trailer:?}"
        );
        let server_trailer = drive(
            drivers,
            HeadersFrame(trailers(&[("x-trailer", "s")]))
                .encode_into(s_writer.part_mut::<hatate_connection::Http>()),
        );
        assert!(
            matches!(
                server_trailer,
                Err(WriteRequestStreamError::HeadersInTunnel)
            ),
            "{server_trailer:?}"
        );

        assert_eq!(client_obs.closed(), None);
        assert_eq!(server_obs.closed(), None);
    }

    // Raw client -> server: a HEADERS frame in the tunnel closes the connection.
    {
        let (peer, server) = memory_layers();
        let server_obs = server.clone();
        let (mut driver, sh) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
        drive(&mut [&mut driver], async {});

        let raw = peer.open_bidirectional();
        raw.send.write(&wire_headers(&[
            (b":method", b"CONNECT"),
            (b":protocol", b"websocket"),
            (b":scheme", b"https"),
            (b":authority", b"example.com"),
            (b":path", b"/chat"),
        ]));
        raw.send.write(&wire_data(c2s));

        let BidirectionalStream {
            receive: mut s_reader,
            send: mut s_writer,
        } = drive(&mut [&mut driver], sh.accept_request()).unwrap();
        drive(&mut [&mut driver], async {
            let Some(RequestStreamFrame::Headers(_)) = s_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("expected request HEADERS");
            };
        });
        drive(
            &mut [&mut driver],
            HeadersFrame(response(200, &[]))
                .encode_into(s_writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        drive(
            &mut [&mut driver],
            Data(Bytes::from_static(s2c))
                .encode_into(s_writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        assert_single_data_frame(skip_short_frame(&raw.receive.read_available(), 0x01), s2c);

        drive(&mut [&mut driver], async {
            let Some(RequestStreamFrame::Data(data)) = s_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("expected DATA from raw client");
            };
            assert_eq!(data.header().length().get().get(), c2s.len() as u64);
        });

        raw.send.write(&wire_headers(&[(b"x-trailer", b"v")]));
        drive(&mut [&mut driver], async {
            let err = s_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await;
            assert!(
                matches!(
                    err,
                    Err(ReadRequestStreamError::UnexpectedFrame {
                        source: FrameOrderError::FrameInTunnel,
                    })
                ),
                "{err:?}"
            );
        });
        let mut cx = Context::from_waker(Waker::noop());
        assert!((0..100).any(|_| Pin::new(&mut driver).poll(&mut cx).is_ready()));
        assert_eq!(
            server_obs.closed(),
            Some((true, ErrorCode::H3_FRAME_UNEXPECTED))
        );
    }

    // Raw server -> client: a HEADERS frame after 200 closes the connection.
    {
        let (client, peer) = memory_layers();
        let client_obs = client.clone();
        let (mut driver, ch) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
        let control = peer.open_unidirectional();
        control.write(&[0x00, 0x04, 0x02, 0x08, 0x01]);
        drive(
            &mut [&mut driver],
            poll_fn(|_| {
                if ch.peer_settings_received() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        );

        let BidirectionalStream {
            receive: mut c_reader,
            send: mut c_writer,
        } = drive(&mut [&mut driver], ch.open_request()).unwrap();
        let raw = peer.accept_bidirectional().unwrap();
        drive(
            &mut [&mut driver],
            HeadersFrame(extended(b"example.com"))
                .encode_into(c_writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        drive(
            &mut [&mut driver],
            Data(Bytes::from_static(c2s))
                .encode_into(c_writer.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        assert_single_data_frame(skip_short_frame(&raw.receive.read_available(), 0x01), c2s);

        raw.send.write(&wire_headers(&[(b":status", b"200")]));
        raw.send.write(&wire_data(s2c));
        raw.send.write(&wire_headers(&[(b"x-trailer", b"v")]));

        drive(&mut [&mut driver], async {
            let Some(RequestStreamFrame::Headers(Ok(headers))) = c_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("expected 200 OK HEADERS");
            };
            assert!(matches!(
                headers.pseudo,
                PseudoHeaders::Response(s) if s.value == StatusCode::new(200).unwrap()
            ));
            let Some(RequestStreamFrame::Data(data)) = c_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("expected DATA from raw server");
            };
            assert_eq!(data.header().length().get().get(), s2c.len() as u64);
            let err = c_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await;
            assert!(
                matches!(
                    err,
                    Err(ReadRequestStreamError::UnexpectedFrame {
                        source: FrameOrderError::FrameInTunnel,
                    })
                ),
                "{err:?}"
            );
        });
        let mut cx = Context::from_waker(Waker::noop());
        assert!((0..100).any(|_| Pin::new(&mut driver).poll(&mut cx).is_ready()));
        assert_eq!(
            client_obs.closed(),
            Some((true, ErrorCode::H3_FRAME_UNEXPECTED))
        );
    }
}

#[test]
fn a_rejected_extended_connect_carries_content_length_data_and_trailers() {
    let body = b"not allowed";

    let (client, server) = memory_layers();
    let client_obs = client.clone();
    let server_obs = server.clone();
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

    let BidirectionalStream {
        receive: mut c_reader,
        send: mut c_writer,
    } = drive(drivers, ch.open_request()).unwrap();
    drive(
        drivers,
        HeadersFrame(extended(b"example.com"))
            .encode_into(c_writer.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    c_writer
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();

    let BidirectionalStream {
        receive: mut s_reader,
        send: mut s_writer,
    } = drive(drivers, sh.accept_request()).unwrap();
    drive(drivers, async {
        let Some(RequestStreamFrame::Headers(Ok(headers))) = s_reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("expected extended CONNECT HEADERS");
        };
        assert!(matches!(
            headers.pseudo,
            PseudoHeaders::Request(Sum2::V1(_))
        ));
        assert!(
            s_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
                .is_none()
        );
    });

    drive(
        drivers,
        HeadersFrame(response(501, &[("content-length", "11")]))
            .encode_into(s_writer.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    drive(
        drivers,
        Data(Bytes::from_static(body)).encode_into(s_writer.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    drive(
        drivers,
        HeadersFrame(trailers(&[("x-reason", "unsupported")]))
            .encode_into(s_writer.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    s_writer
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();

    drive(drivers, async {
        let Some(RequestStreamFrame::Headers(Ok(head))) = c_reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("expected 501 response HEADERS");
        };
        assert!(matches!(
            head.pseudo,
            PseudoHeaders::Response(s) if s.value == StatusCode::new(501).unwrap()
        ));
        let cl = head.fields.iter().next().unwrap();
        assert_eq!(cl.name.as_bytes(), b"content-length");
        assert_eq!(cl.value.as_bytes(), b"11");

        let Some(RequestStreamFrame::Data(data)) = c_reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("expected DATA body on 501 response");
        };
        assert_eq!(data.header().length().get().get(), body.len() as u64);

        let Some(RequestStreamFrame::Headers(Ok(tail))) = c_reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("expected trailing HEADERS on 501 response");
        };
        assert!(matches!(tail.pseudo, PseudoHeaders::Trailers));
        let reason = tail.fields.iter().next().unwrap();
        assert_eq!(reason.name.as_bytes(), b"x-reason");
        assert_eq!(reason.value.as_bytes(), b"unsupported");

        assert!(
            c_reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
                .is_none()
        );
    });

    assert_eq!(client_obs.closed(), None);
    assert_eq!(server_obs.closed(), None);
}

#[test]
fn an_extended_connect_request_checks_scheme_authority_and_host_match() {
    type Check = fn(MalformedMessageError) -> bool;
    type Lines = &'static [(&'static [u8], &'static [u8])];

    // Receiving side: https without :authority or Host, and mismatched :authority / Host.
    let receive_cases: &[(Lines, Check)] = &[
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"websocket"),
                (b":scheme", b"https"),
                (b":path", b"/chat"),
            ],
            |error| matches!(error, MalformedMessageError::SchemeWithoutAuthority { .. }),
        ),
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"websocket"),
                (b":scheme", b"https"),
                (b":authority", b"a.example"),
                (b":path", b"/chat"),
                (b"host", b"b.example"),
            ],
            |error| matches!(error, MalformedMessageError::AuthorityHostMismatch),
        ),
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"websocket"),
                (b":scheme", b"foo"),
                (b":path", b"//chat"),
            ],
            |error| matches!(error, MalformedMessageError::DoubleSlashPath { .. }),
        ),
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"websocket"),
                (b":scheme", b"foo"),
                (b":path", b"//chat"),
                (b"host", b""),
            ],
            |error| matches!(error, MalformedMessageError::DoubleSlashPath { .. }),
        ),
        (
            &[
                (b":method", b"CONNECT"),
                (b":protocol", b"websocket"),
                (b":scheme", b"https"),
                (b":path", b"//chat"),
            ],
            |error| matches!(error, MalformedMessageError::SchemeWithoutAuthority { .. }),
        ),
    ];

    let (peer, server) = memory_layers();
    let observer = server.clone();
    let (mut driver, handle) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
    drive(&mut [&mut driver], async {});

    for &(lines, check) in receive_cases {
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
                panic!("expected Malformed for {lines:?}, got {result:?}");
            };
            let detail = format!("{source:?}");
            assert!(check(source), "unexpected error for {lines:?}: {detail}");
        });
        assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(observer.closed(), None);
    }

    // Sending side: the same rules are checked before writing the request.
    let (client, server) = memory_layers();
    let (mut client, ch) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
    let (mut server, _sh) = share(ConnectionDriver::<Selected>::new(server, Role::Server));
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

    let BidirectionalStream {
        receive: _reader,
        send: mut writer,
    } = drive(drivers, ch.open_request()).unwrap();

    let missing_authority = Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(
            iku_pseudo_headers_extended_connect::ExtendedConnect {
                method_indexing: FieldIndexing::Allow,
                protocol: allow(Protocol::from_static("websocket").unwrap()),
                scheme: allow(Scheme::HTTPS),
                authority: None,
                path: allow(PathAndQuery::from_static("/chat").unwrap()),
            },
        )),
        fields: FieldSection::new(),
    };
    let err = drive(
        drivers,
        HeadersFrame(missing_authority).encode_into(writer.part_mut::<hatate_connection::Http>()),
    );
    assert!(
        matches!(
            err,
            Err(WriteRequestStreamError::Malformed {
                source: MalformedMessageError::SchemeWithoutAuthority { .. }
            })
        ),
        "{err:?}"
    );

    // A scheme that needs no authority: there may be no Host line either.
    let empty_host = || {
        let mut headers = Headers {
            pseudo: PseudoHeaders::Request(Sum2::V1(
                iku_pseudo_headers_extended_connect::ExtendedConnect {
                    method_indexing: FieldIndexing::Allow,
                    protocol: allow(Protocol::from_static("websocket").unwrap()),
                    scheme: allow(Scheme::from_static("foo").unwrap()),
                    authority: None,
                    path: allow(PathAndQuery::from_static("/chat").unwrap()),
                },
            )),
            fields: FieldSection::new(),
        };
        headers.fields.append(FieldLine::with_default_indexing(
            FieldName::HOST,
            FieldValue::from_static("").unwrap(),
        ));
        headers
    };
    let converted = headers_from_request(&into_request(empty_host()).unwrap());
    assert!(converted.fields.is_empty(), "the conversion leaves it out");
    let err = drive(
        drivers,
        HeadersFrame(empty_host()).encode_into(writer.part_mut::<hatate_connection::Http>()),
    );
    assert!(
        matches!(
            err,
            Err(WriteRequestStreamError::Malformed {
                source: MalformedMessageError::EmptyHost
            })
        ),
        "{err:?}"
    );

    let mut mismatched = extended(b"a.example");
    mismatched.fields.append(FieldLine::with_default_indexing(
        FieldName::HOST,
        FieldValue::from_static("b.example").unwrap(),
    ));
    let err = drive(
        drivers,
        HeadersFrame(mismatched).encode_into(writer.part_mut::<hatate_connection::Http>()),
    );
    assert!(
        matches!(
            err,
            Err(WriteRequestStreamError::Malformed {
                source: MalformedMessageError::AuthorityHostMismatch
            })
        ),
        "{err:?}"
    );
}

#[test]
fn an_extended_connect_path_with_two_slashes_is_written_and_read_only_with_an_authority() {
    let request = |authority: Option<&'static [u8]>, host: Option<&'static str>| Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(
            iku_pseudo_headers_extended_connect::ExtendedConnect {
                method_indexing: FieldIndexing::Allow,
                protocol: allow(Protocol::from_static("websocket").unwrap()),
                scheme: allow(Scheme::from_static("foo").unwrap()),
                authority: authority.map(|text| allow(iku_uri::Authority::new(text).unwrap())),
                path: allow(PathAndQuery::from_static("//chat").unwrap()),
            },
        )),
        fields: host
            .map(|text| {
                FieldLine::with_default_indexing(
                    FieldName::HOST,
                    FieldValue::from_static(text).unwrap(),
                )
            })
            .into_iter()
            .collect(),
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
    // The authority is in either place.
    for (authority, host) in [
        (Some(&b"example.com"[..]), None),
        (None, Some("example.com")),
    ] {
        let mut opened = drive(drivers, ch.open_request()).unwrap();
        for host in [None, Some("")] {
            let refused = drive(
                drivers,
                HeadersFrame(request(None, host))
                    .encode_into(opened.send.part_mut::<hatate_connection::Http>()),
            );
            assert!(
                matches!(
                    refused,
                    Err(WriteRequestStreamError::Malformed {
                        source: MalformedMessageError::DoubleSlashPath { .. }
                    })
                ),
                "{refused:?}"
            );
        }
        // The refused heads wrote nothing, so the writer is still usable.
        drive(
            drivers,
            HeadersFrame(request(authority, host))
                .encode_into(opened.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let mut accepted = drive(drivers, sh.accept_request()).unwrap();
        let frame = drive(
            drivers,
            accepted
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        )
        .unwrap();
        assert!(
            matches!(frame, Some(RequestStreamFrame::Headers(_))),
            "expected headers"
        );
    }
}

#[test]
fn a_response_is_not_read_as_a_tunnel_of_a_head_that_was_given_up() {
    let (client, peer) = memory_layers();
    let client_obs = client.clone();
    let (mut driver, handle) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
    let control = peer.open_unidirectional();
    control.write(&[0x00, 0x04, 0x02, 0x08, 0x01]);
    drive(
        &mut [&mut driver],
        poll_fn(|_| match handle.peer_settings_received() {
            true => Poll::Ready(()),
            false => Poll::Pending,
        }),
    );
    client_obs.limit_next_write(0);
    let BidirectionalStream {
        receive: mut reader,
        send: mut writer,
    } = drive(&mut [&mut driver], handle.open_request()).unwrap();
    let raw = peer.accept_bidirectional().unwrap();
    {
        let write = HeadersFrame(extended(b"example.com"))
            .encode_into(writer.part_mut::<hatate_connection::Http>());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(core::pin::pin!(write).poll(&mut cx).is_pending());
    }
    assert!(
        !writer
            .part::<hatate_connection::Http>()
            .request_is_extended_connect()
    );
    let _stream = writer.take::<hatate_connection::Http>().value.into_stream();
    assert_eq!(raw.receive.read_available(), []);

    // The application writes another request to the raw stream, and gets a
    // response with trailers.
    raw.send.write(&wire_headers(&[(b":status", b"200")]));
    raw.send.write(&wire_data(b"ab"));
    raw.send.write(&wire_headers(&[(b"x-trailer", b"v")]));
    raw.send.end();
    drive(&mut [&mut driver], async {
        let head = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap();
        assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
        let data = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap();
        assert!(matches!(data, Some(RequestStreamFrame::Data(_))));
        let trailers = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap();
        assert!(matches!(trailers, Some(RequestStreamFrame::Headers(_))));
        assert!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
                .is_none()
        );
    });
    assert_eq!(client_obs.closed(), None);
}
