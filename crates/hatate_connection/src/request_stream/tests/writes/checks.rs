//! What a writer refuses to write: the frame is not written, and the writer
//! is as it was.
use core::{
    pin::pin,
    task::{Context, Waker},
};

use super::*;
use crate::{
    error::MalformedMessageError,
    head::test_support::section,
    request_stream::tests::{
        received::headers_frame,
        scripted::{Opening, Script, opening, ready},
    },
};

/// Writes `head` and expects the error `matches`, nothing written, and the
/// writer able to write the frames that follow.
macro_rules! refused {
    ($rig:expr, $open:expr, $head:expr, $error:pat) => {{
        let error = $rig
            .run(HeadersFrame(&$head).encode_into(&mut $open.writer))
            .unwrap_err();
        assert!(matches!(error, $error), "{error:?}");
        assert_eq!($open.written(), Vec::<u8>::new(), "nothing is written");
    }};
}

#[test]
fn data_before_the_head_is_refused_for_a_client_and_for_a_server() {
    let mut rig = Rig::new();
    fn refused_before_head(rig: &mut Rig, role: impl RequestStreamRole) {
        let mut open = rig.http_writer(role);
        let error = rig
            .run(Data(data(b"x")).encode_into(&mut open.writer))
            .unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::DataBeforeHead),
            "{error:?}"
        );
        assert_eq!(open.written(), Vec::<u8>::new());
    }
    refused_before_head(&mut rig, Client);
    refused_before_head(&mut rig, Server);
    // An informational response is not the final one.
    let mut open = rig.http_writer(Server);
    rig.run(HeadersFrame(&response(103, &[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::DataBeforeHead),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    // The writer still writes what is in order.
    rig.run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap();
    rig.run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap();
}

#[test]
fn no_frame_follows_the_trailers() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    rig.run(async {
        HeadersFrame(&get(&[]))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        HeadersFrame(&trailers(&[("x-t", "v")]))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
    });
    open.written();
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::FrameAfterTrailers),
        "{error:?}"
    );
    refused!(
        rig,
        open,
        trailers(&[("x-t", "v")]),
        WriteRequestStreamError::FrameAfterTrailers
    );
    // The message is complete, and may be finished.
    open.writer.finish().unwrap();
}

#[test]
fn no_headers_follow_the_head_of_a_connect_request_or_its_successful_response() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&connect()).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    refused!(
        rig,
        open,
        trailers(&[]),
        WriteRequestStreamError::HeadersInTunnel
    );
    rig.run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap();

    // The server learns the method of the request from the reader.
    let slot = RequestRecord::new();
    let head = headers_frame(&section(&[
        (":method", "CONNECT"),
        (":authority", "example.com:443"),
    ]));
    let (mut reader, _peer) = rig.http_reader_on_sharing(Server, &head, &slot);
    rig.run(read_frame(&mut reader)).unwrap();
    let mut open = rig.http_writer_sharing(Server, slot);
    rig.run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    refused!(
        rig,
        open,
        trailers(&[]),
        WriteRequestStreamError::HeadersInTunnel
    );
    rig.run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap();
    // An unsuccessful response is a message, with trailers.
    let slot = RequestRecord::new();
    slot.set(&Method::CONNECT);
    let mut open = rig.http_writer_sharing(Server, slot);
    rig.run(async {
        HeadersFrame(&response(404, &[]))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
        HeadersFrame(&trailers(&[("x-t", "v")]))
            .encode_into(&mut open.writer)
            .await
            .unwrap();
    });
}

#[test]
fn a_response_before_the_request_is_known_starts_the_tunnel_of_a_connect() {
    for (method, tunnel) in [(Method::CONNECT, true), (Method::GET, false)] {
        for known_before_content in [true, false] {
            let mut rig = Rig::new();
            let slot = RequestRecord::new();
            let mut open = rig.http_writer_sharing(Server, slot.clone());
            rig.run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
                .unwrap();
            if known_before_content {
                slot.set(&method);
            }
            rig.run(Data(data(b"x")).encode_into(&mut open.writer))
                .unwrap();
            slot.set(&method);
            open.written();
            if tunnel {
                refused!(
                    rig,
                    open,
                    trailers(&[]),
                    WriteRequestStreamError::HeadersInTunnel
                );
            } else {
                rig.run(HeadersFrame(&trailers(&[])).encode_into(&mut open.writer))
                    .unwrap();
            }
        }
    }
    // An unsuccessful response starts none, whatever the request is.
    let mut rig = Rig::new();
    let slot = RequestRecord::new();
    let mut open = rig.http_writer_sharing(Server, slot.clone());
    rig.run(HeadersFrame(&response(404, &[])).encode_into(&mut open.writer))
        .unwrap();
    slot.set(&Method::CONNECT);
    rig.run(HeadersFrame(&trailers(&[])).encode_into(&mut open.writer))
        .unwrap();
}

/// The method is looked at again as long as the stream took nothing of the
/// trailers.
#[test]
fn trailers_that_wait_are_not_written_into_the_tunnel_of_a_connect() {
    for (method, tunnel) in [(Method::CONNECT, true), (Method::GET, false)] {
        let Opening {
            shared,
            stream,
            peer,
            script,
            ..
        } = opening(Script::ALL);
        let record = RequestRecord::new();
        let http = HttpSend::<_, Server>::new(shared, stream, record.clone());
        let mut writer = RequestStreamWriter::new(http);
        ready(HeadersFrame(&response(200, &[])).encode_into(&mut writer)).unwrap();
        peer.read_available();
        script.set(Script {
            waits: true,
            ..Script::ALL
        });
        let written = {
            let trailers = trailers(&[]);
            let mut write = pin!(HeadersFrame(&trailers).encode_into(&mut writer));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(write.as_mut().poll(&mut cx).is_pending());
            record.set(&method);
            ready(write)
        };
        if tunnel {
            assert!(
                matches!(written, Err(WriteRequestStreamError::HeadersInTunnel)),
                "{written:?}"
            );
            assert_eq!(peer.read_available(), []);
            ready(Data(data(b"x")).encode_into(&mut writer)).unwrap();
        } else {
            written.unwrap();
        }
        writer.finish().unwrap();
    }
}

/// The peer has some of the frame, and could not read on after a part of it.
#[test]
fn trailers_that_the_stream_took_some_of_are_written_to_their_end() {
    let Opening {
        shared,
        stream,
        peer,
        script,
        ..
    } = opening(Script::ALL);
    let record = RequestRecord::new();
    let http = HttpSend::<_, Server>::new(shared, stream, record.clone());
    let mut writer = RequestStreamWriter::new(http);
    ready(HeadersFrame(&response(200, &[])).encode_into(&mut writer)).unwrap();
    peer.read_available();
    script.set(Script {
        waits: true,
        step: 1,
        ..Script::ALL
    });
    {
        let trailers = trailers(&[]);
        let mut write = pin!(HeadersFrame(&trailers).encode_into(&mut writer));
        let mut cx = Context::from_waker(Waker::noop());
        for written in [&[][..], &[0x01]] {
            assert!(write.as_mut().poll(&mut cx).is_pending());
            assert_eq!(peer.read_available(), written);
        }
        record.set(&Method::CONNECT);
        ready(write).unwrap();
    }
    assert_ne!(peer.read_available(), []);
    writer.finish().unwrap();
}

#[test]
fn trailers_that_are_refused_as_they_wait_give_their_references_back() {
    let mut rig = Rig::new();
    let [_control, decoder] = with_table(&mut rig);
    let line = [("server", "x")];
    // This puts the line into the table, which the peer acknowledges.
    let mut other = rig.http_writer(Server);
    rig.run(HeadersFrame(&response(200, &line)).encode_into(&mut other.writer))
        .unwrap();
    decoder.write(&[0x01]);
    rig.settle();
    let before = outstanding(&rig);
    let record = RequestRecord::new();
    // The room that the head takes.
    rig.own.limit_next_write(5);
    let mut open = rig.http_writer_sharing(Server, record.clone());
    rig.run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap();
    {
        let trailers = trailers(&line);
        let mut write = Box::pin(HeadersFrame(&trailers).encode_into(&mut open.writer));
        assert!(rig.waits(&mut write));
        assert_eq!(outstanding(&rig), before + 1);
        record.set(&Method::CONNECT);
        let error = rig.run(write).unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::HeadersInTunnel),
            "{error:?}"
        );
    }
    assert_eq!(outstanding(&rig), before);
}

#[test]
fn pseudo_header_fields_must_be_those_of_the_position() {
    let mut rig = Rig::new();
    let mismatch = |expected, found| {
        move |error: &WriteError| {
            matches!(
                error,
                WriteRequestStreamError::MisplacedPseudoHeaders { source }
                    if source.expected == expected && source.found == found
            )
        }
    };
    // A server writes a response, not a request.
    let mut open = rig.http_writer(Server);
    let error = rig
        .run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        mismatch(HeadersKind::Response, HeadersKind::Request)(&error),
        "{error:?}"
    );
    let error = rig
        .run(HeadersFrame(&trailers(&[])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        mismatch(HeadersKind::Response, HeadersKind::Trailers)(&error),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    // A client writes a request, not a response.
    let mut open = rig.http_writer(Client);
    let error = rig
        .run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        mismatch(HeadersKind::Request, HeadersKind::Response)(&error),
        "{error:?}"
    );
    let error = rig
        .run(HeadersFrame(&trailers(&[])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        mismatch(HeadersKind::Request, HeadersKind::Trailers)(&error),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    // After the head, only trailers, which have no pseudo-header field.
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    for head in [get(&[]), response(200, &[])] {
        let found = head.pseudo.kind();
        let error = rig
            .run(HeadersFrame(&head).encode_into(&mut open.writer))
            .unwrap_err();
        assert!(mismatch(HeadersKind::Trailers, found)(&error), "{error:?}");
    }
    assert_eq!(open.written(), Vec::<u8>::new());
    // A second final response is not trailers either.
    let mut open = rig.http_writer(Server);
    rig.run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    let error = rig
        .run(HeadersFrame(&response(404, &[])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        mismatch(HeadersKind::Trailers, HeadersKind::Response)(&error),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
}

#[test]
fn a_field_that_http3_does_not_carry_is_refused_not_removed() {
    let mut rig = Rig::new();
    let names = |error: &WriteError| match error {
        WriteRequestStreamError::ConnectionSpecificField { name } => {
            name.name().as_bytes().to_vec()
        }
        other => panic!("{other:?}"),
    };
    let mut open = rig.http_writer(Client);
    for (field, name) in [
        ("connection", "connection"),
        ("proxy-connection", "proxy-connection"),
        ("keep-alive", "keep-alive"),
        ("transfer-encoding", "transfer-encoding"),
        ("upgrade", "upgrade"),
    ] {
        let head = get(&[("accept", "*/*"), (field, "x")]);
        let error = rig
            .run(HeadersFrame(&head).encode_into(&mut open.writer))
            .unwrap_err();
        assert_eq!(names(&error), name.as_bytes());
    }
    // TE only with `trailers`, and in a request.
    let error = rig
        .run(HeadersFrame(&get(&[("te", "gzip")])).encode_into(&mut open.writer))
        .unwrap_err();
    assert_eq!(names(&error), b"te");
    let error = rig
        .run(HeadersFrame(&get(&[("te", "trailers, gzip")])).encode_into(&mut open.writer))
        .unwrap_err();
    assert_eq!(names(&error), b"te");
    assert_eq!(open.written(), Vec::<u8>::new());
    rig.run(HeadersFrame(&get(&[("te", "trailers")])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    // Trailers have none either, TE included.
    for field in ["connection", "te"] {
        let error = rig
            .run(HeadersFrame(&trailers(&[(field, "trailers")])).encode_into(&mut open.writer))
            .unwrap_err();
        assert_eq!(names(&error), field.as_bytes());
    }
    // Nor does a response, whose TE is none of a request's.
    let mut open = rig.http_writer(Server);
    for field in ["connection", "te"] {
        let error = rig
            .run(HeadersFrame(&response(200, &[(field, "trailers")])).encode_into(&mut open.writer))
            .unwrap_err();
        assert_eq!(names(&error), field.as_bytes());
    }
    assert_eq!(open.written(), Vec::<u8>::new());
}

#[test]
fn a_request_of_the_standard_form_does_not_have_the_method_connect() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    refused!(
        rig,
        open,
        standard(Method::CONNECT, &[]),
        WriteRequestStreamError::ConnectInStandardRequest
    );
    rig.run(HeadersFrame(&standard(Method::OPTIONS, &[])).encode_into(&mut open.writer))
        .unwrap();
}

#[test]
fn a_101_response_is_refused_and_the_other_informational_ones_are_not() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Server);
    refused!(
        rig,
        open,
        response(101, &[]),
        WriteRequestStreamError::SwitchingProtocols
    );
    for status in [100, 102, 103, 199] {
        rig.run(HeadersFrame(&response(status, &[])).encode_into(&mut open.writer))
            .unwrap();
    }
    open.written();
    // Still before the final response.
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::DataBeforeHead),
        "{error:?}"
    );
    refused!(
        rig,
        open,
        response(101, &[]),
        WriteRequestStreamError::SwitchingProtocols
    );
    rig.run(HeadersFrame(&response(204, &[])).encode_into(&mut open.writer))
        .unwrap();
}

/// A request head of the standard form with `scheme` and `authority`.
fn request_to(
    scheme: Scheme,
    authority: Option<Authority>,
    extra: &[(&'static str, &'static str)],
) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: marked(Method::GET),
            scheme: marked(scheme),
            authority: authority.map(marked),
            path: marked(PathAndQuery::from_static("/").unwrap()),
        }),
        fields: fields(extra),
    }
}

#[test]
fn a_path_that_starts_with_two_slashes_is_refused_without_an_authority() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    let request = |scheme: &'static [u8], authority: Option<&[u8]>, extra| Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: marked(Method::GET),
            scheme: marked(Scheme::new(Bytes::from_static(scheme)).unwrap()),
            authority: authority.map(|text| marked(Authority::new(text).unwrap())),
            path: marked(PathAndQuery::from_static("//a").unwrap()),
        }),
        fields: fields(extra),
    };
    // An empty Host field gives no authority, and is not what is reported.
    for extra in [&[][..], &[("host", "")]] {
        refused!(
            rig,
            open,
            request(b"coap", None, extra),
            WriteRequestStreamError::Malformed {
                source: MalformedMessageError::DoubleSlashPath { .. }
            }
        );
        // A scheme that needs an authority comes first.
        refused!(
            rig,
            open,
            request(b"https", None, extra),
            WriteRequestStreamError::Malformed {
                source: MalformedMessageError::SchemeWithoutAuthority { .. }
            }
        );
    }
    rig.run(
        HeadersFrame(&request(b"coap", Some(b"example.com"), &[])).encode_into(&mut open.writer),
    )
    .unwrap();
    assert!(!open.written().is_empty());
    let mut open = rig.http_writer(Client);
    rig.run(
        HeadersFrame(&request(b"coap", None, &[("host", "example.com")]))
            .encode_into(&mut open.writer),
    )
    .unwrap();
    assert!(!open.written().is_empty());
}

/// A request without a path.
fn pathless(method: Method, scheme: &'static [u8], authority: Option<&[u8]>) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: marked(method),
            scheme: marked(Scheme::new(Bytes::from_static(scheme)).unwrap()),
            authority: authority.map(|text| marked(Authority::new(text).unwrap())),
            path: marked(PathAndQuery::EMPTY),
        }),
        fields: fields(&[]),
    }
}

#[test]
fn an_empty_path_is_refused_for_http_and_for_options() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    for (method, scheme) in [
        (Method::GET, &b"http"[..]),
        (Method::GET, b"HTTPS"),
        (Method::OPTIONS, b"https"),
        (Method::OPTIONS, b"coap"),
    ] {
        // A missing authority does not come first, as in the reader.
        for authority in [Some(&b"example.com"[..]), None] {
            refused!(
                rig,
                open,
                pathless(method.clone(), scheme, authority),
                WriteRequestStreamError::Malformed {
                    source: MalformedMessageError::EmptyPath
                }
            );
        }
    }
    rig.run(
        HeadersFrame(&pathless(Method::GET, b"coap", Some(b"example.com")))
            .encode_into(&mut open.writer),
    )
    .unwrap();
    assert!(!open.written().is_empty());
}

#[test]
fn a_host_field_that_differs_from_the_authority_is_refused() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    refused!(
        rig,
        open,
        get(&[("host", "other.example")]),
        WriteRequestStreamError::Malformed {
            source: MalformedMessageError::AuthorityHostMismatch
        }
    );
    refused!(
        rig,
        open,
        get(&[("host", "example.com:8443")]),
        WriteRequestStreamError::Malformed {
            source: MalformedMessageError::AuthorityHostMismatch
        }
    );
    // A tunnel and an asterisk request have the same rule.
    refused!(
        rig,
        open,
        Headers {
            pseudo: connect().pseudo,
            fields: fields(&[("host", "example.com:444")]),
        },
        WriteRequestStreamError::Malformed {
            source: MalformedMessageError::AuthorityHostMismatch
        }
    );
    refused!(
        rig,
        open,
        Headers {
            pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Asterisk {
                method_indexing: FieldIndexing::Allow,
                scheme: marked(Scheme::HTTPS),
                authority: Some(marked(authority("example.com"))),
                path_indexing: FieldIndexing::Allow,
            }),
            fields: fields(&[("host", "other.example")]),
        },
        WriteRequestStreamError::Malformed {
            source: MalformedMessageError::AuthorityHostMismatch
        }
    );
    // A Host field that is not valid is refused as the reader does.
    refused!(
        rig,
        open,
        get(&[("host", "example.com"), ("host", "example.com")]),
        WriteRequestStreamError::Malformed {
            source: MalformedMessageError::InvalidHost { .. }
        }
    );
    // The same value, in whatever case, is not a difference; and the writer
    // still writes a correct head.
    rig.run(HeadersFrame(&get(&[("host", "Example.COM")])).encode_into(&mut open.writer))
        .unwrap();
}

#[test]
fn an_http_request_without_an_authority_and_a_host_field_is_refused() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    for scheme in [Scheme::HTTP, Scheme::HTTPS] {
        refused!(
            rig,
            open,
            request_to(scheme, None, &[]),
            WriteRequestStreamError::Malformed {
                source: MalformedMessageError::SchemeWithoutAuthority { .. }
            }
        );
    }
    refused!(
        rig,
        open,
        Headers {
            pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Asterisk {
                method_indexing: FieldIndexing::Allow,
                scheme: marked(Scheme::HTTPS),
                authority: None,
                path_indexing: FieldIndexing::Allow,
            }),
            fields: fields(&[]),
        },
        WriteRequestStreamError::Malformed {
            source: MalformedMessageError::SchemeWithoutAuthority { .. }
        }
    );
    // The Host field gives the authority; another scheme needs none.
    rig.run(
        HeadersFrame(&request_to(Scheme::HTTPS, None, &[("host", "example.com")]))
            .encode_into(&mut open.writer),
    )
    .unwrap();
    let mut open = rig.http_writer(Client);
    rig.run(
        HeadersFrame(&request_to(
            Scheme::new(Bytes::from_static(b"ftp")).unwrap(),
            None,
            &[],
        ))
        .encode_into(&mut open.writer),
    )
    .unwrap();
}

#[test]
fn an_empty_host_field_is_refused_when_the_scheme_needs_no_authority() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    let foo = || Scheme::new(Bytes::from_static(b"foo")).unwrap();
    refused!(
        rig,
        open,
        request_to(foo(), None, &[("host", "")]),
        WriteRequestStreamError::Malformed {
            source: MalformedMessageError::EmptyHost
        }
    );
    // The other schemes keep their own rule.
    refused!(
        rig,
        open,
        request_to(Scheme::HTTPS, None, &[("host", "")]),
        WriteRequestStreamError::Malformed {
            source: MalformedMessageError::SchemeWithoutAuthority { .. }
        }
    );
    rig.run(
        HeadersFrame(&request_to(foo(), None, &[("host", "example.com")]))
            .encode_into(&mut open.writer),
    )
    .unwrap();
}

#[test]
fn the_authority_of_a_connect_request_has_a_port() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    refused!(
        rig,
        open,
        Headers {
            pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Connect {
                method_indexing: FieldIndexing::Allow,
                authority: marked(authority("example.com")),
            }),
            fields: fields(&[]),
        },
        WriteRequestStreamError::Malformed {
            source: MalformedMessageError::InconsistentRequest {
                source: RequestControlError::ConnectWithoutPort
            }
        }
    );
    rig.run(HeadersFrame(&connect()).encode_into(&mut open.writer))
        .unwrap();
}

#[test]
fn a_content_length_that_is_not_valid_is_refused_in_a_request_and_in_a_response() {
    let mut rig = Rig::new();
    let invalid = |lines: &[(&'static str, &'static str)]| fields(lines);
    let mut open = rig.http_writer(Client);
    for lines in [
        &[("content-length", "abc")][..],
        &[("content-length", "-1")],
        &[("content-length", "")],
        &[("content-length", "1"), ("content-length", "2")],
    ] {
        let head = Headers {
            fields: invalid(lines),
            ..get(&[])
        };
        refused!(
            rig,
            open,
            head,
            WriteRequestStreamError::Malformed {
                source: MalformedMessageError::InvalidContentLength { .. }
            }
        );
    }
    // The same number twice is one length, as the reader takes it.
    rig.run(
        HeadersFrame(&get(&[("content-length", "7"), ("content-length", "7")]))
            .encode_into(&mut open.writer),
    )
    .unwrap();
    open.written();
    // The trailers are not held to it, as the reader does not.
    rig.run(HeadersFrame(&trailers(&[("content-length", "abc")])).encode_into(&mut open.writer))
        .unwrap();

    let mut open = rig.http_writer(Server);
    for status in [103, 200] {
        refused!(
            rig,
            open,
            response(status, &[("content-length", "abc")]),
            WriteRequestStreamError::Malformed {
                source: MalformedMessageError::InvalidContentLength { .. }
            }
        );
    }
    rig.run(HeadersFrame(&response(200, &[("content-length", "5")])).encode_into(&mut open.writer))
        .unwrap();
}
