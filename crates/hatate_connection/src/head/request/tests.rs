use super::super::MalformedMessageError;
use super::super::test_support::decode_request_head;
use super::super::test_support::{StaticError, fields, section};
use super::encode_request_head;
use alloc::{vec, vec::Vec};
use bytes::{Bytes, BytesMut};
use iku_semantics::head::{RequestHead, RequestHeadError};
use iku_semantics::method::Method;
use iku_semantics::protocol::Protocol;
use iku_semantics::target::{AsteriskTarget, RequestTarget, TargetUri};
use iku_uri::{Authority, PathAndQuery, Scheme};

const LIMIT: usize = 16384;

const GET: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/index.html"),
];

/// The lines of `GET` and then `lines`.
fn with<'a>(lines: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    GET.iter().chain(lines).copied().collect()
}

fn decode(lines: &[(&str, &str)]) -> Result<RequestHead, StaticError> {
    decode_request_head(section(lines), LIMIT)
}

fn malformed(lines: &[(&str, &str)]) -> MalformedMessageError {
    match decode(lines) {
        Err(StaticError::Malformed(source)) => source,
        other => panic!("expected a malformed request, got {other:?}"),
    }
}

fn without(name: &str) -> Vec<(&'static str, &'static str)> {
    GET.iter()
        .copied()
        .filter(|&(line, _)| line != name)
        .collect()
}

fn replaced(name: &str, value: &'static str) -> Vec<(&'static str, &'static str)> {
    GET.iter()
        .map(|&(line, old)| (line, if line == name { value } else { old }))
        .collect()
}

fn authority(text: &str) -> Authority {
    Authority::new(text.as_bytes()).unwrap()
}

fn uri(scheme: Scheme, authority: Option<Authority>, path: &'static str) -> RequestTarget {
    RequestTarget::Uri(
        TargetUri::new(scheme, authority, PathAndQuery::from_static(path).unwrap()).unwrap(),
    )
}

#[test]
fn a_get_request_is_read() {
    let head = decode(GET).unwrap();
    assert_eq!(*head.method(), Method::GET);
    assert_eq!(
        *head.target(),
        uri(Scheme::HTTPS, Some(authority("example.com")), "/index.html")
    );
    assert_eq!(head.protocol(), None);
    assert!(head.fields().is_empty());
}

#[test]
fn the_fields_are_read_in_order_with_repeated_names() {
    let head = decode(&with(&[
        ("accept", "a"),
        ("cookie", "x=1"),
        ("cookie", "y=2"),
    ]))
    .unwrap();
    assert_eq!(
        *head.fields(),
        fields(&[("accept", "a"), ("cookie", "x=1"), ("cookie", "y=2")])
    );
}

#[test]
fn te_trailers_is_accepted() {
    let head = decode(&with(&[("te", "trailers")])).unwrap();
    assert_eq!(*head.fields(), fields(&[("te", "trailers")]));
}

#[test]
fn a_request_without_authority_takes_the_authority_of_the_host_field() {
    let lines = without(":authority");
    let mut lines = lines;
    lines.push(("host", "Example.COM:8443"));
    let head = decode(&lines).unwrap();
    assert_eq!(
        *head.target(),
        uri(
            Scheme::HTTPS,
            Some(authority("example.com:8443")),
            "/index.html"
        )
    );
    assert!(
        head.fields()
            .contains(&iku_semantics::field::FieldName::HOST)
    );
}

#[test]
fn authority_and_host_with_the_same_value_are_accepted() {
    assert!(decode(&with(&[("host", "example.com")])).is_ok());
    // The same authority written differently.
    assert!(decode(&with(&[("host", "EXAMPLE.com")])).is_ok());
}

#[test]
fn a_scheme_without_mandatory_authority_needs_none() {
    let lines = [(":method", "GET"), (":scheme", "foo"), (":path", "/x")];
    let head = decode(&lines).unwrap();
    assert_eq!(
        *head.target(),
        uri(Scheme::from_static("foo").unwrap(), None, "/x")
    );
}

#[test]
fn an_options_request_for_the_server_is_read() {
    let lines = [
        (":method", "OPTIONS"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "*"),
    ];
    let head = decode(&lines).unwrap();
    assert_eq!(
        *head.target(),
        RequestTarget::Asterisk(
            AsteriskTarget::new(Scheme::HTTPS, Some(authority("example.com"))).unwrap()
        )
    );
}

#[test]
fn a_connect_request_has_only_the_authority() {
    let lines = [(":method", "CONNECT"), (":authority", "example.com:443")];
    let head = decode(&lines).unwrap();
    assert_eq!(
        *head.target(),
        RequestTarget::Authority(authority("example.com:443"))
    );
}

#[test]
fn an_extended_connect_request_has_a_protocol_and_a_uri() {
    // RFC 9220 §3, the request of RFC 8441 §5.1.
    let lines = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "server.example.com"),
        ("sec-websocket-version", "13"),
    ];
    let head = decode(&lines).unwrap();
    assert_eq!(*head.method(), Method::CONNECT);
    assert_eq!(
        head.protocol(),
        Some(&Protocol::from_static("websocket").unwrap())
    );
    assert_eq!(
        *head.target(),
        uri(
            Scheme::HTTPS,
            Some(authority("server.example.com")),
            "/chat"
        )
    );
}

#[test]
fn a_field_name_with_an_uppercase_letter_is_malformed() {
    let error = malformed(&with(&[("accept", "a"), ("Accept-Language", "en")]));
    assert!(
        matches!(error, MalformedMessageError::UppercaseFieldName { line: 5 }),
        "{error:?}"
    );
}

#[test]
fn a_field_name_that_is_not_a_token_is_malformed() {
    for name in ["a b", "a(b", "", "a\u{e9}"] {
        let error = malformed(&with(&[(name, "x")]));
        assert!(
            matches!(
                error,
                MalformedMessageError::InvalidFieldName { line: 4, .. }
            ),
            "{name:?} {error:?}"
        );
    }
}

#[test]
fn a_field_value_with_a_forbidden_character_is_malformed() {
    for value in ["a\nb", "a\rb", "a\0b", " a", "a "] {
        let error = malformed(&with(&[("x", value)]));
        assert!(
            matches!(
                error,
                MalformedMessageError::InvalidFieldValue { line: 4, .. }
            ),
            "{value:?} {error:?}"
        );
    }
}

#[test]
fn connection_specific_fields_are_malformed() {
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
    ] {
        let error = malformed(&with(&[(name, "x")]));
        assert!(
            matches!(
                error,
                MalformedMessageError::ConnectionSpecificField { line: 4 }
            ),
            "{name} {error:?}"
        );
    }
}

#[test]
fn te_with_a_value_other_than_trailers_is_malformed() {
    for value in ["gzip", "trailers, gzip", "gzip;q=1"] {
        let error = malformed(&with(&[("te", value)]));
        assert!(
            matches!(error, MalformedMessageError::TeOtherThanTrailers),
            "{value} {error:?}"
        );
    }
}

#[test]
fn a_content_length_that_is_not_valid_is_malformed() {
    let cases: [&[(&str, &str)]; 3] = [
        &[("content-length", "abc")],
        &[("content-length", "1"), ("content-length", "2")],
        &[("content-length", "")],
    ];
    for lines in cases {
        let error = malformed(&with(lines));
        assert!(
            matches!(error, MalformedMessageError::InvalidContentLength { .. }),
            "{lines:?} {error:?}"
        );
    }
    assert!(decode(&with(&[("content-length", "12")])).is_ok());
}

#[test]
fn a_pseudo_header_field_after_a_field_is_malformed() {
    let lines = [
        (":method", "GET"),
        (":scheme", "https"),
        ("accept", "a"),
        (":path", "/"),
        (":authority", "example.com"),
    ];
    let error = malformed(&lines);
    assert!(
        matches!(
            error,
            MalformedMessageError::PseudoHeaderAfterField { line: 3 }
        ),
        "{error:?}"
    );
}

#[test]
fn an_unknown_pseudo_header_field_is_malformed() {
    for name in [":version", ":Method", ":"] {
        let error = malformed(&[GET, &[(name, "x")]].concat());
        assert!(
            matches!(
                error,
                MalformedMessageError::UnknownPseudoHeader { line: 4 }
            ),
            "{name} {error:?}"
        );
    }
}

#[test]
fn a_response_pseudo_header_field_in_a_request_is_malformed() {
    let error = malformed(&[GET, &[(":status", "200")]].concat());
    assert!(
        matches!(
            error,
            MalformedMessageError::ResponsePseudoHeaderInRequest { line: 4 }
        ),
        "{error:?}"
    );
}

#[test]
fn a_repeated_pseudo_header_field_is_malformed() {
    for name in [":method", ":scheme", ":authority", ":path"] {
        let error = malformed(&[GET, &[(name, "x")]].concat());
        assert!(
            matches!(
                error,
                MalformedMessageError::DuplicatePseudoHeader { line: 4 }
            ),
            "{name} {error:?}"
        );
    }
    let lines = [
        (":method", "CONNECT"),
        (":protocol", "a"),
        (":protocol", "b"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "example.com"),
    ];
    let error = malformed(&lines);
    assert!(
        matches!(
            error,
            MalformedMessageError::DuplicatePseudoHeader { line: 2 }
        ),
        "{error:?}"
    );
}

#[test]
fn a_request_without_a_method_is_malformed() {
    let error = malformed(&without(":method"));
    assert!(
        matches!(error, MalformedMessageError::MissingMethod),
        "{error:?}"
    );
}

#[test]
fn a_method_that_is_not_a_token_is_malformed() {
    let error = malformed(&replaced(":method", "GE T"));
    assert!(
        matches!(error, MalformedMessageError::InvalidMethod { .. }),
        "{error:?}"
    );
    let error = malformed(&replaced(":method", ""));
    assert!(
        matches!(error, MalformedMessageError::InvalidMethod { .. }),
        "{error:?}"
    );
}

#[test]
fn a_request_without_a_scheme_or_a_path_is_malformed() {
    let error = malformed(&without(":scheme"));
    assert!(
        matches!(error, MalformedMessageError::MissingScheme),
        "{error:?}"
    );
    let error = malformed(&without(":path"));
    assert!(
        matches!(error, MalformedMessageError::MissingPath),
        "{error:?}"
    );
}

#[test]
fn an_empty_path_is_malformed() {
    let error = malformed(&replaced(":path", ""));
    assert!(
        matches!(error, MalformedMessageError::EmptyPath),
        "{error:?}"
    );
}

#[test]
fn a_path_that_is_not_a_path_is_malformed() {
    for path in ["index.html", "/a b", "/a#b", "/%zz"] {
        let error = malformed(&replaced(":path", path));
        assert!(
            matches!(error, MalformedMessageError::InvalidPath { .. }),
            "{path} {error:?}"
        );
    }
}

#[test]
fn a_scheme_that_is_not_a_scheme_is_malformed() {
    for scheme in ["", "1http", "ht tp"] {
        let error = malformed(&replaced(":scheme", scheme));
        assert!(
            matches!(error, MalformedMessageError::InvalidScheme { .. }),
            "{scheme:?} {error:?}"
        );
    }
}

#[test]
fn an_authority_that_is_not_valid_is_malformed() {
    for authority in ["", "user@example.com", "example.com:99999", "exa mple.com"] {
        let error = malformed(&replaced(":authority", authority));
        assert!(
            matches!(error, MalformedMessageError::InvalidAuthority { .. }),
            "{authority:?} {error:?}"
        );
    }
}

#[test]
fn a_host_field_that_is_not_valid_is_malformed() {
    let error = malformed(&with(&[("host", "user@example.com")]));
    assert!(
        matches!(error, MalformedMessageError::InvalidHost { .. }),
        "{error:?}"
    );
    let error = malformed(&with(&[("host", "example.com"), ("host", "example.com")]));
    assert!(
        matches!(error, MalformedMessageError::InvalidHost { .. }),
        "{error:?}"
    );
}

#[test]
fn an_authority_that_differs_from_the_host_field_is_malformed() {
    for host in ["example.org", "example.com:8443", ""] {
        let error = malformed(&with(&[("host", host)]));
        assert!(
            matches!(error, MalformedMessageError::AuthorityHostMismatch),
            "{host:?} {error:?}"
        );
    }
}

#[test]
fn an_https_request_without_any_authority_is_malformed() {
    let error = malformed(&without(":authority"));
    assert!(
        matches!(error, MalformedMessageError::SchemeWithoutAuthority { .. }),
        "{error:?}"
    );
    let mut lines = without(":authority");
    lines.push(("host", ""));
    let error = malformed(&lines);
    assert!(
        matches!(error, MalformedMessageError::SchemeWithoutAuthority { .. }),
        "{error:?}"
    );
    let lines = [(":method", "OPTIONS"), (":scheme", "http"), (":path", "*")];
    let error = malformed(&lines);
    assert!(
        matches!(error, MalformedMessageError::SchemeWithoutAuthority { .. }),
        "{error:?}"
    );
}

#[test]
fn a_protocol_that_is_not_valid_is_malformed() {
    let lines = [
        (":method", "CONNECT"),
        (":protocol", "web socket"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "example.com"),
    ];
    let error = malformed(&lines);
    assert!(
        matches!(error, MalformedMessageError::InvalidProtocol { .. }),
        "{error:?}"
    );
}

#[test]
fn a_connect_request_breaks_the_rules_of_connect() {
    let error = malformed(&[(":method", "CONNECT")]);
    assert!(
        matches!(error, MalformedMessageError::ConnectWithoutAuthority),
        "{error:?}"
    );
    let error = malformed(&[
        (":method", "CONNECT"),
        (":authority", "example.com:443"),
        (":scheme", "https"),
    ]);
    assert!(
        matches!(error, MalformedMessageError::ConnectWithScheme),
        "{error:?}"
    );
    let error = malformed(&[
        (":method", "CONNECT"),
        (":authority", "example.com:443"),
        (":path", "/"),
    ]);
    assert!(
        matches!(error, MalformedMessageError::ConnectWithPath),
        "{error:?}"
    );
    let error = malformed(&[(":method", "CONNECT"), (":authority", "example.com")]);
    assert!(
        matches!(
            error,
            MalformedMessageError::InconsistentRequest {
                source: RequestHeadError::ConnectWithoutPort
            }
        ),
        "{error:?}"
    );
}

#[test]
fn an_extended_connect_request_needs_a_scheme_and_a_path() {
    let lines = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":authority", "example.com"),
    ];
    let error = malformed(&lines);
    assert!(
        matches!(error, MalformedMessageError::MissingScheme),
        "{error:?}"
    );
    let lines = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
    ];
    let error = malformed(&lines);
    assert!(
        matches!(error, MalformedMessageError::MissingPath),
        "{error:?}"
    );
}

#[test]
fn a_protocol_on_another_method_than_connect_is_malformed() {
    let error = malformed(
        &with(&[])
            .into_iter()
            .chain([(":protocol", "websocket")])
            .collect::<Vec<_>>(),
    );
    // The pseudo-header field comes after the others and before no field.
    assert!(
        matches!(
            error,
            MalformedMessageError::InconsistentRequest {
                source: RequestHeadError::ProtocolWithoutConnect
            }
        ),
        "{error:?}"
    );
}

#[test]
fn the_asterisk_form_is_only_for_options() {
    let error = malformed(&replaced(":path", "*"));
    assert!(
        matches!(
            error,
            MalformedMessageError::InconsistentRequest {
                source: RequestHeadError::AsteriskWithoutOptions
            }
        ),
        "{error:?}"
    );
}

fn round_trip(head: &RequestHead) -> BytesMut {
    let mut output = BytesMut::new();
    encode_request_head(head, &mut output);
    let again = decode_request_head(Bytes::copy_from_slice(&output), LIMIT).unwrap();
    assert_eq!(&again, head);
    output
}

#[test]
fn a_get_request_is_written_with_static_indices() {
    let head = RequestHead::new(
        Method::GET,
        uri(Scheme::HTTPS, Some(authority("example.com")), "/"),
        None,
        Default::default(),
    )
    .unwrap();
    let mut expected = vec![0x00, 0x00, 0xd1, 0xd7, 0x50, 0x0b];
    expected.extend_from_slice(b"example.com");
    expected.push(0xc1);
    assert_eq!(&round_trip(&head)[..], &expected[..]);
}

#[test]
fn heads_are_read_back_as_they_were_written() {
    let heads = [
        RequestHead::new(
            Method::POST,
            uri(
                Scheme::HTTPS,
                Some(authority("example.com:8443")),
                "/a/b?c=d&e",
            ),
            None,
            fields(&[
                ("accept", "*/*"),
                ("content-type", "application/json"),
                ("x-custom", "one"),
                ("x-custom", "two"),
                ("te", "trailers"),
                ("user-agent", "hatate"),
                ("content-length", "0"),
            ]),
        ),
        RequestHead::new(
            Method::from_static("PURGE").unwrap(),
            uri(Scheme::from_static("foo").unwrap(), None, "/x"),
            None,
            Default::default(),
        ),
        RequestHead::new(
            Method::OPTIONS,
            RequestTarget::Asterisk(
                AsteriskTarget::new(Scheme::HTTP, Some(authority("example.com"))).unwrap(),
            ),
            None,
            Default::default(),
        ),
        RequestHead::new(
            Method::CONNECT,
            RequestTarget::Authority(authority("[2001:db8::1]:443")),
            None,
            fields(&[("user-agent", "hatate")]),
        ),
        RequestHead::new(
            Method::CONNECT,
            uri(
                Scheme::HTTPS,
                Some(authority("server.example.com")),
                "/chat",
            ),
            Some(Protocol::from_static("websocket").unwrap()),
            fields(&[("sec-websocket-version", "13")]),
        ),
    ];
    for head in heads {
        round_trip(&head.unwrap());
    }
}

#[test]
fn a_connect_request_is_written_with_only_the_authority() {
    let head = RequestHead::new(
        Method::CONNECT,
        RequestTarget::Authority(authority("example.com:443")),
        None,
        Default::default(),
    )
    .unwrap();
    let mut expected = vec![0x00, 0x00, 0xcf, 0x50, 0x0f];
    expected.extend_from_slice(b"example.com:443");
    assert_eq!(&round_trip(&head)[..], &expected[..]);
}
