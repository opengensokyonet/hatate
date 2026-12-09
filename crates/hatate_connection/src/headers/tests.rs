//! The conversions between [`Headers`] and the heads of `iku_semantics`.
use alloc::vec::Vec;

use iku_semantics::{
    field::{FieldName, FieldSection, FieldValue},
    head::{RequestHead, RequestHeadError, ResponseHead},
    method::Method,
    protocol::Protocol,
    status::StatusCode,
    target::RequestTarget,
};
use iku_uri::{Authority, PathAndQuery, Scheme};

use super::*;
use crate::head::test_support::{
    decode_request_head, decode_response_head, decode_trailers, section,
};

const LIMIT: usize = 16384;

const GET: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/index.html?q=1"),
];

fn fields(lines: &[(&'static str, &'static str)]) -> FieldSection {
    lines
        .iter()
        .map(|&(name, value)| {
            (
                FieldName::from_static(name).unwrap(),
                FieldValue::from_static(value).unwrap(),
            )
        })
        .collect()
}

fn authority(text: &str) -> Authority {
    Authority::new(text.as_bytes()).unwrap()
}

fn path(text: &'static str) -> PathAndQuery {
    PathAndQuery::from_static(text).unwrap()
}

fn request_head(lines: &[(&str, &str)]) -> RequestHead {
    decode_request_head(section(lines), LIMIT).unwrap()
}

fn standard(
    method: Method,
    authority: Option<Authority>,
    extra: &[(&'static str, &'static str)],
) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method,
            scheme: Scheme::HTTPS,
            authority,
            path: path("/"),
        }),
        fields: fields(extra),
    }
}

/// The headers of a request head are the head's parts, and the head they make
/// is the one they came from.
fn round_trip(lines: &[(&str, &str)]) -> Headers {
    let head = request_head(lines);
    let headers = request_headers(head.clone());
    assert_eq!(RequestHead::try_from(headers.clone()).unwrap(), head);
    headers
}

#[test]
fn the_head_of_a_request_for_a_resource_is_its_four_pseudo_header_fields() {
    let headers = round_trip(&[GET, &[("accept", "*/*")]].concat());
    assert_eq!(
        headers.pseudo,
        PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: Method::GET,
            scheme: Scheme::HTTPS,
            authority: Some(authority("example.com")),
            path: path("/index.html?q=1"),
        })
    );
    assert_eq!(headers.pseudo.kind(), HeadersKind::Request);
    assert_eq!(headers.fields.len(), 1);
}

#[test]
fn an_options_request_for_the_server_is_the_asterisk_form_and_has_no_path() {
    let headers = round_trip(&[
        (":method", "OPTIONS"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "*"),
    ]);
    assert_eq!(
        headers.pseudo,
        PseudoHeaders::Request(RequestPseudoHeaders::Asterisk {
            scheme: Scheme::HTTPS,
            authority: Some(authority("example.com")),
        })
    );
    // Back, it is an OPTIONS request with the target `*`.
    let head = RequestHead::try_from(headers).unwrap();
    assert_eq!(*head.method(), Method::OPTIONS);
    assert!(matches!(head.target(), RequestTarget::Asterisk(_)));
}

#[test]
fn a_connect_request_is_its_authority_alone() {
    let headers = round_trip(&[(":method", "CONNECT"), (":authority", "example.com:443")]);
    assert_eq!(
        headers.pseudo,
        PseudoHeaders::Request(RequestPseudoHeaders::Connect {
            authority: authority("example.com:443")
        })
    );
    let head = RequestHead::try_from(headers).unwrap();
    assert_eq!(*head.method(), Method::CONNECT);
}

#[test]
fn an_extended_connect_request_has_the_protocol_and_is_a_connect() {
    let protocol = Protocol::from_static("websocket").unwrap();
    let headers = Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::ExtendedConnect {
            protocol: protocol.clone(),
            scheme: Scheme::HTTPS,
            authority: Some(authority("example.com")),
            path: path("/chat"),
        }),
        fields: fields(&[("sec-websocket-version", "13")]),
    };
    let head = RequestHead::try_from(headers.clone()).unwrap();
    assert_eq!(*head.method(), Method::CONNECT);
    assert_eq!(head.protocol(), Some(&protocol));
    assert_eq!(request_headers(head), headers);
}

#[test]
fn the_head_of_a_response_is_its_status_and_informational_ones_are_the_same() {
    for status in ["103", "200", "404"] {
        let head =
            decode_response_head(section(&[(":status", status), ("server", "x")]), LIMIT).unwrap();
        let headers = response_headers(head.clone());
        assert_eq!(
            headers.pseudo,
            PseudoHeaders::Response(ResponsePseudoHeaders {
                status: StatusCode::new(status.parse().unwrap()).unwrap()
            })
        );
        assert_eq!(headers.pseudo.kind(), HeadersKind::Response);
        assert_eq!(ResponseHead::try_from(headers).unwrap(), head);
    }
}

#[test]
fn trailers_have_no_pseudo_header_fields() {
    let trailers = decode_trailers(section(&[("x-t", "v")]), LIMIT).unwrap();
    let headers = trailer_headers(trailers.clone());
    assert_eq!(headers.pseudo, PseudoHeaders::Trailers);
    assert_eq!(headers.pseudo.kind(), HeadersKind::Trailers);
    assert_eq!(headers.fields, trailers);
}

#[test]
fn headers_of_another_kind_are_no_head_and_the_error_names_both() {
    let request = round_trip(GET);
    let response =
        response_headers(decode_response_head(section(&[(":status", "200")]), LIMIT).unwrap());
    let trailers = trailer_headers(fields(&[("x-t", "v")]));

    for (headers, found) in [
        (response.clone(), HeadersKind::Response),
        (trailers.clone(), HeadersKind::Trailers),
    ] {
        let error = RequestHead::try_from(headers).unwrap_err();
        let expected = WrongPseudoHeadersError {
            expected: HeadersKind::Request,
            found,
        };
        assert_eq!(
            error,
            RequestHeadFromHeadersError::WrongPseudoHeaders { source: expected }
        );
    }
    for (headers, found) in [
        (request, HeadersKind::Request),
        (trailers, HeadersKind::Trailers),
    ] {
        assert_eq!(
            ResponseHead::try_from(headers).unwrap_err(),
            WrongPseudoHeadersError {
                expected: HeadersKind::Response,
                found,
            }
        );
    }
    let message = alloc::string::ToString::to_string(&WrongPseudoHeadersError {
        expected: HeadersKind::Response,
        found: HeadersKind::Request,
    });
    assert_eq!(message, "the headers are those of Request, not of Response");
}

#[test]
fn a_request_without_authority_takes_the_one_its_host_field_gives() {
    let headers = standard(Method::GET, None, &[("host", "Example.COM:8443")]);
    let head = RequestHead::try_from(headers).unwrap();
    let RequestTarget::Uri(target) = head.target() else {
        panic!("a URI target");
    };
    assert_eq!(target.authority(), Some(&authority("example.com:8443")));
    // The Host field stays among the fields.
    assert!(head.fields().contains(&FieldName::HOST));
    // `:authority` wins when there is both.
    let headers = standard(
        Method::GET,
        Some(authority("example.com")),
        &[("host", "example.com")],
    );
    assert!(RequestHead::try_from(headers).is_ok());
}

#[test]
fn a_host_field_that_is_no_authority_or_is_repeated_is_reported() {
    for lines in [
        &[("host", "user@example.com")][..],
        &[("host", "example.com"), ("host", "example.org")],
    ] {
        let error = RequestHead::try_from(standard(Method::GET, None, lines)).unwrap_err();
        assert!(
            matches!(error, RequestHeadFromHeadersError::InvalidHost { .. }),
            "{error:?}"
        );
    }
}

#[test]
fn a_scheme_that_needs_an_authority_is_not_made_a_target_without_one() {
    let error = RequestHead::try_from(standard(Method::GET, None, &[])).unwrap_err();
    assert!(
        matches!(
            error,
            RequestHeadFromHeadersError::SchemeWithoutAuthority { .. }
        ),
        "{error:?}"
    );
    // The asterisk form too.
    let headers = Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Asterisk {
            scheme: Scheme::HTTPS,
            authority: None,
        }),
        fields: fields(&[]),
    };
    let error = RequestHead::try_from(headers).unwrap_err();
    assert!(
        matches!(
            error,
            RequestHeadFromHeadersError::SchemeWithoutAuthority { .. }
        ),
        "{error:?}"
    );
}

#[test]
fn a_method_that_does_not_agree_with_the_target_is_reported_by_the_head() {
    // A CONNECT whose target is a URI and which has no protocol is no
    // request that a head can be.
    let headers = standard(Method::CONNECT, Some(authority("example.com")), &[]);
    let error = RequestHead::try_from(headers).unwrap_err();
    let RequestHeadFromHeadersError::InconsistentRequest { source } = error else {
        panic!("{error:?}");
    };
    let _: RequestHeadError = source;
}

#[test]
fn the_fields_after_the_pseudo_header_fields_are_kept_in_order() {
    let lines: Vec<(&str, &str)> = [GET, &[("b", "1"), ("a", "2"), ("b", "3")]].concat();
    let headers = round_trip(&lines);
    let names: Vec<_> = headers
        .fields
        .iter()
        .map(|(name, _)| alloc::string::ToString::to_string(name))
        .collect();
    assert_eq!(names, ["b", "a", "b"]);
}
