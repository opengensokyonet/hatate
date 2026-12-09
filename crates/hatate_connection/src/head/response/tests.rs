use super::super::MalformedMessageError;
use super::super::test_support::decode_response_head;
use super::super::test_support::{StaticError, fields, section};
use super::encode_response_head;
use bytes::{Bytes, BytesMut};
use iku_semantics::head::ResponseHead;
use iku_semantics::status::{ParseStatusCodeError, StatusCode};

const LIMIT: usize = 16384;

fn malformed(lines: &[(&str, &str)]) -> MalformedMessageError {
    match decode_response_head(section(lines), LIMIT) {
        Err(StaticError::Malformed(source)) => source,
        other => panic!("expected a malformed response, got {other:?}"),
    }
}

fn status(code: u16) -> StatusCode {
    StatusCode::new(code).unwrap()
}

#[test]
fn a_response_is_read() {
    let wire = section(&[
        (":status", "404"),
        ("content-type", "text/plain"),
        ("x", "y"),
    ]);
    let head = decode_response_head(wire, LIMIT).unwrap();
    assert_eq!(head.status(), status(404));
    assert_eq!(
        *head.fields(),
        fields(&[("content-type", "text/plain"), ("x", "y")])
    );
}

#[test]
fn an_interim_response_is_read() {
    let wire = section(&[(":status", "103"), ("link", "</style.css>; rel=preload")]);
    assert_eq!(
        decode_response_head(wire, LIMIT).unwrap().status(),
        status(103)
    );
}

#[test]
fn a_response_without_a_status_is_malformed() {
    let error = malformed(&[("x", "y")]);
    assert!(
        matches!(error, MalformedMessageError::MissingStatus),
        "{error:?}"
    );
}

#[test]
fn a_status_that_is_not_three_digits_is_malformed() {
    for value in ["", "20", "2000", "abc", "+20", "2 0"] {
        let error = malformed(&[(":status", value)]);
        assert!(
            matches!(
                error,
                MalformedMessageError::InvalidStatus {
                    source: ParseStatusCodeError::NotThreeDigits
                }
            ),
            "{value:?} {error:?}"
        );
    }
    for value in ["099", "600", "000"] {
        let error = malformed(&[(":status", value)]);
        assert!(
            matches!(
                error,
                MalformedMessageError::InvalidStatus {
                    source: ParseStatusCodeError::OutOfRange { .. }
                }
            ),
            "{value:?} {error:?}"
        );
    }
}

#[test]
fn a_request_pseudo_header_field_in_a_response_is_malformed() {
    for name in [":method", ":scheme", ":authority", ":path", ":protocol"] {
        let error = malformed(&[(":status", "200"), (name, "x")]);
        assert!(
            matches!(
                error,
                MalformedMessageError::RequestPseudoHeaderInResponse { line: 1 }
            ),
            "{name} {error:?}"
        );
    }
}

#[test]
fn an_unknown_or_repeated_pseudo_header_field_in_a_response_is_malformed() {
    let error = malformed(&[(":status", "200"), (":reason", "OK")]);
    assert!(
        matches!(
            error,
            MalformedMessageError::UnknownPseudoHeader { line: 1 }
        ),
        "{error:?}"
    );
    let error = malformed(&[(":status", "200"), (":status", "200")]);
    assert!(
        matches!(
            error,
            MalformedMessageError::DuplicatePseudoHeader { line: 1 }
        ),
        "{error:?}"
    );
}

#[test]
fn a_pseudo_header_field_after_a_field_is_malformed() {
    let error = malformed(&[("x", "y"), (":status", "200")]);
    assert!(
        matches!(
            error,
            MalformedMessageError::PseudoHeaderAfterField { line: 1 }
        ),
        "{error:?}"
    );
}

#[test]
fn a_response_with_fields_that_are_not_valid_is_malformed() {
    let error = malformed(&[(":status", "200"), ("X-Y", "z")]);
    assert!(
        matches!(error, MalformedMessageError::UppercaseFieldName { line: 1 }),
        "{error:?}"
    );
    let error = malformed(&[(":status", "200"), ("x y", "z")]);
    assert!(
        matches!(
            error,
            MalformedMessageError::InvalidFieldName { line: 1, .. }
        ),
        "{error:?}"
    );
    let error = malformed(&[(":status", "200"), ("x", "z\n")]);
    assert!(
        matches!(
            error,
            MalformedMessageError::InvalidFieldValue { line: 1, .. }
        ),
        "{error:?}"
    );
}

#[test]
fn connection_specific_fields_in_a_response_are_malformed() {
    // TE is one of them in a response, whatever its value.
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        let error = malformed(&[(":status", "200"), (name, "trailers")]);
        assert!(
            matches!(
                error,
                MalformedMessageError::ConnectionSpecificField { line: 1 }
            ),
            "{name} {error:?}"
        );
    }
}

#[test]
fn a_content_length_that_is_not_valid_is_malformed() {
    let error = malformed(&[(":status", "200"), ("content-length", "1,2")]);
    assert!(
        matches!(error, MalformedMessageError::InvalidContentLength { .. }),
        "{error:?}"
    );
    let wire = section(&[(":status", "200"), ("content-length", "7")]);
    assert!(decode_response_head(wire, LIMIT).is_ok());
}

fn encode(head: &ResponseHead) -> BytesMut {
    let mut output = BytesMut::new();
    encode_response_head(head, &mut output);
    let again = decode_response_head(Bytes::copy_from_slice(&output), LIMIT).unwrap();
    assert_eq!(&again, head);
    output
}

#[test]
fn a_status_in_the_static_table_is_one_octet() {
    for (code, index) in [(200, 25), (103, 24), (304, 26), (404, 27), (503, 28)] {
        let head = ResponseHead::new(status(code), Default::default());
        assert_eq!(
            &encode(&head)[..],
            &[0x00, 0x00, 0xc0 | index][..],
            "{code}"
        );
    }
}

#[test]
fn a_status_with_a_high_index_in_the_table_has_two_octets() {
    // 100 is static index 63, which fills the 6 bit prefix, and 204 is 64.
    for (code, index) in [(100, 0), (204, 1)] {
        let head = ResponseHead::new(status(code), Default::default());
        assert_eq!(&encode(&head)[..], &[0x00, 0x00, 0xff, index][..], "{code}");
    }
}

#[test]
fn a_status_that_is_not_in_the_table_has_a_name_reference() {
    let head = ResponseHead::new(status(418), Default::default());
    // The name `:status` is static index 24, which is 15 and 9 in a 4 bit
    // prefix, and the literal value is `418`.
    assert_eq!(
        &encode(&head)[..],
        &[0x00, 0x00, 0x5f, 0x09, 0x03, b'4', b'1', b'8'][..]
    );
}

#[test]
fn responses_are_read_back_as_they_were_written() {
    for head in [
        ResponseHead::new(
            status(200),
            fields(&[
                ("content-type", "text/html; charset=utf-8"),
                ("server", "hatate"),
                ("set-cookie", "a=b"),
                ("set-cookie", "c=d"),
                (
                    "x-a-longer-name-than-a-short-one",
                    "a value that is a little longer than the others",
                ),
                ("cache-control", "max-age=0"),
                ("age", "0"),
            ]),
        ),
        ResponseHead::new(status(599), Default::default()),
        ResponseHead::new(status(100), Default::default()),
    ] {
        encode(&head);
    }
}
