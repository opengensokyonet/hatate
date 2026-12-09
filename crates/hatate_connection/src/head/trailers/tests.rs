use super::super::MalformedMessageError;
use super::super::test_support::decode_trailers;
use super::super::test_support::{StaticError, fields, section};
use super::encode_trailers;
use bytes::{Bytes, BytesMut};
use iku_semantics::field::FieldSection;

const LIMIT: usize = 16384;

fn malformed(lines: &[(&str, &str)]) -> MalformedMessageError {
    match decode_trailers(section(lines), LIMIT) {
        Err(StaticError::Malformed(source)) => source,
        other => panic!("expected malformed trailers, got {other:?}"),
    }
}

#[test]
fn trailers_are_read() {
    let wire = section(&[("grpc-status", "0"), ("x", "y"), ("x", "z")]);
    assert_eq!(
        decode_trailers(wire, LIMIT).unwrap(),
        fields(&[("grpc-status", "0"), ("x", "y"), ("x", "z")])
    );
}

#[test]
fn an_empty_section_has_no_trailers() {
    assert!(decode_trailers(section(&[]), LIMIT).unwrap().is_empty());
}

#[test]
fn a_pseudo_header_field_in_trailers_is_malformed() {
    for name in [":status", ":method", ":unknown"] {
        let error = malformed(&[("x", "y"), (name, "200")]);
        assert!(
            matches!(
                error,
                MalformedMessageError::PseudoHeaderInTrailers { line: 1 }
            ),
            "{name} {error:?}"
        );
    }
    let error = malformed(&[(":status", "200")]);
    assert!(
        matches!(
            error,
            MalformedMessageError::PseudoHeaderInTrailers { line: 0 }
        ),
        "{error:?}"
    );
}

#[test]
fn the_fields_of_trailers_follow_the_rules_of_fields() {
    let error = malformed(&[("X", "y")]);
    assert!(
        matches!(error, MalformedMessageError::UppercaseFieldName { line: 0 }),
        "{error:?}"
    );
    let error = malformed(&[("a b", "y")]);
    assert!(
        matches!(
            error,
            MalformedMessageError::InvalidFieldName { line: 0, .. }
        ),
        "{error:?}"
    );
    let error = malformed(&[("x", " y")]);
    assert!(
        matches!(
            error,
            MalformedMessageError::InvalidFieldValue { line: 0, .. }
        ),
        "{error:?}"
    );
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        let error = malformed(&[("x", "y"), (name, "trailers")]);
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
fn trailers_are_read_back_as_they_were_written() {
    for trailers in [
        FieldSection::new(),
        fields(&[("grpc-status", "0"), ("grpc-message", "ok")]),
        fields(&[("etag", ""), ("x", "1"), ("x", "2")]),
    ] {
        let mut output = BytesMut::new();
        encode_trailers(&trailers, &mut output);
        let again = decode_trailers(Bytes::copy_from_slice(&output), LIMIT).unwrap();
        assert_eq!(again, trailers);
    }
}
