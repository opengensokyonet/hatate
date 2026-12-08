//! The failures of QPACK and the size limit, which the three kinds of section
//! share.

use super::test_support::{
    decode_request_head, decode_response_head, decode_trailers, fields, section,
};
use super::{
    DecodeHeadError, MalformedError, encode_request_head, encode_response_head, encode_trailers,
};
use alloc::vec;
use bytes::{Bytes, BytesMut};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use hatate_wire_qpack::QpackErrorCode;

const LIMIT: usize = 16384;

const GET: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
];

fn error(wire: &[u8]) -> DecodeHeadError {
    decode_trailers(Bytes::copy_from_slice(wire), LIMIT).unwrap_err()
}

fn decompression_failed(error: &DecodeHeadError) {
    assert_eq!(
        error.error_code(),
        Some(QpackErrorCode::DecompressionFailed.into())
    );
    assert!(error.fails_connection());
}

#[test]
fn a_prefix_that_needs_a_dynamic_table_fails_decompression() {
    // A required insert count of 1, and a negative base.
    for wire in [&[0x01, 0x00][..], &[0x00, 0x80]] {
        let error = error(wire);
        assert!(matches!(error, DecodeHeadError::Prefix { .. }), "{error:?}");
        decompression_failed(&error);
    }
}

#[test]
fn a_truncated_prefix_fails_decompression() {
    for wire in [&[][..], &[0x00]] {
        let error = error(wire);
        assert!(matches!(error, DecodeHeadError::Prefix { .. }), "{error:?}");
        decompression_failed(&error);
    }
}

#[test]
fn a_reference_to_the_dynamic_table_fails_decompression() {
    // Relative index 0, post-base index 0, and a name that is post-base.
    for line in [&[0x80][..], &[0x10], &[0x00, 0x00]] {
        let mut wire = vec![0, 0];
        wire.extend_from_slice(line);
        let error = error(&wire);
        assert!(
            matches!(error, DecodeHeadError::DynamicReference { .. }),
            "{error:?}"
        );
        decompression_failed(&error);
    }
}

#[test]
fn a_static_index_out_of_range_fails_decompression() {
    // Index 99, one past the table.
    let error = error(&[0x00, 0x00, 0xff, 0x24]);
    assert!(
        matches!(error, DecodeHeadError::FieldLine { .. }),
        "{error:?}"
    );
    decompression_failed(&error);
}

#[test]
fn a_line_that_ends_early_fails_decompression() {
    // A literal name that announces three octets and has two.
    for wire in [&[0x00, 0x00, 0x23, b'a', b'b'][..], &[0x00, 0x00, 0x51]] {
        let error = error(wire);
        assert!(
            matches!(error, DecodeHeadError::FieldLine { .. }),
            "{error:?}"
        );
        decompression_failed(&error);
    }
}

#[test]
fn a_huffman_literal_that_is_not_valid_fails_decompression() {
    // A literal name that is Huffman coded with a one octet of padding that
    // is not the end of the code, as a name of 1 octet.
    let error = error(&[0x00, 0x00, 0x39, 0x00, 0x00]);
    assert!(
        matches!(error, DecodeHeadError::FieldLine { .. }),
        "{error:?}"
    );
    decompression_failed(&error);
}

#[test]
fn a_qpack_failure_after_a_malformed_line_is_the_one_that_is_reported() {
    // The first line is an uppercase name, the second a dynamic reference.
    let mut wire = section(&[("X", "y")]).to_vec();
    wire.push(0x80);
    let error = error(&wire);
    assert!(
        matches!(error, DecodeHeadError::DynamicReference { .. }),
        "{error:?}"
    );
}

#[test]
fn a_section_over_the_size_is_too_large_and_has_no_code() {
    // One line of a name and a value of one octet each: 32 + 2.
    let wire = section(&[("x", "y")]);
    assert!(decode_trailers(wire.clone(), 34).is_ok());
    let error = decode_trailers(wire.clone(), 33).unwrap_err();
    assert!(matches!(error, DecodeHeadError::TooLarge), "{error:?}");
    assert_eq!(error.error_code(), None);
    assert!(!error.fails_connection());
    let error = decode_trailers(wire, 0).unwrap_err();
    assert!(matches!(error, DecodeHeadError::TooLarge), "{error:?}");
}

#[test]
fn the_size_counts_the_pseudo_header_fields_and_all_the_lines() {
    let wire = section(&[(":status", "200"), ("a", "b"), ("c", "d")]);
    // 32 + 10, 32 + 2, 32 + 2.
    assert!(decode_response_head(wire.clone(), 110).is_ok());
    let error = decode_response_head(wire, 109).unwrap_err();
    assert!(matches!(error, DecodeHeadError::TooLarge), "{error:?}");
}

#[test]
fn a_long_literal_is_too_large_and_not_a_failure_of_the_line() {
    let value = "v".repeat(100);
    let wire = section(&[("x", &value)]);
    let error = decode_trailers(wire, 80).unwrap_err();
    assert!(matches!(error, DecodeHeadError::TooLarge), "{error:?}");
}

#[test]
fn a_malformed_message_calls_for_a_message_error_and_keeps_the_connection() {
    let error = decode_response_head(section(&[("a", "b")]), LIMIT).unwrap_err();
    assert!(matches!(
        error,
        DecodeHeadError::Malformed {
            source: MalformedError::MissingStatus
        }
    ));
    assert_eq!(error.error_code(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert!(!error.fails_connection());
}

#[test]
fn the_rfc_9204_appendix_b_1_line_is_read() {
    // `:path: /index.html` from RFC 9204 Appendix B.1, with the lines of a GET
    // request around it.
    let mut wire = vec![0x00, 0x00, 0xd1, 0xd7, 0x50, 0x0b];
    wire.extend_from_slice(b"example.com");
    wire.extend_from_slice(&[0x51, 0x0b]);
    wire.extend_from_slice(b"/index.html");
    let head = decode_request_head(Bytes::from(wire), LIMIT).unwrap();
    assert_eq!(head.method().as_bytes(), b"GET");
    let iku_semantics::target::RequestTarget::Uri(uri) = head.target() else {
        panic!("expected a URI");
    };
    assert_eq!(uri.scheme().as_bytes(), b"https");
    assert_eq!(uri.path_and_query().as_bytes(), b"/index.html");
    assert_eq!(uri.authority().unwrap().host_bytes(), b"example.com");
}

#[test]
fn a_huffman_literal_is_decoded() {
    // `:authority` with the Huffman coding of `www.example.com` from RFC 7541
    // Appendix C.4.1.
    let mut wire = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x8c];
    wire.extend_from_slice(&[
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ]);
    let head = decode_request_head(Bytes::from(wire), LIMIT).unwrap();
    let iku_semantics::target::RequestTarget::Uri(uri) = head.target() else {
        panic!("expected a URI");
    };
    assert_eq!(uri.authority().unwrap().host_bytes(), b"www.example.com");
}

#[test]
fn the_three_kinds_of_section_are_read_back_as_they_were_written() {
    let mut output = BytesMut::new();
    let request = decode_request_head(section(GET), LIMIT).unwrap();
    encode_request_head(&request, &mut output);
    assert_eq!(
        decode_request_head(output.split().freeze(), LIMIT).unwrap(),
        request
    );
    let response = decode_response_head(section(&[(":status", "200"), ("x", "y")]), LIMIT).unwrap();
    encode_response_head(&response, &mut output);
    assert_eq!(
        decode_response_head(output.split().freeze(), LIMIT).unwrap(),
        response
    );
    let trailers = fields(&[("x", "y")]);
    encode_trailers(&trailers, &mut output);
    assert_eq!(
        decode_trailers(output.split().freeze(), LIMIT).unwrap(),
        trailers
    );
}
