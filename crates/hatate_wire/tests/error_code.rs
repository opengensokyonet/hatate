//! HTTP/3 error codes (RFC 9114 §8.1) and those of QPACK (RFC 9204 §6).
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf, ErrorCodePart, ErrorCodeSet},
    frame::control::GoawayFrame,
    parts::PartsError,
    registry::ClaimedValues,
};
use hatate_wire_qpack::QpackErrorCode;
use nitori_codec::prelude::*;
use nitori_hetero::{List, sum::Sum2};
use sakuya_var_int::VarInt;

/// A failure that calls for H3_ID_ERROR.
#[derive(Debug)]
struct Coded;

impl ErrorCodeOf<ErrorCode> for Coded {
    fn error_code(&self) -> Option<ErrorCode> {
        Some(ErrorCode::H3_ID_ERROR)
    }
}

/// A failure that calls for no code.
#[derive(Debug)]
struct Uncoded;

impl ErrorCodeOf<ErrorCode> for Uncoded {
    fn error_code(&self) -> Option<ErrorCode> {
        None
    }
}

#[test]
fn a_sum_and_its_wrapper_give_the_code_of_the_failure_they_hold() {
    type Sum = Sum2<Uncoded, Coded>;
    let uncoded: Sum = nitori_hetero::sum::inject(Uncoded);
    let coded: Sum = nitori_hetero::sum::inject(Coded);
    assert_eq!(uncoded.error_code(), None);
    assert_eq!(coded.error_code(), Some(ErrorCode::H3_ID_ERROR));
    assert_eq!(PartsError::new(uncoded).error_code(), None);
    assert_eq!(
        PartsError::new(coded).error_code(),
        Some(ErrorCode::H3_ID_ERROR)
    );
}

#[test]
fn a_frame_read_from_a_source_that_cannot_fail_has_a_code_too() {
    fn code_of<E: ErrorCodeOf<ErrorCode>>(error: &E) -> Option<ErrorCode> {
        error.error_code()
    }
    // A GOAWAY read directly from memory: a two-byte integer cut short by
    // the Length.
    let mut input = &[0x07, 0x01, 0x40][..];
    let error = input.sync_decode_unpin::<GoawayFrame>().unwrap_err();
    assert_eq!(code_of(&error), Some(ErrorCode::H3_FRAME_ERROR));
}

#[test]
fn the_constants_have_the_values_of_rfc_9114_section_8_1() {
    let table = [
        (ErrorCode::H3_NO_ERROR, 0x0100),
        (ErrorCode::H3_GENERAL_PROTOCOL_ERROR, 0x0101),
        (ErrorCode::H3_INTERNAL_ERROR, 0x0102),
        (ErrorCode::H3_STREAM_CREATION_ERROR, 0x0103),
        (ErrorCode::H3_CLOSED_CRITICAL_STREAM, 0x0104),
        (ErrorCode::H3_FRAME_UNEXPECTED, 0x0105),
        (ErrorCode::H3_FRAME_ERROR, 0x0106),
        (ErrorCode::H3_EXCESSIVE_LOAD, 0x0107),
        (ErrorCode::H3_ID_ERROR, 0x0108),
        (ErrorCode::H3_SETTINGS_ERROR, 0x0109),
        (ErrorCode::H3_MISSING_SETTINGS, 0x010a),
        (ErrorCode::H3_REQUEST_REJECTED, 0x010b),
        (ErrorCode::H3_REQUEST_CANCELLED, 0x010c),
        (ErrorCode::H3_REQUEST_INCOMPLETE, 0x010d),
        (ErrorCode::H3_MESSAGE_ERROR, 0x010e),
        (ErrorCode::H3_CONNECT_ERROR, 0x010f),
        (ErrorCode::H3_VERSION_FALLBACK, 0x0110),
    ];
    for (code, value) in table {
        assert_eq!(code.value().get(), value);
        assert_eq!(code, ErrorCode::new(VarInt::new(value).unwrap()));
        assert!(!code.is_reserved());
    }
}

#[test]
fn the_codes_of_qpack_convert_with_their_values() {
    let table = [
        (QpackErrorCode::DecompressionFailed, 0x0200),
        (QpackErrorCode::EncoderStreamError, 0x0201),
        (QpackErrorCode::DecoderStreamError, 0x0202),
    ];
    for (code, value) in table {
        let converted = ErrorCode::from(code);
        assert_eq!(converted.value().get(), value);
        assert_eq!(converted.value(), code.value());
        assert_eq!(converted.to_string(), format!("{value:#06x}"));
    }
}

#[test]
fn any_variable_length_integer_is_an_error_code() {
    for value in [0, 0x33, 0x1234_5678, (1 << 62) - 1] {
        let var_int = VarInt::new(value).unwrap();
        let code = ErrorCode::from(var_int);
        assert_eq!(VarInt::from(code), var_int);
        assert_eq!(code.value(), var_int);
    }
}

#[test]
fn reserved_codes_follow_the_formula_of_rfc_9114() {
    let mut reserved = Vec::new();
    for n in [0u64, 1, 2, 100, 0xffff_ffff] {
        let value = 0x1f * n + 0x21;
        reserved.push(value);
        assert!(
            ErrorCode::new(VarInt::new(value).unwrap()).is_reserved(),
            "{value:#x}"
        );
    }
    assert_eq!(reserved[..2], [0x21, 0x40]);
    for value in [0, 0x20, 0x22, 0x3f, 0x41, 0x0100, 0x0200, 0x33] {
        assert!(
            !ErrorCode::new(VarInt::new(value).unwrap()).is_reserved(),
            "{value:#x}"
        );
    }
    assert!(ErrorCode::new(VarInt::new(0x3fff_ffff_ffff_fffe).unwrap()).is_reserved());
    assert!(!ErrorCode::new(VarInt::MAX).is_reserved());
}

#[test]
fn display_is_hexadecimal_with_at_least_four_digits() {
    let show = |value: u64| ErrorCode::new(VarInt::new(value).unwrap()).to_string();
    assert_eq!(show(0x0100), "0x0100");
    assert_eq!(show(0x010a), "0x010a");
    assert_eq!(show(0x33), "0x0033");
    assert_eq!(show(0), "0x0000");
    assert_eq!(show(0x1234_5678), "0x12345678");
    assert_eq!(ErrorCode::H3_VERSION_FALLBACK.to_string(), "0x0110");
}

#[test]
fn codes_are_ordered_by_value() {
    assert!(ErrorCode::H3_NO_ERROR < ErrorCode::H3_GENERAL_PROTOCOL_ERROR);
    assert!(ErrorCode::H3_VERSION_FALLBACK < ErrorCode::from(QpackErrorCode::DecompressionFailed));
}

const fn code(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

/// Defines a range that spans the reserved value 0x40.
struct Range;

impl ErrorCodePart for Range {
    const ERROR_CODES: &'static ClaimedValues = &ClaimedValues::new(&[code(0x3e)..=code(0x42)]);
}

/// Defines two codes, one of which is in [`Range`] too.
struct Two;

impl ErrorCodePart for Two {
    const ERROR_CODES: &'static ClaimedValues =
        &ClaimedValues::new(&[code(0x42)..=code(0x42), code(0x50)..=code(0x50)]);
}

/// Defines none.
struct Empty;

impl ErrorCodePart for Empty {
    const ERROR_CODES: &'static ClaimedValues = &ClaimedValues::NONE;
}

/// The codes below 0x60 that `L` defines.
fn defined<L: ErrorCodeSet>() -> Vec<u32> {
    (0..0x60)
        .filter(|value| L::defines(ErrorCode::new(code(*value))))
        .collect()
}

#[test]
fn a_list_defines_the_codes_of_each_of_its_parts_but_no_reserved_one() {
    assert_eq!(defined::<List![]>(), []);
    assert_eq!(defined::<List![Empty]>(), []);
    assert_eq!(defined::<List![Range]>(), [0x3e, 0x3f, 0x41, 0x42]);
    // The parts may share a code, in any order.
    let all = [0x3e, 0x3f, 0x41, 0x42, 0x50];
    assert_eq!(defined::<List![Range, Empty, Two]>(), all);
    assert_eq!(defined::<List![Two, Range]>(), all);
}

#[test]
fn the_part_of_http_defines_its_codes_and_those_of_qpack() {
    let known: Vec<u32> = (0..0x400)
        .filter(|value| <List![hatate_wire::Part]>::defines(ErrorCode::new(code(*value))))
        .collect();
    let expected: Vec<u32> = (0x100..=0x110).chain(0x200..=0x202).collect();
    assert_eq!(known, expected);
}
