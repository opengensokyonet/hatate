//! The instructions of the peer's QPACK streams that do not fit what this
//! endpoint's tables are: its encoder uses no dynamic table, and the table of
//! its decoder starts with the capacity 0 and may be set to 4096 (RFC 9204
//! §3.2, §4.3, §4.4). The instructions that do fit are in `qpack_dynamic`.
mod common;

use common::{CONTROL_WITH_SETTINGS, played};
use hatate_connection::test_support::MemorySendStream;
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_qpack::QpackErrorCode;

const ENCODER_STREAM_ERROR: ErrorCode = ErrorCode::new(sakuya_var_int::VarInt::from_u32(0x0201));
const DECODER_STREAM_ERROR: ErrorCode = ErrorCode::new(sakuya_var_int::VarInt::from_u32(0x0202));

/// A connection with the peer's control stream, and the peer's QPACK
/// stream of `stream_type` that has sent `instructions`; the streams of the
/// peer are kept in it, as letting one go does not end it but its end would
/// be an error of its own.
struct Instructed {
    played: common::Played,
    _streams: [MemorySendStream; 2],
}

impl std::ops::Deref for Instructed {
    type Target = common::Played;

    fn deref(&self) -> &common::Played {
        &self.played
    }
}

fn with_instructions(stream_type: u8, instructions: &[u8]) -> Instructed {
    let mut played = played(Role::Server);
    let control = played.peer_stream(&CONTROL_WITH_SETTINGS);
    let mut wire = vec![stream_type];
    wire.extend(instructions);
    let stream = played.peer_stream(&wire);
    played.settle();
    Instructed {
        played,
        _streams: [control, stream],
    }
}

#[test]
fn the_codes_are_those_of_rfc_9204() {
    assert_eq!(
        ErrorCode::from(QpackErrorCode::EncoderStreamError),
        ENCODER_STREAM_ERROR
    );
    assert_eq!(
        ErrorCode::from(QpackErrorCode::DecoderStreamError),
        DECODER_STREAM_ERROR
    );
}

#[test]
fn a_capacity_of_0_and_no_instruction_are_fine() {
    // Set Dynamic Table Capacity 0.
    let played = with_instructions(0x02, &[0x20]);
    assert_eq!(played.closed_with(), None);
    // Stream Cancellation of stream 4 needs nothing sent before.
    let played = with_instructions(0x03, &[0x44]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_capacity_above_the_maximum_is_a_qpack_encoder_stream_error() {
    // Set Dynamic Table Capacity 4097, with a maximum of 4096 (31 and then
    // 4066 in 7-bit groups).
    let played = with_instructions(0x02, &[0x3f, 0xe2, 0x1f]);
    assert_eq!(played.closed_with(), Some(ENCODER_STREAM_ERROR));
    // And 4096 is the maximum itself.
    let played = with_instructions(0x02, &[0x3f, 0xe1, 0x1f]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn an_insertion_into_a_table_of_no_capacity_is_a_qpack_encoder_stream_error() {
    // The capacity is 0 until the encoder sets it.
    // Insert With Literal Name: "x" with the empty value; Insert With Name
    // Reference to the static name of index 1 (:path) with the value "x";
    // Duplicate of the entry at relative index 0.
    let insertions: [&[u8]; 3] = [&[0x41, b'x', 0x00], &[0xc1, 0x01, b'x'], &[0x00]];
    for instruction in insertions {
        let played = with_instructions(0x02, instruction);
        assert_eq!(
            played.closed_with(),
            Some(ENCODER_STREAM_ERROR),
            "{instruction:?}"
        );
    }
}

#[test]
fn a_section_acknowledgment_is_a_qpack_decoder_stream_error() {
    // Section Acknowledgment of stream 4: no field section of this
    // endpoint's encoder refers to the dynamic table.
    let played = with_instructions(0x03, &[0x84]);
    assert_eq!(played.closed_with(), Some(DECODER_STREAM_ERROR));
}

#[test]
fn an_insert_count_increment_is_a_qpack_decoder_stream_error() {
    // Insert Count Increment 1: this endpoint's encoder inserted nothing.
    let played = with_instructions(0x03, &[0x01]);
    assert_eq!(played.closed_with(), Some(DECODER_STREAM_ERROR));
}

#[test]
fn an_insert_count_increment_of_zero_is_a_qpack_decoder_stream_error() {
    // RFC 9204 §4.4.3: an Increment equal to zero.
    let played = with_instructions(0x03, &[0x00]);
    assert_eq!(played.closed_with(), Some(DECODER_STREAM_ERROR));
}
