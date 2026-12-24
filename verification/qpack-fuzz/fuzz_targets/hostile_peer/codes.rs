//! The error codes that the peer can bring about.
use std::collections::BTreeSet;

use hatate_wire::error_code::ErrorCode;

use crate::application::GIVEN_UP;

pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x200;
pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x201;
pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x202;
pub const H3_DATAGRAM_ERROR: u64 = 0x33;

const WT_BUFFERED_STREAM_REJECTED: u64 = 0x3994_bd84;
const WT_SESSION_GONE: u64 = 0x170d_7b68;
/// The application error codes of WebTransport data streams
/// (draft-ietf-webtrans-http3-17 §4.4).
const WT_APPLICATION: core::ops::RangeInclusive<u64> = 0x52e4_a40f_a8db..=0x52e5_ac98_3162;

pub fn value(code: ErrorCode) -> u64 {
    code.value().get()
}

/// How the connection can have ended, by what the peer sent so far.
#[derive(Default, Debug)]
pub struct Expected {
    codes: BTreeSet<u64>,
    /// Allowed as an answer to this step only.
    in_step: Option<u64>,
    /// The peer sent anything at all, which can change what a step means.
    arbitrary: bool,
    /// The last step breaks a rule of the connection in any case.
    pub fails: bool,
}

impl Expected {
    pub fn allow(&mut self, code: u64) {
        self.codes.insert(code);
    }

    pub fn allow_h3(&mut self, code: ErrorCode) {
        self.allow(value(code));
    }

    /// The connection can fail with `code` for this step, and not later.
    pub fn allow_in_step(&mut self, code: ErrorCode) {
        self.in_step = Some(value(code));
    }

    /// The connection survived the step.
    pub fn end_step(&mut self) {
        self.in_step = None;
    }

    /// The connection does not survive the step.
    pub fn fail(&mut self, code: u64) {
        self.allow(code);
        self.fails |= !self.arbitrary;
    }

    pub fn fail_h3(&mut self, code: ErrorCode) {
        self.fail(value(code));
    }

    pub fn anything(&mut self) {
        self.arbitrary = true;
    }

    /// Whether the peer sent octets that nothing is known about.
    pub fn is_arbitrary(&self) -> bool {
        self.arbitrary
    }

    /// Whether the connection can fail with `code`.
    pub fn allows(&self, code: ErrorCode) -> bool {
        let code = value(code);
        // Of RFC 9114 §8.1 those for the connection, RFC 9204 §6 and
        // RFC 9297 §5.2. An internal error is never the peer's doing.
        let arbitrary = matches!(code, 0x101 | 0x103..=0x10a | 0x200..=0x202 | 0x33);
        self.codes.contains(&code) || self.in_step == Some(code) || self.arbitrary && arbitrary
    }
}

/// Whether the endpoint can end one direction of a stream with `code`.
pub fn ends_a_stream(code: ErrorCode) -> bool {
    let number = value(code);
    let known = [
        ErrorCode::H3_NO_ERROR,
        ErrorCode::H3_STREAM_CREATION_ERROR,
        ErrorCode::H3_FRAME_UNEXPECTED,
        ErrorCode::H3_FRAME_ERROR,
        ErrorCode::H3_EXCESSIVE_LOAD,
        ErrorCode::H3_ID_ERROR,
        ErrorCode::H3_REQUEST_REJECTED,
        ErrorCode::H3_REQUEST_CANCELLED,
        ErrorCode::H3_REQUEST_INCOMPLETE,
        ErrorCode::H3_MESSAGE_ERROR,
        ErrorCode::H3_CONNECT_ERROR,
        GIVEN_UP,
    ];
    known.contains(&code)
        || matches!(
            number,
            H3_DATAGRAM_ERROR | WT_BUFFERED_STREAM_REJECTED | WT_SESSION_GONE
        )
        || WT_APPLICATION.contains(&number)
}
