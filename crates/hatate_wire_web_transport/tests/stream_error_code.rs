//! Application stream errors in draft-ietf-webtrans-http3-17 §4.4, Figure 4.
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{
    StreamErrorCode, WT_ALPN_ERROR, WT_BUFFERED_STREAM_REJECTED, WT_FLOW_CONTROL_ERROR,
    WT_REQUIREMENTS_NOT_MET, WT_SESSION_GONE,
};
use sakuya_var_int::VarInt;

const FIRST: u64 = 0x52e4_a40f_a8db;
const LAST: u64 = 0x52e5_ac98_3162;

fn http(value: u64) -> ErrorCode {
    ErrorCode::new(VarInt::new(value).unwrap())
}

fn mapping(application: u32, wire: u64) {
    let code = StreamErrorCode::new(application);
    assert_eq!(code.get(), application);
    assert_eq!(code.http_code(), http(wire));
    assert!(!http(wire).is_reserved());
    assert_eq!(StreamErrorCode::of(http(wire)), Some(code));
}

#[test]
fn the_application_range_includes_zero_and_the_largest_code() {
    mapping(0, FIRST);
    mapping(u32::MAX, LAST);
    for outside in [0, FIRST - 1, LAST + 1, VarInt::MAX.get()] {
        assert_eq!(StreamErrorCode::of(http(outside)), None);
    }
}

#[test]
fn adjacent_application_codes_skip_the_first_and_last_reserved_values() {
    // HTTP/3 reserves 0x1f * N + 0x21. These are the outermost holes
    // between the two endpoints specified by the draft.
    for (hole, left) in [(0x52e4_a40f_a8f9, 29), (0x52e5_ac98_3152, u32::MAX - 16)] {
        assert!(http(hole).is_reserved());
        assert_eq!(StreamErrorCode::of(http(hole)), None);
        mapping(left, hole - 1);
        mapping(left + 1, hole + 1);
    }
}

#[test]
fn protocol_errors_carry_no_application_code() {
    for error in [
        ErrorCode::H3_NO_ERROR,
        ErrorCode::H3_FRAME_UNEXPECTED,
        ErrorCode::H3_ID_ERROR,
        WT_ALPN_ERROR,
        WT_REQUIREMENTS_NOT_MET,
        WT_BUFFERED_STREAM_REJECTED,
        WT_SESSION_GONE,
        WT_FLOW_CONTROL_ERROR,
    ] {
        assert_eq!(StreamErrorCode::of(error), None);
    }
}
