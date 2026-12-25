//! Tests for skipping unknown extension frames at the start of
//! client-initiated bidirectional streams (RFC 9114 §4.1, §7.1, §9).
use alloc::vec;

use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{FrameType, RequestFrameType},
};
use nitori_driver::nitori_hetero::sum::Sum1;

use crate::error::{ConnectionEnd, ConnectionError, FrameOrderError};

use super::tests::{
    UNKNOWN_FRAME, UNKNOWN_WT_SIGNAL_FRAME, get_payload, headers_frame, id_of, played,
};

#[test]
fn a_request_whose_first_frames_are_unknown_is_queued() {
    let mut played = played(Role::Server);
    let mut with_unknown = UNKNOWN_FRAME.to_vec();
    with_unknown.extend(headers_frame(&get_payload()));
    let first = played.request(&with_unknown);

    // Reserved, unknown, and 0x41 (without WebTransport) mixed before HEADERS.
    let mut mixed = vec![0x21, 0x01, b'r'];
    mixed.extend(UNKNOWN_FRAME);
    mixed.extend(UNKNOWN_WT_SIGNAL_FRAME);
    mixed.extend(headers_frame(&get_payload()));
    let second = played.request(&mixed);

    assert!(!played.settle());
    for stream in [&first, &second] {
        let mut request = played.driver.take_request().expect("the request is queued");
        assert_eq!(request.id, id_of(stream));
        assert_eq!(
            request.frames.frame().frame_type(),
            FrameType::Known(Sum1::V0(RequestFrameType::Headers))
        );
        assert_eq!(stream.send.stopped(), None);
        assert_eq!(stream.receive.reset_code(), None);
        assert!(!played.driver.request_node_live(id_of(stream)));
    }
    assert!(played.driver.take_request().is_none());
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_request_stream_with_unknown_frames_before_data_fails_the_connection() {
    let mut played = played(Role::Server);
    let mut bytes = UNKNOWN_FRAME.to_vec();
    bytes.extend([0x00, 0x01, b'a']);
    let stream = played.request(&bytes);
    assert!(played.settle());
    assert_eq!(
        played.end,
        Some(ConnectionEnd::Failed {
            error: ConnectionError::FrameOrder {
                source: FrameOrderError::RequestWithoutHeaders
            }
        })
    );
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    assert!(played.driver.take_request().is_none());
    drop(stream);
}

#[test]
fn a_stream_that_ends_inside_an_unknown_frame_at_start_fails_the_connection() {
    for truncated in [
        &[0x2a][..],
        &[0x2a, 0x03, b'a'],
        &[0x40, 0x41],
        &[0x40, 0x41, 0x03, b'a'],
    ] {
        let mut played = played(Role::Server);
        let stream = played.request(truncated);
        stream.send.end();
        assert!(played.settle(), "truncated unknown frame {truncated:?}");
        assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_ERROR));
        drop(stream);
    }
}

#[test]
fn a_stream_with_maximum_length_unknown_frame_waits_without_allocating_then_fails_on_fin() {
    let mut played = played(Role::Server);
    let mut bytes = vec![0x2a];
    bytes.extend([0xff; 8]);
    bytes.push(b'a');
    let stream = played.request(&bytes);
    let id = id_of(&stream);
    assert!(!played.settle());
    assert!(played.driver.request_node_live(id));
    assert_eq!(played.closed_with(), None);
    stream.send.end();
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_ERROR));
}

#[test]
fn a_stream_that_is_reset_after_an_unknown_frame_cancels_the_request() {
    let mut played = played(Role::Server);
    let stream = played.request(&UNKNOWN_FRAME);
    let id = id_of(&stream);
    assert!(!played.settle());
    assert!(played.driver.request_node_live(id));
    let mut send = stream.send;
    crate::quic::ResetStream::reset(&mut send, ErrorCode::H3_INTERNAL_ERROR);
    assert!(!played.settle());
    assert_eq!(
        stream.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    assert!(!played.driver.request_node_live(id));
    assert_eq!(played.closed_with(), None);
}
