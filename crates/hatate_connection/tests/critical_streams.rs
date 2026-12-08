//! The control stream and the QPACK streams of the peer are critical, and
//! each is opened once (RFC 9114 §6.2.1, RFC 9204 §4.2).
mod common;

use common::{CONTROL_WITH_SETTINGS, played};
use hatate_connection::quic::SendStream;
use hatate_wire::{Role, error_code::ErrorCode};

#[test]
fn a_control_stream_that_does_not_start_with_settings_is_h3_missing_settings() {
    let mut played = played(Role::Client);
    // GOAWAY 8 as the first frame.
    let _control = played.peer_stream(&[0x00, 0x07, 0x01, 0x08]);
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(ErrorCode::H3_MISSING_SETTINGS));
}

#[test]
fn the_end_of_the_control_stream_is_h3_closed_critical_stream() {
    let mut played = played(Role::Client);
    let control = played.peer_stream(&CONTROL_WITH_SETTINGS);
    played.settle();
    assert_eq!(played.closed_with(), None);
    control.finish();
    assert!(played.settle());
    assert_eq!(
        played.closed_with(),
        Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM)
    );
}

#[test]
fn the_end_of_a_qpack_stream_is_h3_closed_critical_stream() {
    for stream_type in [0x02, 0x03] {
        let mut played = played(Role::Client);
        let _control = played.peer_stream(&CONTROL_WITH_SETTINGS);
        let qpack = played.peer_stream(&[stream_type]);
        played.settle();
        assert_eq!(played.closed_with(), None);
        qpack.finish();
        assert!(played.settle());
        assert_eq!(
            played.closed_with(),
            Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM)
        );
    }
}

#[test]
fn a_second_stream_of_a_kind_that_is_opened_once_is_h3_stream_creation_error() {
    // The control stream, the QPACK encoder stream, the QPACK decoder stream.
    let streams: [&[u8]; 3] = [&CONTROL_WITH_SETTINGS, &[0x02], &[0x03]];
    for stream in streams {
        let mut played = played(Role::Client);
        let _first = played.peer_stream(stream);
        played.settle();
        assert_eq!(played.closed_with(), None);
        let _second = played.peer_stream(stream);
        assert!(played.settle());
        assert_eq!(
            played.closed_with(),
            Some(ErrorCode::H3_STREAM_CREATION_ERROR)
        );
    }
}

#[test]
fn the_streams_of_one_each_do_not_close_the_connection() {
    let mut played = played(Role::Server);
    let _control = played.peer_stream(&CONTROL_WITH_SETTINGS);
    let _encoder = played.peer_stream(&[0x02]);
    let _decoder = played.peer_stream(&[0x03]);
    assert!(!played.settle());
    assert_eq!(played.closed_with(), None);
}

/// The peer's control stream, and its QPACK encoder and decoder streams,
/// each with the bytes that start it; one of them is `index`.
fn critical_streams(
    played: &common::Played,
) -> [hatate_connection::test_support::MemorySendStream; 3] {
    [
        played.peer_stream(&CONTROL_WITH_SETTINGS),
        played.peer_stream(&[0x02]),
        played.peer_stream(&[0x03]),
    ]
}

#[test]
fn a_critical_stream_the_peer_resets_is_h3_closed_critical_stream() {
    for index in 0..3 {
        let mut played = played(Role::Client);
        let mut streams = critical_streams(&played);
        played.settle();
        assert_eq!(played.closed_with(), None);
        // The code of the peer's reset is not the one the connection closes
        // with, whatever it is.
        streams[index].reset(ErrorCode::H3_NO_ERROR);
        assert!(played.settle());
        assert_eq!(
            played.closed_with(),
            Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM),
            "stream {index}"
        );
    }
}

#[test]
fn a_critical_stream_the_transport_fails_is_h3_closed_critical_stream_whatever_its_code() {
    for index in 0..3 {
        let mut played = played(Role::Server);
        let streams = critical_streams(&played);
        played.settle();
        streams[index].fail_transport(ErrorCode::H3_INTERNAL_ERROR);
        assert!(played.settle());
        assert_eq!(
            played.closed_with(),
            Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM),
            "stream {index}"
        );
    }
}

#[test]
fn a_control_stream_that_fails_before_its_first_frame_is_h3_closed_critical_stream() {
    // The type, and nothing of the first frame yet.
    let mut played = played(Role::Client);
    let mut control = played.peer_stream(&[0x00]);
    played.settle();
    assert_eq!(played.closed_with(), None);
    control.reset(ErrorCode::H3_NO_ERROR);
    assert!(played.settle());
    assert_eq!(
        played.closed_with(),
        Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM)
    );

    let mut played = common::played(Role::Client);
    let control = played.peer_stream(&[0x00]);
    played.settle();
    control.fail_transport(ErrorCode::H3_INTERNAL_ERROR);
    assert!(played.settle());
    assert_eq!(
        played.closed_with(),
        Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM)
    );
}
