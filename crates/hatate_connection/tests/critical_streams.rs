//! The control stream and the QPACK streams of the peer are critical, and
//! each is opened once (RFC 9114 §6.2.1, RFC 9204 §4.2).
mod common;

use common::{CONTROL_WITH_SETTINGS, played};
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
