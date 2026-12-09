//! The reading that stops, and the reset that comes: the connection tells the
//! peer's QPACK encoder that a stream is no longer read with a Stream
//! Cancellation on the decoder stream (RFC 9204 §2.2.2.2, §4.4.2).
mod common;

use std::task::Poll;

use common::{
    Seen, played,
    qpack::{Peer, accepted, decoder_stream, headers_frame, opened_request, read_step, static_get},
};
use hatate_connection::ReadRequestStreamError;
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use sakuya_var_int::VarInt;

#[test]
fn a_request_stream_the_peer_resets_inside_its_first_frame_is_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let raw = played.peer.open_bidirectional();
    // The start of a HEADERS frame, which is given to the application, and
    // then the stream fails.
    raw.send.write(&[0x01, 0x10, 0x00]);
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    raw.send.fail_transport(ErrorCode::H3_REQUEST_CANCELLED);
    let Poll::Ready(Err(error)) = read_step(&mut played, &mut reader) else {
        panic!("the stream failed");
    };
    assert!(
        matches!(error, ReadRequestStreamError::Stream { .. }),
        "{error:?}"
    );
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_request_stream_the_peer_resets_before_its_first_frame_is_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let raw = played.peer.open_bidirectional();
    // The type of a HEADERS frame, and no length: the dispatch of the stream
    // has not got the first frame, and the application is not asked.
    raw.send.write(&[0x01]);
    raw.send.fail_transport(ErrorCode::H3_REQUEST_CANCELLED);
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_stream_that_ends_before_its_first_frame_is_not_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let raw = played.peer.open_bidirectional();
    raw.send.end();
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03]);
}

#[test]
fn a_head_that_is_a_message_error_is_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let raw = played.peer.open_bidirectional();
    // `:scheme` and `:path`, and no `:method`.
    raw.send.write(&headers_frame(&[0x00, 0x00, 0xd7, 0xc1]));
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    let Poll::Ready(Err(error)) = read_step(&mut played, &mut reader) else {
        panic!("the head is malformed");
    };
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
    played.settle();
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
}

#[test]
fn a_request_stream_that_fails_while_the_reader_is_held_is_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let decoder = decoder_stream(&mut played);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    let Poll::Ready(Ok(Seen::Headers(_))) = read_step(&mut played, &mut reader) else {
        panic!("the head needs no entry");
    };
    raw.send.fail_transport(ErrorCode::H3_REQUEST_CANCELLED);
    let Poll::Ready(Err(error)) = read_step(&mut played, &mut reader) else {
        panic!("the stream failed");
    };
    assert!(
        matches!(error, ReadRequestStreamError::Stream { .. }),
        "{error:?}"
    );
    played.settle();
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
}

#[test]
fn a_request_turned_away_by_a_goaway_frame_is_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    // Two requests whose first frames wait to be accepted, and then a GOAWAY
    // frame that names the second one: its stream is no longer read.
    let first = played.peer.open_bidirectional();
    let second = played.peer.open_bidirectional();
    first.send.write(&static_get());
    second.send.write(&static_get());
    played.settle();
    played
        .driver
        .send_goaway(GoawayId::new(VarInt::from_u32(4)))
        .unwrap();
    played.settle();
    assert_eq!(second.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
    let decoder = decoder_stream(&mut played);
    // The cancellation of stream 4.
    assert_eq!(decoder.read_available(), [0x03, 0x44]);
    drop(first);
}

#[test]
fn a_request_after_the_goaway_frame_is_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    played
        .driver
        .send_goaway(GoawayId::new(VarInt::from_u32(0)))
        .unwrap();
    played.settle();
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    played.settle();
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
    let decoder = decoder_stream(&mut played);
    let written = decoder.read_available();
    assert_eq!(written, [0x03, 0x40]);
}

#[test]
fn a_request_reader_dropped_early_is_cancelled_and_one_read_to_its_end_is_not() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let decoder = decoder_stream(&mut played);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    let (mut reader, writer) = accepted(&mut played).expect("a request");
    // Nothing is written for a reader that is read to its end, and for a
    // head that refers to no entry no acknowledgment either.
    let Poll::Ready(Ok(Seen::Headers(_))) = read_step(&mut played, &mut reader) else {
        panic!("the head");
    };
    raw.send.end();
    let Poll::Ready(Ok(Seen::End)) = read_step(&mut played, &mut reader) else {
        panic!("the end");
    };
    drop((reader, writer));
    played.settle();
    assert_eq!(decoder.read_available(), [0x03]);

    // And one dropped at the start of its content is cancelled.
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    let (mut reader, _writer) = accepted(&mut played).expect("a request");
    let Poll::Ready(Ok(Seen::Headers(_))) = read_step(&mut played, &mut reader) else {
        panic!("the head");
    };
    drop(reader);
    played.settle();
    assert_eq!(decoder.read_available(), [0x44]);
    drop(raw);
}

#[test]
fn a_response_reader_dropped_before_the_end_is_cancelled() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let (mut reader, _writer, raw) = opened_request(&mut played);
    raw.send.write(&[0x01, 0x03, 0x00, 0x00, 0xd9]);
    let Poll::Ready(Ok(Seen::Headers(_))) = read_step(&mut played, &mut reader) else {
        panic!("a response");
    };
    drop(reader);
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
}

#[test]
fn a_response_stream_that_fails_is_cancelled() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let (mut reader, _writer, raw) = opened_request(&mut played);
    raw.send.fail_transport(ErrorCode::H3_REQUEST_CANCELLED);
    let Poll::Ready(Err(_)) = read_step(&mut played, &mut reader) else {
        panic!("the stream failed");
    };
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
}

#[test]
fn a_response_stream_that_ends_before_the_response_is_not_cancelled() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let (mut reader, _writer, raw) = opened_request(&mut played);
    raw.send.end();
    // The stream ends before any frame: the response is incomplete, and the
    // stream is not cancelled because of it.
    let Poll::Ready(Err(ReadRequestStreamError::Incomplete)) = read_step(&mut played, &mut reader)
    else {
        panic!("the stream ended before the response");
    };
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03]);
}
