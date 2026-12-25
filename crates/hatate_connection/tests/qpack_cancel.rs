//! The reading that stops, and the reset that comes: the connection tells the
//! peer's QPACK encoder that a stream is no longer read with a Stream
//! Cancellation on the decoder stream (RFC 9204 §2.2.2.2, §4.4.2).
mod common;

use nitori_codec::EncodeInto as _;
use std::task::Poll;

use common::{
    Seen, played,
    qpack::{Peer, accepted, decoder_stream, headers_frame, opened_request, read_step, static_get},
    read_frame, read_head, request_of, response_headers, run,
};
use hatate_connection::{
    HeadersFrame, ReadRequestStreamError,
    quic::{ResetStream, StreamIdentity},
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use iku_semantics::method::Method;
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
fn a_request_reset_before_any_bytes_does_not_block_the_next_request() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let mut first = played.peer.open_bidirectional();
    first.send.reset(ErrorCode::H3_INTERNAL_ERROR);
    let second = played.peer.open_bidirectional();
    second.send.write(&static_get());
    second.send.end();

    let (mut reader, mut writer) = accepted(&mut played).expect("the second request is given");
    assert_eq!(reader.http().id(), second.send.stream_id());
    assert!(
        accepted(&mut played).is_none(),
        "only the second request is given"
    );
    assert_eq!(
        first.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );

    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let head = request_of(read_head(&mut reader).await);
            assert_eq!(head.method(), &Method::GET);
            assert_eq!(read_frame(&mut reader).await.unwrap(), Seen::End);
            HeadersFrame(&response_headers(200, &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            writer.finish().unwrap();
        })],
    );
    assert!(second.receive.finished());

    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
    assert!(played.end.is_none());
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_stream_that_ends_before_its_first_frame_is_not_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let empty = played.peer.open_bidirectional();
    empty.send.end();
    let unknown = played.peer.open_bidirectional();
    unknown.send.write(&[0x2a, 0x01, b'a']);
    unknown.send.end();
    let wt_signal = played.peer.open_bidirectional();
    wt_signal.send.write(&[0x40, 0x41, 0x01, b'a']);
    wt_signal.send.end();
    played.settle();
    for stream in [&empty, &unknown, &wt_signal] {
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_INCOMPLETE)
        );
    }
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_stream_that_is_reset_after_an_unknown_frame_is_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let mut raw = played.peer.open_bidirectional();
    raw.send.write(&[0x2a, 0x01, b'a']);
    played.settle();
    raw.send.reset(ErrorCode::H3_INTERNAL_ERROR);
    played.settle();
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
    assert_eq!(played.closed_with(), None);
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
