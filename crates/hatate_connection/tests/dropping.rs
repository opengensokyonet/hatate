//! What the ends of a request stream tell the peer when they are dropped,
//! stopped or reset, before the message is whole (RFC 9114 §4.1.1, RFC 9000
//! §3.5).
mod common;

use nitori_codec::EncodeInto as _;
use std::num::NonZeroUsize;

use bytes::Buf as _;
use common::{
    Played, accept, open, played, read_head, request_headers, response_headers, run, write_data,
};
use hatate_connection::{
    Headers, HeadersFrame, RequestStreamFrame, test_support::MemoryBidirectionalStream,
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::method::Method;
use nitori_io::ReadChunkExt as _;

/// A HEADERS frame with ":method GET, :scheme https, :authority x, :path /".
fn get_request_bytes() -> Vec<u8> {
    // :method GET (17), :scheme https (23), :path / (1), :authority literal
    // with the name index 0 and the value "x".
    let payload = [0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'x'];
    let mut frame = vec![0x01, u8::try_from(payload.len()).unwrap()];
    frame.extend(payload);
    frame
}

/// The HEADERS frame of a response with the static status of the index
/// `index_byte`: 200 is 0xd9.
fn status_frame(index_byte: u8) -> Vec<u8> {
    vec![0x01, 0x03, 0x00, 0x00, index_byte]
}

/// A server whose peer sent a GET.
fn server_with_a_request() -> (Played, MemoryBidirectionalStream) {
    let played = played(Role::Server);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&get_request_bytes());
    (played, raw)
}

#[test]
fn a_server_that_drops_both_ends_of_a_request_stops_the_client_and_resets_the_response() {
    let (mut played, raw) = server_with_a_request();
    let handle = played.driver.handle();
    let mut dropped = false;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let (reader, writer) = accept(&handle).await;
            // The response is not whole: it is reset. The request is dropped
            // unread: the client is stopped without an error, whatever came
            // of the response.
            drop(writer);
            dropped = true;
            drop(reader);
        })],
    );
    assert!(dropped);
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_NO_ERROR));
}

#[test]
fn a_server_that_rejects_the_request_resets_the_stream_with_h3_request_rejected() {
    let (mut played, raw) = server_with_a_request();
    let handle = played.driver.handle();
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            // There is no method that rejects: both ends are given the code.
            let (mut reader, writer) = accept(&handle).await;
            reader.stop_sending(ErrorCode::H3_REQUEST_REJECTED);
            writer.reset(ErrorCode::H3_REQUEST_REJECTED);
        })],
    );
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_REJECTED)
    );
    // The client is told to stop sending with the same code.
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
}

#[test]
fn a_request_reader_dropped_after_the_response_was_finished_stops_the_client_with_h3_no_error() {
    let (mut played, raw) = server_with_a_request();
    let handle = played.driver.handle();
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let (reader, mut writer) = accept(&handle).await;
            HeadersFrame(&response_headers(200, &[("content-length", "0")]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            writer.finish().unwrap();
            drop(reader);
        })],
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_NO_ERROR));
    assert_eq!(raw.receive.reset_code(), None);
}

#[test]
fn a_request_reader_dropped_before_the_response_was_finished_stops_the_client_with_h3_no_error() {
    let (mut played, raw) = server_with_a_request();
    let handle = played.driver.handle();
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let (mut reader, mut writer) = accept(&handle).await;
            read_head(&mut reader).await;
            HeadersFrame(&response_headers(200, &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            write_data(&mut writer, b"part").await;
            // The reader says nothing of the response: the client is
            // stopped as when the request was answered, and the response is
            // reset when its writer is dropped, not before.
            drop(reader);
            assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_NO_ERROR));
            assert_eq!(raw.receive.reset_code(), None);
            drop(writer);
        })],
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_NO_ERROR));
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
}

#[test]
fn a_response_writer_dropped_before_it_finished_resets_the_stream() {
    let (mut played, raw) = server_with_a_request();
    let handle = played.driver.handle();
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let (_reader, mut writer) = accept(&handle).await;
            HeadersFrame(&response_headers(200, &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            write_data(&mut writer, b"par").await;
            drop(writer);
        })],
    );
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    // What was sent before is on the stream: HEADERS, and DATA of 3 octets.
    let sent = raw.receive.read_available();
    assert!(sent.ends_with(&[0x00, 0x03, b'p', b'a', b'r']), "{sent:?}");
}

#[test]
fn a_client_that_drops_the_reader_or_the_writer_ends_both_ways() {
    let mut played = played(Role::Client);
    let handle = played.driver.handle();
    let mut kept = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let (reader, mut writer) = open(&handle).await;
            HeadersFrame(&request_headers(Method::POST, "/", &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            kept = Some((reader, writer));
        })],
    );
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    let (reader, writer) = kept.take().unwrap();
    // The reader is dropped before it read anything: the server is stopped
    // with H3_REQUEST_CANCELLED.
    drop(reader);
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    // The request is dropped before it finished: the stream is reset.
    drop(writer);
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
}

#[test]
fn a_response_reader_dropped_before_the_end_stops_the_server_with_h3_request_cancelled() {
    let mut played = played(Role::Client);
    let handle = played.driver.handle();
    let mut kept = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let (reader, mut writer) = open(&handle).await;
            HeadersFrame(&request_headers(Method::GET, "/", &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            kept = Some((reader, writer));
        })],
    );
    let (mut reader, _writer) = kept.take().unwrap();
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    // 200, and a DATA frame of 5 octets of which 2 arrive.
    raw.send.write(&status_frame(0xd9));
    raw.send.write(&[0x00, 0x05, b'h', b'e']);
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            read_head(&mut reader).await;
            let Some(RequestStreamFrame::Data(mut payload)) =
                reader.next_frame::<Headers>().await.unwrap()
            else {
                panic!("a DATA frame");
            };
            let chunk = payload
                .read_chunk(NonZeroUsize::new(8).unwrap())
                .await
                .unwrap();
            assert_eq!(chunk.unwrap().chunk.remaining(), 2);
        })],
    );
    assert_eq!(raw.send.stopped(), None);
    drop(reader);
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}
