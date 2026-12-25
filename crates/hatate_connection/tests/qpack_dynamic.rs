//! The decoder of the connection with a dynamic table: the peer's encoder
//! fills it through the encoder stream, the field sections of requests,
//! responses and trailers refer to it, and the decoder tells the encoder what
//! it received on the decoder stream (RFC 9204 §2.2, §3.2, §4.3, §4.4).
//!
//! The peer is played by the test with the bytes of the instructions and of
//! the field sections, by hand, as RFC 9204 Appendix B shows them. The field
//! section of a head is read when the application reads the frame, not when
//! it accepts the stream.
mod common;

use nitori_codec::EncodeInto as _;
use std::{
    pin::pin,
    task::{Context, Poll},
};

use common::{
    Played, ReadError, Seen, counting, field, marked, played, poll_once,
    qpack::{
        CAPACITY_220, Peer, Reading, accepted, authority_and_path, blocked_request, decoder_stream,
        dynamic_get, failure_chain, headers_frame, insert_with_literal_name, opened_request,
        read_step, reading, static_get, step, trailer_entry, with_trailer_entry,
    },
    read_frame, request_of, status_of, woken,
};
use hatate_connection::{
    Client, Headers, HeadersFrame, PseudoHeaders, ReadRequestStreamError, RequestPseudoHeaders,
    Server,
    error::{ConnectionEnd, ConnectionError},
    test_support::MemoryBidirectionalStream,
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::{
    field::{FieldIndexing, FieldLine as HttpFieldLine, FieldName, FieldSection, FieldValue},
    method::Method,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_driver::nitori_hetero::sum::Sum3;
use sakuya_var_int::VarInt;

const DECOMPRESSION_FAILED: ErrorCode = ErrorCode::new(VarInt::from_u32(0x0200));

/// The authority and the path of the request that the headers make.
fn path_of(headers: hatate_connection::Headers) -> (Vec<u8>, Vec<u8>) {
    let head = request_of(headers);
    let Sum3::V0(uri) = head.target() else {
        panic!("a request with a URI");
    };
    (
        uri.authority
            .expect("an authority")
            .value
            .to_bytes()
            .to_vec(),
        uri.path_and_query.value.as_bytes().to_vec(),
    )
}

/// The headers that a read gave.
fn headers_of(read: Poll<Result<Seen, ReadError>>) -> hatate_connection::Headers {
    match read {
        Poll::Ready(Ok(Seen::Headers(headers))) => headers,
        other => panic!("expected a HEADERS frame, got {other:?}"),
    }
}

// What the decoder tells the encoder.

#[test]
fn a_section_that_refers_to_the_inserted_entries_is_read_and_acknowledged() {
    let mut played = played(Role::Server);
    let peer = Peer::open(&played);
    peer.send(&authority_and_path());
    played.settle();
    let decoder = decoder_stream(&mut played);
    // The type, and the Insert Count Increment of the two entries.
    assert_eq!(decoder.read_available(), [0x03, 0x02]);

    let raw = played.peer.open_bidirectional();
    raw.send.write(&dynamic_get());
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    // Nothing is acknowledged before the head is read.
    assert_eq!(decoder.read_available(), [] as [u8; 0]);
    let head = headers_of(read_step(&mut played, &mut reader));
    assert_eq!(
        path_of(head),
        (b"www.example.com".to_vec(), b"/sample/path".to_vec())
    );
    played.settle();
    // The Section Acknowledgment of stream 0, and no increment: the entries
    // were told of.
    assert_eq!(decoder.read_available(), [0x80]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn insertions_are_told_by_insert_count_increments() {
    let mut played = played(Role::Server);
    let peer = Peer::open(&played);
    let decoder = decoder_stream(&mut played);
    peer.send(&authority_and_path());
    played.settle();
    assert_eq!(decoder.read_available(), [0x03, 0x02]);
    // A duplicate of the entry 1 (relative index 0): the third insertion.
    peer.send(&[0x00]);
    played.settle();
    assert_eq!(decoder.read_available(), [0x01]);
    peer.send(&[0x00, 0x00]);
    played.settle();
    assert_eq!(decoder.read_available(), [0x02]);
    assert_eq!(played.closed_with(), None);
}

// A section that waits for the insertions it requires.

#[test]
fn the_head_of_a_request_waits_for_the_entries_it_refers_to() {
    let mut played = played(Role::Server);
    let peer = Peer::open(&played);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&dynamic_get());
    // The stream is given: it is the head that is blocked.
    let (reader, _writer) = accepted(&mut played).expect("the stream is given");
    let mut waiting = reading(reader);
    assert!(step(&mut played, &mut waiting).is_pending(), "blocked");
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03]);

    peer.send(&authority_and_path());
    let Poll::Ready((Ok(Seen::Headers(head)), _reader)) = step(&mut played, &mut waiting) else {
        panic!("the entries came");
    };
    assert_eq!(
        path_of(head),
        (b"www.example.com".to_vec(), b"/sample/path".to_vec())
    );
    played.settle();
    let written = decoder.read_available();
    assert_eq!(
        written.last(),
        Some(&0x80),
        "acknowledged last: {written:?}"
    );
    // The entries are told of once, by an increment or by the
    // acknowledgment.
    assert!(
        written == [0x80] || written == [0x02, 0x80],
        "told once: {written:?}"
    );
    assert_eq!(played.closed_with(), None);
}

#[test]
fn the_head_of_a_response_waits_for_the_entries_it_refers_to() {
    let mut played = played(Role::Client);
    let peer = Peer::open(&played);
    let (reader, _writer, raw) = opened_request(&mut played);
    // `:status` 200 and `x-t: v` of the entry 0, which has not come.
    raw.send.write(&with_trailer_entry(&[0xd9]));
    let mut waiting = reading(reader);
    assert!(step(&mut played, &mut waiting).is_pending());

    peer.send(&trailer_entry());
    let Poll::Ready((Ok(Seen::Headers(head)), _reader)) = step(&mut played, &mut waiting) else {
        panic!("the entry came, and the response is read");
    };
    assert_eq!(field(&head.fields, "x-t"), Some(b"v".to_vec()));
    assert_eq!(status_of(head), 200);
    played.settle();
    let decoder = decoder_stream(&mut played);
    // The type; the insertion is told by an Increment, which the insertion
    // woke the call that writes for, and the head acknowledged then.
    assert_eq!(decoder.read_available(), [0x03, 0x01, 0x80]);
}

#[test]
fn each_head_of_a_response_is_acknowledged_by_itself() {
    let mut played = played(Role::Client);
    let peer = Peer::open(&played);
    let (mut reader, _writer, raw) = opened_request(&mut played);
    peer.send(&trailer_entry());
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x01]);
    // `:status` 103 and `x-t: v`, and then `:status` 200 and `x-t: v`.
    let mut bytes = with_trailer_entry(&[0xd8]);
    bytes.extend(with_trailer_entry(&[0xd9]));
    raw.send.write(&bytes);
    let interim = headers_of(read_step(&mut played, &mut reader));
    assert_eq!(status_of(interim), 103);
    let response = headers_of(read_step(&mut played, &mut reader));
    assert_eq!(status_of(response), 200);
    played.settle();
    assert_eq!(decoder.read_available(), [0x80, 0x80]);
}

#[test]
fn trailers_wait_for_the_entries_they_refer_to() {
    let mut played = played(Role::Server);
    let peer = Peer::open(&played);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    raw.send.write(&with_trailer_entry(&[]));
    raw.send.end();
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    headers_of(read_step(&mut played, &mut reader));
    let mut waiting = reading(reader);
    assert!(step(&mut played, &mut waiting).is_pending(), "blocked");

    peer.send(&trailer_entry());
    let Poll::Ready((Ok(Seen::Headers(trailers)), _reader)) = step(&mut played, &mut waiting)
    else {
        panic!("the entry came");
    };
    assert_eq!(trailers.pseudo, hatate_connection::PseudoHeaders::Trailers);
    assert_eq!(field(&trailers.fields, "x-t"), Some(b"v".to_vec()));
    played.settle();
    let decoder = decoder_stream(&mut played);
    let written = decoder.read_available();
    assert_eq!(written.last(), Some(&0x80), "stream 0: {written:?}");
    assert_eq!(played.closed_with(), None);
}

// A section that QPACK read is acknowledged, whatever its message is
// (RFC 9204 §2.2.2.1): the stream is stopped afterwards, and the
// cancellation follows.

#[test]
fn the_head_of_a_malformed_request_is_acknowledged_before_the_stream_is_cancelled() {
    let mut played = played(Role::Server);
    let peer = Peer::open(&played);
    let decoder = decoder_stream(&mut played);
    peer.send(&trailer_entry());
    played.settle();
    assert_eq!(decoder.read_available(), [0x03, 0x01]);
    let raw = played.peer.open_bidirectional();
    // `:method` GET and `x-t: v` of the entry 0: no `:scheme`, no `:path`.
    raw.send.write(&headers_frame(&[0x02, 0x00, 0xd1, 0x80]));
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    let Poll::Ready(Err(error)) = read_step(&mut played, &mut reader) else {
        panic!("the request is malformed");
    };
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    played.settle();
    // The Section Acknowledgment of stream 0, then its Stream Cancellation.
    assert_eq!(decoder.read_available(), [0x80, 0x40]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn the_head_of_a_malformed_response_is_acknowledged_before_the_stream_is_cancelled() {
    let mut played = played(Role::Client);
    let peer = Peer::open(&played);
    let decoder = decoder_stream(&mut played);
    peer.send(&trailer_entry());
    played.settle();
    assert_eq!(decoder.read_available(), [0x03, 0x01]);
    let (mut reader, _writer, raw) = opened_request(&mut played);
    // `x-t: v` of the entry 0, and no `:status`.
    raw.send.write(&with_trailer_entry(&[]));
    let Poll::Ready(Err(error)) = read_step(&mut played, &mut reader) else {
        panic!("the response is malformed");
    };
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
    played.settle();
    assert_eq!(decoder.read_available(), [0x80, 0x40]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn malformed_trailers_are_acknowledged_before_the_stream_is_cancelled() {
    let mut played = played(Role::Server);
    let peer = Peer::open(&played);
    let decoder = decoder_stream(&mut played);
    peer.send(&trailer_entry());
    played.settle();
    assert_eq!(decoder.read_available(), [0x03, 0x01]);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    // `:status` 200, a pseudo-header field in trailers, and `x-t: v`.
    raw.send.write(&with_trailer_entry(&[0xd9]));
    raw.send.end();
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    headers_of(read_step(&mut played, &mut reader));
    let Poll::Ready(Err(error)) = read_step(&mut played, &mut reader) else {
        panic!("the trailers are malformed");
    };
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
    played.settle();
    // The reader is held still: the acknowledgment and the cancellation are
    // written when it gives up the stream, not when it is dropped.
    assert_eq!(decoder.read_available(), [0x80, 0x40]);
    assert_eq!(played.closed_with(), None);
}

// The streams that may be blocked: a stream is blocked while a read waits in
// its field section for the entries, so the application's reads are what
// count.

/// `count` requests whose heads wait for an entry that does not come: the
/// reads of them, pending, and the streams of the peer.
fn blocked_requests(
    played: &mut Played,
    count: usize,
) -> Vec<(
    Reading<Server>,
    MemoryBidirectionalStream,
    common::Writer<Server>,
)> {
    (0..count)
        .map(|_| {
            let raw = played.peer.open_bidirectional();
            raw.send.write(&blocked_request());
            let (reader, writer) = accepted(played).expect("the stream is given");
            (reading(reader), raw, writer)
        })
        .collect()
}

#[test]
fn the_seventeenth_blocked_stream_fails_the_connection() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let mut waiting = blocked_requests(&mut played, 16);
    for (read, _, _) in &mut waiting {
        assert!(poll_once(read).is_pending());
    }
    played.settle();
    assert_eq!(played.closed_with(), None, "16 may be blocked");
    let mut more = blocked_requests(&mut played, 1);
    let Poll::Ready((Err(error), _reader)) = poll_once(&mut more[0].0) else {
        panic!("the seventeenth fails the connection");
    };
    assert!(
        matches!(error, ReadRequestStreamError::TooManyBlockedStreams),
        "{error:?}"
    );
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(DECOMPRESSION_FAILED));
    assert_eq!(
        played.end,
        Some(ConnectionEnd::Failed {
            error: ConnectionError::TooManyBlockedStreams { maximum: 16 }
        })
    );
}

/// `count` requests of a client, whose responses wait for an entry that does
/// not come, each in a read that is not yet polled.
fn blocked_responses(
    played: &mut Played,
    count: usize,
) -> Vec<(Reading<Client>, MemoryBidirectionalStream)> {
    (0..count)
        .map(|_| {
            let (reader, writer, raw) = opened_request(played);
            raw.send.write(&with_trailer_entry(&[0xd9]));
            // The writer is kept with the read, which owns the reader.
            let mut read = reading(reader);
            read = Box::pin(async move {
                let _writer = writer;
                read.await
            });
            (read, raw)
        })
        .collect()
}

#[test]
fn a_response_that_waits_is_a_blocked_stream_of_the_client() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let mut waiting = blocked_responses(&mut played, 16);
    for (read, _) in &mut waiting {
        assert!(poll_once(read).is_pending());
    }
    played.settle();
    assert_eq!(played.closed_with(), None, "16 may be blocked");
    let mut waiting_more = blocked_responses(&mut played, 1);
    let (read, _) = &mut waiting_more[0];
    let Poll::Ready((Err(error), _reader)) = poll_once(read) else {
        panic!("the seventeenth fails the connection");
    };
    assert!(
        matches!(error, ReadRequestStreamError::TooManyBlockedStreams),
        "{error:?}"
    );
    played.settle();
    assert_eq!(played.closed_with(), Some(DECOMPRESSION_FAILED));
}

#[test]
fn a_blocked_stream_that_is_given_up_makes_room_for_another() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let decoder = {
        played.settle();
        decoder_stream(&mut played)
    };
    let mut waiting = blocked_responses(&mut played, 16);
    for (read, _) in &mut waiting {
        assert!(poll_once(read).is_pending());
    }
    played.settle();
    assert_eq!(decoder.read_available(), [0x03]);
    // The first read is dropped, as its request is not wanted any more: the
    // encoder is told, and the slot is free.
    drop(waiting.remove(0));
    played.settle();
    assert_eq!(decoder.read_available(), [0x40], "cancels stream 0");
    let mut more = blocked_responses(&mut played, 1);
    assert!(
        poll_once(&mut more[0].0).is_pending(),
        "blocked, not failed"
    );
    played.settle();
    assert_eq!(played.closed_with(), None);
}

// What the decoder cannot read.

#[test]
fn a_reference_to_an_entry_that_was_evicted_fails_the_connection() {
    let mut played = played(Role::Server);
    let peer = Peer::open(&played);
    // A capacity of 80 holds two of the entries of 36 octets: the third
    // insertion evicts the first.
    let mut instructions = vec![0x3f, 0x31];
    for name in [b"a", b"c", b"e"] {
        instructions.extend(insert_with_literal_name(name, b"v"));
    }
    peer.send(&instructions);
    let raw = played.peer.open_bidirectional();
    // The Required Insert Count 3, the Base 3, and the relative index 2: the
    // entry 0.
    raw.send
        .write(&headers_frame(&[0x04, 0x00, 0xd1, 0xd7, 0xc1, 0x82]));
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    let Poll::Ready(Err(error)) = read_step(&mut played, &mut reader) else {
        panic!("the section cannot be read");
    };
    assert!(
        matches!(error, ReadRequestStreamError::Decompression { .. }),
        "{error:?}"
    );
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(DECOMPRESSION_FAILED));
    // The source chain says which rule: a reference to an entry that may not
    // be used, and which one.
    let chain = failure_chain(&played);
    assert_eq!(chain.len(), 4, "{chain:?}");
    assert_eq!(chain[1], "QPACK cannot read the field section");
    assert_eq!(
        chain[2],
        "a field line refers to a dynamic table entry it may not use"
    );
    assert_eq!(chain[3], "dynamic table entry 0 has been evicted");
}

#[test]
fn a_reference_at_or_above_the_required_insert_count_fails_the_connection() {
    let mut played = played(Role::Server);
    let peer = Peer::open(&played);
    peer.send(&authority_and_path());
    let raw = played.peer.open_bidirectional();
    // The Required Insert Count 1, the Base 2 (the delta 1, positive), and the
    // relative index 0: the entry 1, which the section does not require.
    raw.send
        .write(&headers_frame(&[0x02, 0x01, 0xd1, 0xd7, 0xc1, 0x80]));
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    let Poll::Ready(Err(error)) = read_step(&mut played, &mut reader) else {
        panic!("the section cannot be read");
    };
    assert!(
        matches!(error, ReadRequestStreamError::Decompression { .. }),
        "{error:?}"
    );
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(DECOMPRESSION_FAILED));
}

#[test]
fn an_encoded_insert_count_the_table_cannot_have_fails_the_connection() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let raw = played.peer.open_bidirectional();
    // 257 is above the 256 that a table of 128 entries encodes.
    raw.send
        .write(&headers_frame(&[0xff, 0x02, 0x00, 0xd1, 0xd7, 0xc1]));
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    let Poll::Ready(Err(error)) = read_step(&mut played, &mut reader) else {
        panic!("the section cannot be read");
    };
    assert!(
        matches!(error, ReadRequestStreamError::Decompression { .. }),
        "{error:?}"
    );
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(DECOMPRESSION_FAILED));
    let chain = failure_chain(&played);
    assert_eq!(chain.len(), 4, "{chain:?}");
    assert_eq!(chain[2], "the field section prefix is not valid");
    assert!(chain[3].contains("encoded insert count 257"), "{chain:?}");
}

#[test]
fn a_reference_that_is_a_name_of_a_literal_is_read_from_the_entry() {
    let mut played = played(Role::Server);
    let peer = Peer::open(&played);
    peer.send(
        &[
            CAPACITY_220.to_vec(),
            insert_with_literal_name(b"x-t", b"v"),
        ]
        .concat(),
    );
    let raw = played.peer.open_bidirectional();
    // A literal with the name of the entry 0, by the relative index 0, and the
    // value "w": the Required Insert Count 1, the Base 1.
    let mut payload = vec![0x02, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'x'];
    payload.extend([0x40, 0x01, b'w']);
    raw.send.write(&headers_frame(&payload));
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    let head = headers_of(read_step(&mut played, &mut reader));
    assert_eq!(field(&head.fields, "x-t"), Some(b"w".to_vec()));
}

// What waits is woken.

#[test]
fn a_response_that_waits_is_woken_by_the_insertions() {
    let mut played = played(Role::Client);
    let peer = Peer::open(&played);
    let (mut reader, _writer, raw) = opened_request(&mut played);
    raw.send.write(&with_trailer_entry(&[0xd9]));
    played.settle();
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut receiving = pin!(read_frame(&mut reader));
    assert!(receiving.as_mut().poll(&mut cx).is_pending());
    assert_eq!(woken(&counter), 0);
    peer.send(&trailer_entry());
    played.settle();
    assert!(woken(&counter) > 0, "the insertion wakes the reader");
    let Poll::Ready(Ok(Seen::Headers(_))) = receiving.as_mut().poll(&mut cx) else {
        panic!("the response is read");
    };
}

#[test]
fn dropping_one_woken_response_keeps_the_other_readable() {
    let mut played = played(Role::Client);
    let peer = Peer::open(&played);
    let (first_reader, _first_writer, first_raw) = opened_request(&mut played);
    let (second_reader, _second_writer, second_raw) = opened_request(&mut played);
    let head = with_trailer_entry(&[0xd9]);
    first_raw.send.write(&head);
    second_raw.send.write(&head);
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03]);

    let (first_counter, first_waker) = counting();
    let (second_counter, second_waker) = counting();
    let mut first = reading(first_reader);
    let mut second = reading(second_reader);
    let mut first_cx = Context::from_waker(&first_waker);
    let mut second_cx = Context::from_waker(&second_waker);
    assert!(first.as_mut().poll(&mut first_cx).is_pending());
    assert!(second.as_mut().poll(&mut second_cx).is_pending());
    assert_eq!(woken(&first_counter), 0);
    assert_eq!(woken(&second_counter), 0);

    peer.send(&trailer_entry());
    played.settle();
    assert!(woken(&first_counter) > 0, "the insertion wakes stream 0");
    assert!(woken(&second_counter) > 0, "the insertion wakes stream 4");
    // The read owns its reader. Abandon it after the wake and before it can
    // read or acknowledge the field section.
    drop(first);
    assert_eq!(
        first_raw.send.stopped(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    assert_eq!(second_raw.send.stopped(), None);
    let Poll::Ready((Ok(Seen::Headers(head)), _second_reader)) =
        second.as_mut().poll(&mut second_cx)
    else {
        panic!("the response on stream 4 is read");
    };
    assert_eq!(field(&head.fields, "x-t"), Some(b"v".to_vec()));
    assert_eq!(status_of(head), 200);

    played.settle();
    let written = decoder.read_available();
    // Cancel stream 0 and acknowledge only stream 4. If the decoder tells
    // the encoder of the insertion separately, it does so before the ack.
    assert!(
        matches!(
            written.as_slice(),
            [0x40, 0x84] | [0x01, 0x40, 0x84] | [0x40, 0x01, 0x84]
        ),
        "expected cancellation of stream 0 and acknowledgment of stream 4: {written:?}"
    );
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_response_that_waits_is_woken_by_the_end_of_the_connection() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let (mut reader, _writer, raw) = opened_request(&mut played);
    raw.send.write(&with_trailer_entry(&[0xd9]));
    played.settle();
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut receiving = pin!(read_frame(&mut reader));
    assert!(receiving.as_mut().poll(&mut cx).is_pending());
    played.driver.close(ErrorCode::H3_NO_ERROR).unwrap();
    played.settle();
    assert!(woken(&counter) > 0, "the end wakes the reader");
    let Poll::Ready(Err(ReadRequestStreamError::ConnectionEnded { source })) =
        receiving.as_mut().poll(&mut cx)
    else {
        panic!("the connection ended");
    };
    assert!(matches!(source.end, ConnectionEnd::Closed { .. }));
}

#[test]
fn trailers_that_wait_are_woken_by_the_end_of_the_connection() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    raw.send.write(&with_trailer_entry(&[]));
    let (mut reader, _writer) = accepted(&mut played).expect("the stream is given");
    headers_of(read_step(&mut played, &mut reader));
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut reading_trailers = pin!(read_frame(&mut reader));
    assert!(reading_trailers.as_mut().poll(&mut cx).is_pending());
    played.driver.close(ErrorCode::H3_NO_ERROR).unwrap();
    played.settle();
    assert!(woken(&counter) > 0);
    assert!(matches!(
        reading_trailers.as_mut().poll(&mut cx),
        Poll::Ready(Err(ReadRequestStreamError::ConnectionEnded { .. }))
    ));
}

#[test]
fn two_connections_exchange_dynamic_table_entries_and_preserve_never_index() {
    let mut pair = common::pair();
    let client = pair.client.handle();
    let server = pair.server.handle();

    let mut received: Vec<Headers> = Vec::new();
    let make_req = |never_val: &'static str| {
        let mut fields = FieldSection::new();
        fields.append(HttpFieldLine {
            name: FieldName::from_static("user-agent").unwrap(),
            value: FieldValue::from_static("hatate-test/1.0").unwrap(),
            indexing: FieldIndexing::Allow,
        });
        fields.append(HttpFieldLine {
            name: FieldName::from_static("x-never-header").unwrap(),
            value: FieldValue::from_static(never_val).unwrap(),
            indexing: FieldIndexing::Never,
        });
        Headers {
            pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
                method: marked(Method::GET),
                scheme: marked(Scheme::HTTPS),
                authority: Some(marked(Authority::new(b"example.com").unwrap())),
                path: marked(PathAndQuery::from_static("/").unwrap()),
            }),
            fields,
        }
    };
    let req1 = make_req("secret-1");
    let req2 = make_req("secret-2");

    pair.run(vec![
        Box::pin(async {
            for _ in 0..2 {
                let (mut reader, mut writer) = common::accept(&server).await;
                let head = common::read_head(&mut reader).await;
                received.push(head);
                assert_eq!(read_frame(&mut reader).await.unwrap(), Seen::End);
                HeadersFrame(&common::response_headers(200, &[]))
                    .encode_into(&mut writer)
                    .await
                    .unwrap();
                writer.finish().unwrap();
            }
        }),
        Box::pin(async {
            // Exchange SETTINGS and send first request (inserts `:authority` and
            // `user-agent` into client's encoder dynamic table).
            let (mut reader1, mut writer1) = common::open(&client).await;
            HeadersFrame(&req1).encode_into(&mut writer1).await.unwrap();
            writer1.finish().unwrap();
            let _ = common::read_head(&mut reader1).await;
            assert_eq!(read_frame(&mut reader1).await.unwrap(), Seen::End);

            // Yield enough turns so encoder instructions and decoder
            // InsertCountIncrement / SectionAcknowledgment round-trip.
            for _ in 0..10 {
                common::yield_now().await;
            }

            // Second request can now reference acknowledged dynamic entries.
            let (mut reader2, mut writer2) = common::open(&client).await;
            HeadersFrame(&req2).encode_into(&mut writer2).await.unwrap();
            writer2.finish().unwrap();
            let _ = common::read_head(&mut reader2).await;
            assert_eq!(read_frame(&mut reader2).await.unwrap(), Seen::End);
        }),
    ]);

    assert_eq!(received, [req1, req2]);
}
