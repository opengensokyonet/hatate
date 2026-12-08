//! The decoder of the connection with a dynamic table: the peer's encoder
//! fills it through the encoder stream, the field sections of requests,
//! responses and trailers refer to it, and the decoder tells the encoder what
//! it received on the decoder stream (RFC 9204 §2.2, §3.2, §4.3, §4.4).
//!
//! The peer is played by the test with the bytes of the instructions and of
//! the field sections, by hand, as RFC 9204 Appendix B shows them.
mod common;

use std::{
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use common::{CONTROL_WITH_SETTINGS, Played, Shared, played, poll_once, request, run};
use hatate_connection::{
    BodyReadError, ReceiveResponseError, ReceivedRequest, ReceivedResponse, SentRequest,
    error::{ConnectionEnd, ConnectionError},
    test_support::{MemoryBidirectionalStream, MemoryReceiveStream, MemorySendStream},
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use iku_semantics::{field::FieldName, method::Method, target::RequestTarget};
use sakuya_var_int::VarInt;

const DECOMPRESSION_FAILED: ErrorCode = ErrorCode::new(VarInt::from_u32(0x0200));

/// Set Dynamic Table Capacity 220 (RFC 9204 Appendix B.2).
const CAPACITY_220: [u8; 3] = [0x3f, 0xbd, 0x01];

/// Insert With Name Reference to the static name of index `index`, with the
/// value `value` (shorter than 127 octets, not Huffman-coded).
fn insert_with_static_name(index: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xc0 | index, u8::try_from(value.len()).unwrap()];
    bytes.extend(value);
    bytes
}

/// Insert With Literal Name, neither name nor value Huffman-coded.
fn insert_with_literal_name(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x40 | u8::try_from(name.len()).unwrap()];
    bytes.extend(name);
    bytes.push(u8::try_from(value.len()).unwrap());
    bytes.extend(value);
    bytes
}

/// The instructions of RFC 9204 Appendix B.2: the capacity 220, `:authority:
/// www.example.com` and `:path: /sample/path`, the entries 0 and 1.
fn authority_and_path() -> Vec<u8> {
    [
        CAPACITY_220.to_vec(),
        insert_with_static_name(0, b"www.example.com"),
        insert_with_static_name(1, b"/sample/path"),
    ]
    .concat()
}

/// The capacity 220 and the entry `x-t: v`, the entry 0, which is the 36
/// octets of a field that fits in the middle of a message.
fn trailer_entry() -> Vec<u8> {
    [
        CAPACITY_220.to_vec(),
        insert_with_literal_name(b"x-t", b"v"),
    ]
    .concat()
}

/// A HEADERS frame whose payload is shorter than 64 octets.
fn headers_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x01, u8::try_from(payload.len()).unwrap()];
    frame.extend(payload);
    frame
}

/// The section of `GET https://www.example.com/sample/path` as the entries of
/// `authority_and_path` give two of its lines: the Required Insert Count 2,
/// the Base 2, and the relative indexes 1 and 0.
fn dynamic_get() -> Vec<u8> {
    headers_frame(&[0x03, 0x00, 0xd1, 0xd7, 0x81, 0x80])
}

/// The section of a request that has no reference to the dynamic table:
/// `GET https://example.com/`.
fn static_get() -> Vec<u8> {
    let mut payload = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x0b];
    payload.extend(b"example.com");
    headers_frame(&payload)
}

/// The section of a message with the line `x-t: v` of the entry 0 of
/// `trailer_entry`, after `lines`: the Required Insert Count 1, the Base 1.
fn with_trailer_entry(lines: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x02, 0x00];
    payload.extend(lines);
    payload.push(0x80);
    headers_frame(&payload)
}

/// The streams the peer has opened to a connection under test.
struct Peer {
    encoder: MemorySendStream,
    /// Kept: the control stream is read as long as the connection lasts.
    _control: MemorySendStream,
}

impl Peer {
    fn open(played: &Played) -> Self {
        let control = played.peer_stream(&CONTROL_WITH_SETTINGS);
        let encoder = played.peer_stream(&[0x02]);
        Self {
            encoder,
            _control: control,
        }
    }

    /// The instructions the peer's encoder sends.
    fn send(&self, instructions: &[u8]) {
        self.encoder.write(instructions);
    }
}

/// The decoder stream of the connection, which it wrote to as the peer
/// reads it.
fn decoder_stream(played: &mut Played) -> MemoryReceiveStream {
    played.settle();
    let _control = played.peer.accept_unidirectional().expect("control");
    let _encoder = played.peer.accept_unidirectional().expect("encoder");
    let decoder = played.peer.accept_unidirectional().expect("decoder");
    // They are read for as long as the test lasts.
    std::mem::forget((_control, _encoder));
    decoder
}

/// Polls the connection and the future until the future is ready, or for a
/// while: the connection is polled between the polls of the future.
fn step<F: Future + Unpin>(played: &mut Played, future: &mut F) -> Poll<F::Output> {
    for _ in 0..5 {
        played.settle();
        if let Poll::Ready(output) = poll_once(future) {
            return Poll::Ready(output);
        }
    }
    Poll::Pending
}

/// The messages of the error that ended the connection and of its sources,
/// outermost first.
fn failure_chain(played: &Played) -> Vec<String> {
    let Some(ConnectionEnd::Failed { error }) = &played.end else {
        panic!("the connection failed, not {:?}", played.end);
    };
    let mut chain = vec![error.to_string()];
    let mut source = std::error::Error::source(error);
    while let Some(error) = source {
        chain.push(error.to_string());
        source = error.source();
    }
    chain
}

/// The request the connection gives, if it gives one.
fn accept(played: &mut Played) -> Option<ReceivedRequest<Shared>> {
    let handle = played.driver.handle();
    let mut accepting = Box::pin(handle.accept_request());
    match step(played, &mut accepting) {
        Poll::Ready(request) => Some(request.expect("the connection is there")),
        Poll::Pending => None,
    }
}

fn path_of(request: &ReceivedRequest<Shared>) -> (Vec<u8>, Vec<u8>) {
    let RequestTarget::Uri(uri) = request.head.target() else {
        panic!("a request with a URI");
    };
    (
        uri.authority().expect("an authority").to_bytes().to_vec(),
        uri.path_and_query().as_bytes().to_vec(),
    )
}

/// A request the client sent, and the stream the peer reads it from.
fn sent_request(played: &mut Played) -> (SentRequest<Shared>, MemoryBidirectionalStream) {
    let handle = played.driver.handle();
    let mut sent = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            sent = Some(
                handle
                    .send_request(request(Method::GET, "/", &[]))
                    .await
                    .unwrap(),
            );
        })],
    );
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    (sent.unwrap(), raw)
}

fn value_of(fields: &iku_semantics::field::FieldSection, name: &'static str) -> Option<Vec<u8>> {
    fields
        .get_all(&FieldName::from_static(name).unwrap())
        .next()
        .map(|value| value.as_bytes().to_vec())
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
    let request = accept(&mut played).expect("the request is not blocked");
    assert_eq!(
        path_of(&request),
        (b"www.example.com".to_vec(), b"/sample/path".to_vec())
    );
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
    assert!(accept(&mut played).is_none(), "blocked");
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03]);

    peer.send(&authority_and_path());
    let request = accept(&mut played).expect("the entries came");
    assert_eq!(
        path_of(&request),
        (b"www.example.com".to_vec(), b"/sample/path".to_vec())
    );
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
    let (sent, raw) = sent_request(&mut played);
    // `:status` 200 and `x-t: v` of the entry 0, which has not come.
    raw.send.write(&with_trailer_entry(&[0xd9]));
    let mut receiving = Box::pin(sent.response.receive());
    assert!(step(&mut played, &mut receiving).is_pending());

    peer.send(&trailer_entry());
    let Poll::Ready(Ok(response)) = step(&mut played, &mut receiving) else {
        panic!("the entry came, and the response is read");
    };
    assert_eq!(response.head.status().get(), 200);
    assert_eq!(value_of(response.head.fields(), "x-t"), Some(b"v".to_vec()));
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
    let (sent, raw) = sent_request(&mut played);
    peer.send(&trailer_entry());
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x01]);
    // `:status` 103 and `x-t: v`, and then `:status` 200 and `x-t: v`.
    let mut bytes = with_trailer_entry(&[0xd8]);
    bytes.extend(with_trailer_entry(&[0xd9]));
    raw.send.write(&bytes);
    let mut receiving = Box::pin(sent.response.receive());
    let Poll::Ready(Ok(response)) = step(&mut played, &mut receiving) else {
        panic!("the final response");
    };
    assert_eq!(response.head.status().get(), 200);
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
    let request = accept(&mut played).expect("the head needs no entry");
    let mut body = request.body;
    let size = NonZeroUsize::new(8).unwrap();
    let mut reading = Box::pin(async move {
        let read = body.read_chunk(size).await.map(|chunk| chunk.is_some());
        (read, body)
    });
    assert!(step(&mut played, &mut reading).is_pending(), "blocked");

    peer.send(&trailer_entry());
    let Poll::Ready((read, body)) = step(&mut played, &mut reading) else {
        panic!("the entry came");
    };
    assert!(!read.expect("the trailers are read"));
    let trailers = body.trailers().expect("trailers");
    assert_eq!(value_of(trailers, "x-t"), Some(b"v".to_vec()));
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
    assert!(accept(&mut played).is_none(), "the request is turned away");
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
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
    let (sent, raw) = sent_request(&mut played);
    // `x-t: v` of the entry 0, and no `:status`.
    raw.send.write(&with_trailer_entry(&[]));
    let mut receiving = Box::pin(sent.response.receive());
    let Poll::Ready(Err(error)) = step(&mut played, &mut receiving) else {
        panic!("the response is malformed");
    };
    assert!(
        matches!(error, ReceiveResponseError::MalformedResponse { .. }),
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
    let request = accept(&mut played).expect("the head needs no entry");
    let mut body = request.body;
    let size = NonZeroUsize::new(8).unwrap();
    let mut reading = Box::pin(async move {
        let read = body.read_chunk(size).await.map(|_| ());
        (read, body)
    });
    let Poll::Ready((Err(error), _body)) = step(&mut played, &mut reading) else {
        panic!("the trailers are malformed");
    };
    assert!(
        matches!(error, BodyReadError::MalformedTrailers { .. }),
        "{error:?}"
    );
    played.settle();
    // The reader is held still: the acknowledgment and the cancellation are
    // written when it gives up the stream, not when it is dropped.
    assert_eq!(decoder.read_available(), [0x80, 0x40]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_request_body_whose_stream_fails_is_cancelled_while_the_reader_is_held() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let decoder = decoder_stream(&mut played);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    let request = accept(&mut played).expect("the head needs no entry");
    raw.send.fail_transport(ErrorCode::H3_REQUEST_CANCELLED);
    let mut body = request.body;
    let size = NonZeroUsize::new(8).unwrap();
    let mut reading = Box::pin(async move {
        let read = body.read_chunk(size).await.map(|_| ());
        (read, body)
    });
    let Poll::Ready((Err(_), _body)) = step(&mut played, &mut reading) else {
        panic!("the stream failed");
    };
    played.settle();
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
}

// The streams that may be blocked.

/// A head of a request that waits for the entry 0, which does not come.
fn blocked_request() -> Vec<u8> {
    headers_frame(&[0x02, 0x00, 0xd1, 0xd7, 0xc1, 0x80])
}

#[test]
fn the_seventeenth_blocked_stream_fails_the_connection() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let streams: Vec<_> = (0..16)
        .map(|_| {
            let raw = played.peer.open_bidirectional();
            raw.send.write(&blocked_request());
            raw
        })
        .collect();
    assert!(!played.settle());
    assert_eq!(played.closed_with(), None, "16 may be blocked");
    let seventeenth = played.peer.open_bidirectional();
    seventeenth.send.write(&blocked_request());
    assert!(played.settle());
    assert_eq!(played.closed_with(), Some(DECOMPRESSION_FAILED));
    assert_eq!(
        played.end,
        Some(ConnectionEnd::Failed {
            error: ConnectionError::TooManyBlockedStreams { maximum: 16 }
        })
    );
    drop(streams);
}

/// A response that is received.
type Receiving =
    Pin<Box<dyn Future<Output = Result<ReceivedResponse<Shared>, ReceiveResponseError>>>>;

/// `count` requests of a client, whose responses wait for an entry that does
/// not come, each in a `receive` that is not yet polled.
fn blocked_responses(
    played: &mut Played,
    count: usize,
) -> Vec<(Receiving, MemoryBidirectionalStream)> {
    (0..count)
        .map(|_| {
            let (sent, raw) = sent_request(played);
            raw.send.write(&with_trailer_entry(&[0xd9]));
            let SentRequest { body, response, .. } = sent;
            // The writer is kept with the receive, which owns it.
            let receiving: Receiving = Box::pin(async move {
                let _body = body;
                response.receive().await
            });
            (receiving, raw)
        })
        .collect()
}

#[test]
fn a_response_that_waits_is_a_blocked_stream_of_the_client() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let mut waiting = blocked_responses(&mut played, 16);
    for (receiving, _) in &mut waiting {
        assert!(poll_once(receiving).is_pending());
    }
    played.settle();
    assert_eq!(played.closed_with(), None, "16 may be blocked");
    let mut waiting_more = blocked_responses(&mut played, 1);
    let (receiving, _) = &mut waiting_more[0];
    let Poll::Ready(Err(ReceiveResponseError::Connection { source })) = poll_once(receiving) else {
        panic!("the seventeenth fails the connection");
    };
    assert_eq!(
        source,
        ConnectionError::TooManyBlockedStreams { maximum: 16 }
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
    for (receiving, _) in &mut waiting {
        assert!(poll_once(receiving).is_pending());
    }
    played.settle();
    assert_eq!(decoder.read_available(), [0x03]);
    // The first receive is dropped, as its request is not wanted any more:
    // the encoder is told, and the slot is free.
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

// The reading that stops, and the reset that comes: the encoder is told.

#[test]
fn a_request_stream_the_peer_resets_is_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let raw = played.peer.open_bidirectional();
    // The start of a HEADERS frame, and then the stream fails.
    raw.send.write(&[0x01, 0x10, 0x00]);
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
    played.settle();
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
}

#[test]
fn a_request_turned_away_by_a_goaway_frame_is_cancelled() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    // Two requests whose heads wait to be accepted, and then a GOAWAY frame
    // that names the second one: its stream is no longer read.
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
fn a_request_body_dropped_early_is_cancelled_and_one_read_to_its_end_is_not() {
    let mut played = played(Role::Server);
    let _peer = Peer::open(&played);
    let decoder = decoder_stream(&mut played);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    let request = accept(&mut played).expect("a request");
    // Nothing is written for a body that is read to its end, and for a head
    // that refers to no entry no acknowledgment either.
    let mut body = request.body;
    raw.send.end();
    let size = NonZeroUsize::new(8).unwrap();
    let mut reading = Box::pin(async move {
        while body.read_chunk(size).await?.is_some() {}
        Ok::<_, BodyReadError>(body)
    });
    let Poll::Ready(Ok(body)) = step(&mut played, &mut reading) else {
        panic!("the body is read");
    };
    drop(body);
    drop(request.response);
    played.settle();
    assert_eq!(decoder.read_available(), [0x03]);

    // And one dropped at the start of its content is cancelled.
    let raw = played.peer.open_bidirectional();
    raw.send.write(&static_get());
    let request = accept(&mut played).expect("a request");
    drop(request.body);
    played.settle();
    assert_eq!(decoder.read_available(), [0x44]);
}

#[test]
fn a_response_body_dropped_before_its_end_is_cancelled() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let (sent, raw) = sent_request(&mut played);
    raw.send.write(&[0x01, 0x03, 0x00, 0x00, 0xd9]);
    let mut receiving = Box::pin(sent.response.receive());
    let Poll::Ready(Ok(response)) = step(&mut played, &mut receiving) else {
        panic!("a response");
    };
    drop(response);
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03, 0x40]);
}

#[test]
fn a_response_stream_that_fails_is_cancelled() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let (sent, raw) = sent_request(&mut played);
    raw.send.fail_transport(ErrorCode::H3_REQUEST_CANCELLED);
    let mut receiving = Box::pin(sent.response.receive());
    let Poll::Ready(Err(_)) = step(&mut played, &mut receiving) else {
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
    let (sent, raw) = sent_request(&mut played);
    raw.send.end();
    let mut receiving = Box::pin(sent.response.receive());
    let Poll::Ready(Err(ReceiveResponseError::Incomplete)) = step(&mut played, &mut receiving)
    else {
        panic!("the stream ended");
    };
    played.settle();
    let decoder = decoder_stream(&mut played);
    assert_eq!(decoder.read_available(), [0x03]);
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
    let request = accept(&mut played).expect("a request");
    assert_eq!(value_of(request.head.fields(), "x-t"), Some(b"w".to_vec()));
}

// What waits is woken.

struct Counting(AtomicUsize);

impl Wake for Counting {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting() -> (Arc<Counting>, Waker) {
    let counter = Arc::new(Counting(AtomicUsize::new(0)));
    (counter.clone(), Waker::from(counter))
}

fn woken(counter: &Counting) -> usize {
    counter.0.load(Ordering::SeqCst)
}

#[test]
fn a_response_that_waits_is_woken_by_the_insertions() {
    let mut played = played(Role::Client);
    let peer = Peer::open(&played);
    let (sent, raw) = sent_request(&mut played);
    raw.send.write(&with_trailer_entry(&[0xd9]));
    played.settle();
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut receiving = std::pin::pin!(sent.response.receive());
    assert!(receiving.as_mut().poll(&mut cx).is_pending());
    assert_eq!(woken(&counter), 0);
    peer.send(&trailer_entry());
    played.settle();
    assert!(woken(&counter) > 0, "the insertion wakes the reader");
    let Poll::Ready(Ok(_)) = receiving.as_mut().poll(&mut cx) else {
        panic!("the response is read");
    };
}

#[test]
fn a_response_that_waits_is_woken_by_the_end_of_the_connection() {
    let mut played = played(Role::Client);
    let _peer = Peer::open(&played);
    let (sent, raw) = sent_request(&mut played);
    raw.send.write(&with_trailer_entry(&[0xd9]));
    played.settle();
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut receiving = std::pin::pin!(sent.response.receive());
    assert!(receiving.as_mut().poll(&mut cx).is_pending());
    played.driver.close(ErrorCode::H3_NO_ERROR).unwrap();
    played.settle();
    assert!(woken(&counter) > 0, "the end wakes the reader");
    let Poll::Ready(Err(ReceiveResponseError::ConnectionEnded { source })) =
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
    let request = accept(&mut played).expect("a request");
    let mut body = request.body;
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let size = NonZeroUsize::new(8).unwrap();
    let mut reading =
        std::pin::pin!(async move { body.read_chunk(size).await.map(|chunk| chunk.is_some()) });
    assert!(reading.as_mut().poll(&mut cx).is_pending());
    played.driver.close(ErrorCode::H3_NO_ERROR).unwrap();
    played.settle();
    assert!(woken(&counter) > 0);
    assert!(matches!(
        reading.as_mut().poll(&mut cx),
        Poll::Ready(Err(BodyReadError::ConnectionEnded { .. }))
    ));
}
