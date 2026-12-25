//! Helpers for the tests of the QPACK decoder of a connection: the bytes of
//! the instructions and of the field sections a peer sends, and driving the
//! two ends of a request stream while the connection is polled.
use nitori_codec::EncodeInto as _;
use std::{future::Future, pin::Pin, task::Poll};

use hatate_connection::{
    Client, HeadersFrame, RequestStreamRole, Server,
    error::ConnectionEnd,
    test_support::{MemoryBidirectionalStream, MemoryReceiveStream, MemorySendStream},
};
use iku_semantics::method::Method;

use super::{
    CONTROL_WITH_SETTINGS, Played, ReadError, Reader, Seen, Writer, accept, open, poll_once,
    read_frame, request_headers, run,
};

/// Set Dynamic Table Capacity 220 (RFC 9204 Appendix B.2).
pub const CAPACITY_220: [u8; 3] = [0x3f, 0xbd, 0x01];

/// Insert With Name Reference to the static name of index `index`, with the
/// value `value` (shorter than 127 octets, not Huffman-coded).
pub fn insert_with_static_name(index: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xc0 | index, u8::try_from(value.len()).unwrap()];
    bytes.extend(value);
    bytes
}

/// Insert With Literal Name, neither name nor value Huffman-coded.
pub fn insert_with_literal_name(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x40 | u8::try_from(name.len()).unwrap()];
    bytes.extend(name);
    bytes.push(u8::try_from(value.len()).unwrap());
    bytes.extend(value);
    bytes
}

/// The instructions of RFC 9204 Appendix B.2: the capacity 220, `:authority:
/// www.example.com` and `:path: /sample/path`, the entries 0 and 1.
pub fn authority_and_path() -> Vec<u8> {
    [
        CAPACITY_220.to_vec(),
        insert_with_static_name(0, b"www.example.com"),
        insert_with_static_name(1, b"/sample/path"),
    ]
    .concat()
}

/// The capacity 220 and the entry `x-t: v`, the entry 0, which is the 36
/// octets of a field that fits in the middle of a message.
pub fn trailer_entry() -> Vec<u8> {
    [
        CAPACITY_220.to_vec(),
        insert_with_literal_name(b"x-t", b"v"),
    ]
    .concat()
}

/// A HEADERS frame whose payload is shorter than 64 octets.
pub fn headers_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x01, u8::try_from(payload.len()).unwrap()];
    frame.extend(payload);
    frame
}

/// The section of `GET https://www.example.com/sample/path` as the entries of
/// `authority_and_path` give two of its lines: the Required Insert Count 2,
/// the Base 2, and the relative indexes 1 and 0.
pub fn dynamic_get() -> Vec<u8> {
    headers_frame(&[0x03, 0x00, 0xd1, 0xd7, 0x81, 0x80])
}

/// The section of a request that has no reference to the dynamic table:
/// `GET https://example.com/`.
pub fn static_get() -> Vec<u8> {
    let mut payload = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x0b];
    payload.extend(b"example.com");
    headers_frame(&payload)
}

/// The section of a message with the line `x-t: v` of the entry 0 of
/// `trailer_entry`, after `lines`: the Required Insert Count 1, the Base 1.
pub fn with_trailer_entry(lines: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x02, 0x00];
    payload.extend(lines);
    payload.push(0x80);
    headers_frame(&payload)
}

/// A head of a request that waits for the entry 0, which does not come.
pub fn blocked_request() -> Vec<u8> {
    headers_frame(&[0x02, 0x00, 0xd1, 0xd7, 0xc1, 0x80])
}

/// The streams the peer has opened to a connection under test.
pub struct Peer {
    encoder: MemorySendStream,
    /// Kept: the control stream is read as long as the connection lasts.
    _control: MemorySendStream,
}

impl Peer {
    pub fn open(played: &Played) -> Self {
        let control = played.peer_stream(&CONTROL_WITH_SETTINGS);
        let encoder = played.peer_stream(&[0x02]);
        Self {
            encoder,
            _control: control,
        }
    }

    /// The instructions the peer's encoder sends.
    pub fn send(&self, instructions: &[u8]) {
        self.encoder.write(instructions);
    }
}

/// The decoder stream of the connection, which it wrote to as the peer
/// reads it.
pub fn decoder_stream(played: &mut Played) -> MemoryReceiveStream {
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
pub fn step<F: Future + Unpin>(played: &mut Played, future: &mut F) -> Poll<F::Output> {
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
pub fn failure_chain(played: &Played) -> Vec<String> {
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

/// The ends of the request stream the connection of a server gives next, if
/// it gives one: the stream is given once its first frame has begun, which
/// is before the frame is read.
pub fn accepted(played: &mut Played) -> Option<(Reader<Server>, Writer<Server>)> {
    let handle = played.driver.handle();
    let mut accepting = Box::pin(accept(&handle));
    match step(played, &mut accepting) {
        Poll::Ready(ends) => Some(ends),
        Poll::Pending => None,
    }
}

/// The next frame of `reader`, while the connection is polled: the read is
/// dropped if it is pending.
pub fn read_step<R: RequestStreamRole>(
    played: &mut Played,
    reader: &mut Reader<R>,
) -> Poll<Result<Seen, ReadError>> {
    let mut reading = Box::pin(read_frame(reader));
    step(played, &mut reading)
}

/// What a read that is kept gives: the frame, and the reader it read from.
pub type Reading<R> = Pin<Box<dyn Future<Output = (Result<Seen, ReadError>, Reader<R>)>>>;

/// A read of the next frame that owns `reader`, for a read that waits and is
/// polled again: dropped in the middle of a field section, it abandons the
/// reader.
pub fn reading<R: RequestStreamRole>(mut reader: Reader<R>) -> Reading<R> {
    Box::pin(async move {
        let frame = read_frame(&mut reader).await;
        (frame, reader)
    })
}

/// A request of a client, written, and the stream the peer reads it from.
pub fn opened_request(
    played: &mut Played,
) -> (Reader<Client>, Writer<Client>, MemoryBidirectionalStream) {
    let handle = played.driver.handle();
    let mut ends = None;
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let (reader, mut writer) = open(&handle).await;
            HeadersFrame(&request_headers(Method::GET, "/", &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            ends = Some((reader, writer));
        })],
    );
    let raw = played
        .peer
        .accept_bidirectional()
        .expect("the request stream");
    let (reader, writer) = ends.unwrap();
    (reader, writer, raw)
}
