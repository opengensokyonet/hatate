//! Fuzz the streams of requests: one real endpoint reads requests, or the
//! responses to its own, from a peer that keeps no rule, by frames, as one
//! data stream, or by both in turn, and drops its reads and its readers at any
//! point.
//!
//! The target makes the frames itself, and an independent reading of them says
//! what the application gets (each octet of content by its position), and how
//! the stream and the connection end. After arbitrary bytes on a stream the
//! endpoint only has to end well or go on, and then with the other streams as
//! before.
#![no_main]

mod hostile;
#[path = "request_streams/model.rs"]
mod model;

use std::{
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    pin::Pin,
    rc::Rc,
};

use bytes::Buf;
use hatate_connection::{
    Client, ConnectionConfig, ConnectionDriver, ConnectionHandle, DataStreamReader, FrameOf,
    HeadersFrame, Http, LayerChoices, PseudoHeaders, ReadRequestStreamError, ReceiveEnd,
    RequestPseudoHeaders, RequestStreamFrame, RequestStreamReader, RequestStreamRole, Server,
    error::ConnectionEnd,
    quic::{BidirectionalStream, ResetStream as _},
    test_support::{
        MemoryLayer, MemoryReadError, MemoryReceiveStream, MemorySendStream, memory_layers,
    },
};
use hatate_connection_extended_connect::{Headers, Part, Settings};
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf as _},
};
use hatate_wire_extended_connect::EnableConnectProtocol;
use hostile::{Endpoint, Input, Shared, dropped, field_lines, frame, prefixed, var_int};
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
    protocol::Protocol,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use libfuzzer_sys::fuzz_target;
use model::{Item, Line, Outcome, Request, Stream, content};
use nitori_codec::EncodeInto as _;
use nitori_hetero::{list::list, sum::Sum2};
use nitori_io::{ReadChunkExt as _, ReadChunkHostExt as _};

struct Selected;
hatate_connection::composition!(impl for Selected: LayerChoices<MemoryLayer>, [Http, Part]);

type Connection = Shared<Selected>;
type End<R> = ReceiveEnd<Connection, R>;
type Reader<R> = RequestStreamReader<End<R>>;
type ReadError = ReadRequestStreamError<MemoryReadError>;
type Received<'a, R> = FrameOf<Headers, &'a mut Reader<R>>;

const STREAMS: usize = 4;
/// Few enough that the table evicts none.
const INSERTS: u64 = 100;

fn outcome(error: &ReadError) -> Outcome {
    match error {
        ReadRequestStreamError::Stream { .. } => Outcome::Reset,
        ReadRequestStreamError::Malformed { .. } => Outcome::Malformed,
        ReadRequestStreamError::Incomplete => Outcome::Incomplete,
        ReadRequestStreamError::Interrupted => Outcome::Interrupted,
        ReadRequestStreamError::ConnectionEnded { .. } => Outcome::ConnectionEnded,
        error => Outcome::Breach(error.error_code().expect("an error with a code")),
    }
}

enum Reads<R: RequestStreamRole> {
    Frames(Box<Reader<R>>),
    Stream(Pin<Box<DataStreamReader<End<R>>>>),
}

impl<R: RequestStreamRole> Reads<R> {
    async fn next(&mut self) -> Result<Option<Received<'_, R>>, ReadError> {
        match self {
            Self::Frames(reader) => reader.next_frame::<Headers>().await,
            Self::Stream(reader) => reader.as_mut().next_frame::<Headers>().await,
        }
    }

    /// The next octets of the data stream, at most `most`.
    async fn octets(&mut self, most: NonZeroUsize) -> Result<Option<Vec<u8>>, ReadError> {
        let Self::Stream(reader) = self else {
            unreachable!("only of a data stream");
        };
        let read = reader.as_mut().read_chunk(most).await?;
        Ok(read.map(|segment| {
            let mut chunk = segment.chunk;
            chunk.copy_to_bytes(chunk.remaining()).to_vec()
        }))
    }
}

/// What all streams share.
struct Common {
    inserts: Cell<u64>,
    extended: bool,
}

/// The application that reads one stream, as its script says.
async fn application<R: RequestStreamRole>(
    reader: Reader<R>,
    stream: Rc<RefCell<Stream>>,
    common: Rc<Common>,
) {
    let outcome = read::<R>(reader, &stream, &common).await;
    stream.borrow_mut().outcome = Some(outcome);
}

async fn read<R: RequestStreamRole>(
    reader: Reader<R>,
    stream: &RefCell<Stream>,
    common: &Common,
) -> Outcome {
    let script = || stream.borrow_mut().script.pop_front().unwrap_or(0);
    let reading = || stream.borrow().read(common.inserts.get(), common.extended);
    let mut reader = if script() & 1 == 0 {
        Reads::Frames(Box::new(reader))
    } else {
        Reads::Stream(Box::pin(DataStreamReader::new(reader)))
    };
    let streamed = matches!(reader, Reads::Stream(_));
    loop {
        let step = script();
        let count = NonZeroUsize::new(usize::from(step >> 3) + 1).unwrap();
        let polls = (step >> 3 & 3) + 1;
        match step & 7 {
            // The data stream.
            1..=3 if streamed => {
                let read = if step & 7 == 1 {
                    // Dropped, it loses nothing.
                    dropped(reader.octets(count), polls).await
                } else {
                    Some(reader.octets(count).await)
                };
                match read {
                    // It read all that came, in the frames whose heads came.
                    None => {
                        let reading = reading();
                        let mut stream = stream.borrow_mut();
                        stream.next = stream.next.max(reading.frames.len());
                        // It can have been on the way to the next frame.
                        stream.advancing = true;
                    }
                    Some(Err(error)) => return ended(&mut reader, &error).await,
                    Some(Ok(Some(octets))) => {
                        stream.borrow_mut().advancing = false;
                        assert!((1..=count.get()).contains(&octets.len()));
                        let reading = reading();
                        stream.borrow_mut().took(&octets, &reading);
                    }
                    Some(Ok(None)) => {
                        // At the end of the content, or before it.
                        let reading = reading();
                        let mut stream = stream.borrow_mut();
                        stream.advancing = false;
                        if !stream.unknown
                            && let Some(&(start, length)) = reading.frames.last()
                            && stream.heads >= reading.until_content
                        {
                            assert!(
                                stream.skipped || stream.position == start + length,
                                "not all of the content"
                            );
                            stream.passed(&reading);
                        }
                    }
                }
            }
            6 if step >> 3 == 1 => {
                match &mut reader {
                    Reads::Frames(reader) => reader.stop_sending(ErrorCode::H3_EXCESSIVE_LOAD),
                    Reads::Stream(reader) => {
                        reader.as_mut().stop_sending(ErrorCode::H3_EXCESSIVE_LOAD);
                    }
                }
                let again = reader.next().await.map(|_| ());
                assert!(matches!(
                    again,
                    Err(ReadRequestStreamError::Failed
                        | ReadRequestStreamError::ConnectionEnded { .. })
                ));
                return Outcome::Stopped;
            }
            6 if step >> 3 == 2 => return Outcome::Dropped,
            step => {
                let frame = if step & 7 == 5 {
                    let frame = dropped(reader.next(), polls).await;
                    if frame.is_none() {
                        let reading = reading();
                        let mut stream = stream.borrow_mut();
                        stream.abandoned |= stream.midway || stream.unknown || reading.blocked;
                        // Inside of a section, or of the head of a frame, unless
                        // a read of the data stream began that head: the reader
                        // keeps what such a read got of it.
                        stream.lost |=
                            reading.blocked || !stream.advancing && stream.inside_a_head();
                        stream.skipped = true;
                    }
                    frame
                } else {
                    Some(reader.next().await)
                };
                if frame.is_some() {
                    stream.borrow_mut().advancing = false;
                }
                match frame {
                    None => {}
                    Some(Ok(None)) => {
                        assert!(
                            matches!(reader.next().await, Ok(None)),
                            "the end is for good"
                        );
                        return Outcome::Ended;
                    }
                    Some(Ok(Some(RequestStreamFrame::Headers(headers)))) => {
                        let reading = reading();
                        let mut stream = stream.borrow_mut();
                        stream.heads += 1;
                        let Ok(headers) = headers.headers;
                        if matches!(headers.pseudo, PseudoHeaders::Trailers) {
                            stream.given_trailers(&reading, streamed);
                        }
                    }
                    Some(Ok(Some(RequestStreamFrame::Data(mut payload)))) => {
                        let reading_now = reading();
                        let length = payload.header().length.value.get().get();
                        stream.borrow_mut().given(length, &reading_now, streamed);
                        // Some of it, and the rest is skipped, or read by the
                        // data stream.
                        let mut left = usize::from(script());
                        while let Some(most) = NonZeroUsize::new(left) {
                            match payload.read_chunk(most).await {
                                Ok(Some(segment)) => {
                                    let mut chunk = segment.chunk;
                                    let octets = chunk.copy_to_bytes(chunk.remaining());
                                    left -= octets.len();
                                    let reading = reading();
                                    stream.borrow_mut().took(&octets, &reading);
                                }
                                Ok(None) => break,
                                Err(error) => {
                                    let again = reader.next().await.map(|_| ());
                                    assert!(again.is_err());
                                    return match error {
                                        ReadRequestStreamError::Truncated
                                        | ReadRequestStreamError::Stream { .. }
                                        | ReadRequestStreamError::ConnectionEnded { .. } => {
                                            outcome(&error)
                                        }
                                        error => panic!("{error:?}"),
                                    };
                                }
                            }
                        }
                    }
                    Some(Err(error)) => {
                        return ended(&mut reader, &error).await;
                    }
                }
            }
        }
    }
}

/// A reader that failed fails for good.
async fn ended<R: RequestStreamRole>(reader: &mut Reads<R>, error: &ReadError) -> Outcome {
    let again = reader.next().await.map(|_| ());
    assert!(
        matches!(
            again,
            Err(ReadRequestStreamError::Failed | ReadRequestStreamError::ConnectionEnded { .. })
        ),
        "{again:?} after {error:?}"
    );
    outcome(error)
}

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// The headers of a request of the endpoint.
fn request(kind: u8) -> (Request, Headers) {
    let authority = || allow(Authority::new(b"a:1").unwrap());
    let standard = |method| {
        Sum2::V0(RequestPseudoHeaders::Standard {
            method: allow(method),
            scheme: allow(Scheme::HTTPS),
            authority: Some(authority()),
            path: allow(PathAndQuery::ROOT),
        })
    };
    let (request, pseudo) = match kind % 4 {
        0 => (Request::Other, standard(Method::GET)),
        1 => (Request::Head, standard(Method::HEAD)),
        2 => (
            Request::Connect,
            Sum2::V0(RequestPseudoHeaders::Connect {
                method_indexing: FieldIndexing::Allow,
                authority: authority(),
            }),
        ),
        _ => (
            Request::Connect,
            Sum2::V1(ExtendedConnect {
                method_indexing: FieldIndexing::Allow,
                protocol: allow(Protocol::from_static("websocket").unwrap()),
                scheme: allow(Scheme::HTTPS),
                authority: Some(authority()),
                path: allow(PathAndQuery::ROOT),
            }),
        ),
    };
    let headers = Headers {
        pseudo: PseudoHeaders::Request(pseudo),
        fields: FieldSection::new(),
    };
    (request, headers)
}

/// The lines of a section, mostly of a valid head.
fn lines(input: &mut Input<'_>, role: Role) -> Vec<Line> {
    let mut lines = Vec::new();
    let mut line = |name, value: &str| lines.push((name, value.to_owned()));
    let kind = input.byte();
    let fields = input.byte();
    match (kind % 8, role) {
        // Trailers, or a head without pseudo-headers.
        (0, _) => {}
        (_, Role::Client) => {
            let status = [
                "200", "200", "200", "404", "103", "100", "204", "304", "101", "20", "2000", "500",
            ];
            line(":status", status[usize::from(kind >> 3) % status.len()]);
        }
        (1 | 2, _) => {
            line(
                ":method",
                ["GET", "HEAD", "POST", "OPTIONS"][usize::from(kind >> 3) % 4],
            );
            line(":scheme", "https");
            line(":authority", "a:1");
            line(":path", "/");
        }
        (3, _) => {
            line(":method", "CONNECT");
            line(":authority", "a:1");
        }
        (4, _) => {
            line(":method", "CONNECT");
            line(":protocol", "websocket");
            line(":scheme", "https");
            line(":authority", "a:1");
            line(":path", "/");
        }
        _ => {
            // Any of them.
            let choice = input.byte();
            for (bit, name, value) in [
                (0x01, ":method", ["CONNECT", "OPTIONS"]),
                (0x02, ":scheme", ["https", "x"]),
                (0x04, ":authority", ["a:1", "b:1"]),
                (0x08, ":path", ["/", ""]),
                (0x10, ":protocol", ["websocket", "x"]),
            ] {
                if choice & bit != 0 {
                    line(name, value[usize::from(kind >> 3 & bit != 0)]);
                }
            }
        }
    }
    if fields & 0x01 != 0 {
        line("content-length", &(fields >> 5).to_string());
    }
    if fields & 0x02 != 0 && role == Role::Server {
        line("host", "a:1");
    }
    match fields >> 2 & 7 {
        0..=3 => {}
        4 => line(
            "te",
            if fields & 0x20 == 0 {
                "trailers"
            } else {
                "gzip"
            },
        ),
        5 => line("connection", "close"),
        6 => line("X-Upper", "1"),
        _ => {
            let extra = [
                (":status", "200"),
                (":method", "GET"),
                (":path", "/"),
                (":other", "1"),
            ];
            let (name, value) = extra[usize::from(fields >> 5) % 4];
            let line = (name, value.to_owned());
            // Behind the pseudo-headers, or before the fields.
            let place = if fields & 0x80 == 0 { 0 } else { lines.len() };
            lines.insert(place, line);
        }
    }
    lines
}

fn section(lines: &[Line], required: u64) -> Vec<u8> {
    // RFC 9204 §4.5.1.1, for a table of 4096 octets; the Base is the same.
    let mut section = match required {
        0 => vec![0],
        required => prefixed(0, 8, required % 256 + 1),
    };
    section.push(0);
    section.extend(field_lines(
        lines.iter().map(|(name, value)| (*name, value.as_str())),
    ));
    if required != 0 {
        // The entry that was inserted last of those it needs, `n: v`.
        section.push(0x80);
    }
    section
}

/// The ends of the peer of one stream, and what is on it.
struct Raw {
    send: MemorySendStream,
    _receive: MemoryReceiveStream,
    stream: Rc<RefCell<Stream>>,
    closed: bool,
}

/// Writes one more frame to `raw`, or a part of it and an end.
fn write(
    endpoint: &mut Endpoint<Selected>,
    raw: &mut Raw,
    input: &mut Input<'_>,
    common: &Common,
    kind: u8,
) {
    let role = raw.stream.borrow().role;
    let cut = usize::from(input.byte());
    let whole = cut & 0xe0 != 0xe0;
    // Of what the frame is, and how many octets say so.
    let (octets, item, head) = match kind {
        0..=2 => {
            let lines = lines(input, role);
            let ahead = u64::from(input.byte());
            let required = if whole && ahead & 0x80 != 0 {
                common.inserts.get() + ahead % 3
            } else {
                0
            };
            let section = section(&lines, required);
            let octets = frame(1, &section);
            let head = octets.len() - section.len();
            let item = Item::Headers {
                lines,
                required,
                head: true,
                whole: true,
            };
            (octets, item, head)
        }
        3..=5 => {
            let length = u64::from(input.byte() % 0x48);
            let start = raw
                .stream
                .borrow()
                .items
                .iter()
                .fold(0, |sum, item| match item {
                    Item::Data { length, .. } => sum + length,
                    _ => sum,
                });
            let payload: Vec<u8> = (start..start + length).map(content).collect();
            let octets = frame(0, &payload);
            let head = octets.len() - payload.len();
            let item = Item::Data {
                length,
                head: true,
                whole: true,
            };
            (octets, item, head)
        }
        6 => {
            let octets = frame(0x21 + 0x1f * u64::from(input.byte()), input.bytes(cut & 7));
            (octets, Item::Reserved { whole: true }, 0)
        }
        7 => {
            let payload = input.bytes(cut & 7);
            let octets = frame(0x4242, payload);
            let head = octets.len() - payload.len();
            let item = Item::Unknown {
                head: true,
                whole: true,
            };
            (octets, item, head)
        }
        8 => {
            let types = [5, 5, 4, 7, 3, 0x0d, 2, 6, 8, 9];
            let frame_type = types[usize::from(input.byte()) % types.len()];
            (
                frame(frame_type, &[0, 0]),
                Item::Unexpected { frame_type },
                2,
            )
        }
        _ => {
            let mut octets = var_int(1);
            octets.extend(var_int(65537));
            let head = octets.len();
            (octets, Item::TooLong, head)
        }
    };
    let part = match item {
        // The head says enough.
        Item::Unexpected { .. } | Item::TooLong => head,
        _ if whole => (cut & 0x1f).min(octets.len()),
        _ => (cut & 0x1f) % octets.len(),
    };
    let (first, rest) = octets.split_at(part);
    if !first.is_empty() {
        {
            let mut stream = raw.stream.borrow_mut();
            stream.items.push(item.clone().cut(part >= head));
            stream.midway = true;
        }
        raw.send.write(first);
        endpoint.settle();
        if whole {
            raw.stream.borrow_mut().items.pop();
        }
    }
    if whole {
        {
            let mut stream = raw.stream.borrow_mut();
            stream.items.push(item);
            stream.midway = false;
        }
        raw.send.write(rest);
    } else {
        close(raw, cut & 1 == 0, common);
    }
}

fn close(raw: &mut Raw, reset: bool, common: &Common) {
    raw.closed = true;
    if reset {
        // What a section that waits for the table left in the stream is lost.
        let mut stream = raw.stream.borrow_mut();
        let stream = &mut *stream;
        let ready = |item: &Item| match item {
            Item::Headers { required, .. } => *required <= common.inserts.get(),
            _ => true,
        };
        if let Some(blocked) = stream.items.iter().position(|item| !ready(item)) {
            stream.items.truncate(blocked + 1);
            if let Item::Headers { whole, .. } = &mut stream.items[blocked] {
                *whole = false;
            }
        }
    }
    raw.stream
        .borrow_mut()
        .items
        .push(if reset { Item::Reset } else { Item::End });
    if reset {
        raw.send.reset(ErrorCode::H3_INTERNAL_ERROR);
    } else {
        raw.send.end();
    }
}

type Accepted = Rc<RefCell<Vec<(u64, Reader<Server>, Box<dyn core::any::Any>)>>>;

async fn accept(handle: ConnectionHandle<Connection>, accepted: Accepted) {
    while let Ok(BidirectionalStream { mut receive, send }) = handle.accept_request().await {
        let id = receive.http().id().get().get();
        accepted.borrow_mut().push((id, receive, Box::new(send)));
    }
}

/// Compares what the endpoint did with the reading of each stream.
fn check(endpoint: &Endpoint<Selected>, streams: &[Raw], common: &Common) {
    let mut breaches = Vec::new();
    if endpoint.end.is_some() && streams.iter().any(|raw| raw.stream.borrow().unknown) {
        // What was sent on that stream may be why.
        return;
    }
    for raw in streams {
        let stream = raw.stream.borrow();
        if stream.unknown {
            continue;
        }
        assert!(
            !stream.lost
                || endpoint.end.is_some()
                || matches!(
                    stream.outcome,
                    Some(Outcome::Interrupted | Outcome::Stopped | Outcome::Dropped)
                ),
            "{:?} after a read was lost: {:?}",
            stream.outcome,
            stream.items
        );
        let mut expected = stream.read(common.inserts.get(), common.extended);
        match stream.outcome {
            Some(Outcome::Interrupted) => assert!(stream.abandoned, "no read was lost"),
            Some(Outcome::Stopped | Outcome::Dropped) => {}
            _ => {
                if let Some(Outcome::Breach(code)) = expected.outcome {
                    breaches.push(code);
                }
                if endpoint.end.is_some() {
                    continue;
                }
                match (expected.outcome, stream.outcome) {
                    (Some(Outcome::NoRequest), None) => {}
                    (expected, found) => assert_eq!(found, expected, "{:?}", stream.items),
                }
                assert_eq!(stream.heads, expected.heads);
                // The application takes all frames, those of a payload that
                // fails too.
                if stream.outcome == Some(Outcome::Ended) {
                    while expected.frames.pop_if(|(_, length)| *length == 0).is_some() {}
                    assert!(stream.next >= expected.frames.len());
                }
            }
        }
        if endpoint.end.is_none() && !raw.closed {
            let code = match (stream.outcome, stream.role) {
                (Some(Outcome::Malformed), _) => Some(ErrorCode::H3_MESSAGE_ERROR),
                (Some(Outcome::Stopped), _) => Some(ErrorCode::H3_EXCESSIVE_LOAD),
                (Some(Outcome::Interrupted | Outcome::Dropped), Role::Server) => {
                    Some(ErrorCode::H3_NO_ERROR)
                }
                (Some(Outcome::Interrupted | Outcome::Dropped), Role::Client) => {
                    Some(ErrorCode::H3_REQUEST_CANCELLED)
                }
                _ => None,
            };
            assert_eq!(raw.send.stopped(), code, "{:?}", stream.items);
        }
    }
    match &endpoint.end {
        None => assert_eq!(breaches, []),
        Some(ConnectionEnd::Failed { error }) => {
            assert!(
                breaches.contains(&error.code()),
                "{error:?}, not {breaches:?}: {:?}",
                streams
                    .iter()
                    .map(|raw| raw.stream.borrow().items.clone())
                    .collect::<Vec<_>>()
            );
        }
        end => panic!("the connection ended: {end:?}"),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let options = input.byte();
    let (client, server) = memory_layers();
    let (role, own, peer) = if options & 1 == 0 {
        (Role::Server, server, client)
    } else {
        (Role::Client, client, server)
    };
    let common = Rc::new(Common {
        inserts: Cell::new(0),
        extended: options & 2 == 0,
    });
    let driver = ConnectionDriver::<Selected>::with_settings(
        own.clone(),
        role,
        ConnectionConfig::default(),
        list![
            (),
            Settings {
                enable_connect_protocol: Some(EnableConnectProtocol::new(common.extended)),
            }
        ],
    );
    let mut endpoint = Endpoint::new(own, driver);
    let accepted = Accepted::default();
    if role == Role::Server {
        endpoint.spawn(accept(endpoint.handle.clone(), accepted.clone()));
    }
    let control = peer.open_unidirectional();
    let settings: &[u8] = if role == Role::Client { &[8, 1] } else { &[] };
    control.write(&var_int(0));
    control.write(&frame(4, settings));
    let encoder = peer.open_unidirectional();
    encoder.write(&var_int(2));
    encoder.write(&prefixed(0x20, 5, 4096));
    endpoint.settle();

    let mut streams: Vec<Raw> = Vec::new();
    while !input.is_empty() && endpoint.end.is_none() {
        let operation = input.byte();
        let number = usize::from(operation >> 4);
        match operation & 0x0f {
            0 if streams.len() < STREAMS => {
                let count = usize::from(input.byte() % 16);
                let script = input.bytes(count).iter().copied().collect();
                let (kind, raw) = if role == Role::Server {
                    (Request::Other, peer.open_bidirectional())
                } else {
                    let (kind, headers) = request(operation >> 4);
                    let handle = endpoint.handle.clone();
                    let opened = Rc::new(RefCell::new(None));
                    let kept = opened.clone();
                    endpoint.spawn(async move {
                        let BidirectionalStream { receive, mut send } =
                            handle.open_request().await.expect("the connection is open");
                        HeadersFrame(headers)
                            .encode_into(&mut send)
                            .await
                            .expect("valid headers");
                        send.finish().expect("nothing is stopped");
                        *kept.borrow_mut() = Some(receive);
                    });
                    endpoint.settle();
                    let raw = peer.accept_bidirectional().expect("a request was sent");
                    let stream = Rc::new(RefCell::new(Stream::new(role, kind, script)));
                    let receive = opened.take().expect("the request was sent");
                    let reading = application::<Client>(receive, stream.clone(), common.clone());
                    endpoint.spawn(reading);
                    streams.push(Raw {
                        send: raw.send,
                        _receive: raw.receive,
                        stream,
                        closed: false,
                    });
                    endpoint.settle();
                    continue;
                };
                streams.push(Raw {
                    send: raw.send,
                    _receive: raw.receive,
                    stream: Rc::new(RefCell::new(Stream::new(role, kind, script))),
                    closed: false,
                });
            }
            1 | 2 if common.inserts.get() < INSERTS => {
                common.inserts.set(common.inserts.get() + 1);
                encoder.write(b"\x41n\x01v");
            }
            kind => {
                let count = streams.len().max(1);
                let Some(raw) = streams.get_mut(number % count) else {
                    continue;
                };
                if raw.closed {
                    continue;
                }
                match kind {
                    0..=2 => {}
                    3..=12 => write(&mut endpoint, raw, &mut input, &common, kind - 3),
                    13 | 14 => close(raw, kind == 14, &common),
                    _ => {
                        raw.stream.borrow_mut().unknown = true;
                        let count = usize::from(input.byte());
                        raw.send.write(input.bytes(count));
                    }
                }
            }
        }
        loop {
            endpoint.settle();
            let readers = core::mem::take(&mut *accepted.borrow_mut());
            if readers.is_empty() {
                break;
            }
            for (id, reader, send) in readers {
                let stream = streams[(id / 4) as usize].stream.clone();
                let reading = application::<Server>(reader, stream, common.clone());
                endpoint.spawn(async move {
                    reading.await;
                    drop(send);
                });
            }
        }
        check(&endpoint, &streams, &common);
    }
    if endpoint.end.is_some() {
        assert_eq!(endpoint.waiting(), 0, "the end wakes every task");
    }
});
