//! Fuzz what a peer sends on the streams of the connection itself, to one real
//! endpoint in either role: control streams, both QPACK streams, pushes and
//! streams of unknown types, opened, cut, finished and reset in any order, and
//! requests whose field sections wait for the dynamic table.
//!
//! As long as the peer sends frames and instructions that the target made
//! itself, an independent model says whether the connection goes on, and with
//! which code it fails otherwise, and how many streams are blocked. After
//! arbitrary bytes it only has to end well or go on.
#![no_main]

mod hostile;

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
};

use hatate_connection::{
    ConnectionConfig, ConnectionDriver, LayerChoices, ReadRequestStreamError, RequestStreamFrame,
    error::ConnectionEnd,
    quic::ResetStream as _,
    test_support::{MemoryLayer, MemoryReceiveStream, MemorySendStream, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode};
use hostile::{Endpoint, Input, frame, prefixed, var_int};
use libfuzzer_sys::fuzz_target;

type Choices = LayerChoices<MemoryLayer>;

const DATA: u64 = 0x00;
const HEADERS: u64 = 0x01;
const CANCEL_PUSH: u64 = 0x03;
const SETTINGS: u64 = 0x04;
const PUSH_PROMISE: u64 = 0x05;
const GOAWAY: u64 = 0x07;
const MAX_PUSH_ID: u64 = 0x0d;

/// What the endpoint advertises (`hatate_connection` has it as constants):
/// SETTINGS_QPACK_MAX_TABLE_CAPACITY and SETTINGS_QPACK_BLOCKED_STREAMS.
const TABLE_CAPACITY: u64 = 4096;
const BLOCKED_STREAMS: usize = 16;
/// The most decoder instructions that wait while the peer takes none.
const DECODER_BACKLOG: usize = 1024;

const QPACK_DECOMPRESSION_FAILED: u64 = 0x200;
const QPACK_ENCODER_STREAM_ERROR: u64 = 0x201;
const QPACK_DECODER_STREAM_ERROR: u64 = 0x202;

/// Names of the static table, by index, and their lengths.
const STATIC_NAMES: [(u64, usize); 3] = [(0, 10), (31, 15), (95, 10)];

/// What the model says of the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    Alive,
    /// It failed, with this code.
    Failed(u64),
    /// The peer sent something that the model does not follow.
    Unknown,
}

/// The dynamic table of the endpoint's decoder: the sizes of its entries, the
/// oldest first (RFC 9204 §3.2).
#[derive(Default)]
struct Table {
    capacity: u64,
    entries: VecDeque<u64>,
    names: VecDeque<usize>,
    inserts: u64,
}

impl Table {
    fn shrink_to(&mut self, limit: u64) {
        while self.entries.iter().sum::<u64>() > limit {
            self.entries.pop_front();
            self.names.pop_front();
        }
    }

    /// Whether the entry fits.
    fn insert(&mut self, name: usize, value: usize) -> bool {
        let size = (name + value) as u64 + 32;
        if size > self.capacity {
            return false;
        }
        self.shrink_to(self.capacity - size);
        self.entries.push_back(size);
        self.names.push_back(name);
        self.inserts += 1;
        true
    }

    /// The place of the entry with the relative index `index`, 0 the newest.
    fn relative(&self, index: u64) -> Option<usize> {
        (self.entries.len() as u64)
            .checked_sub(index.checked_add(1)?)
            .map(|place| place as usize)
    }
}

struct Peer {
    /// Of the endpoint.
    role: Role,
    layer: MemoryLayer,
    expected: Expected,
    streams: Vec<MemorySendStream>,
    /// The receiving ends of the peer, by which it stops nothing.
    replies: Vec<MemoryReceiveStream>,
    control: Option<MemorySendStream>,
    encoder: Option<MemorySendStream>,
    decoder: Option<MemorySendStream>,
    settings: bool,
    goaway: Option<u64>,
    max_push_id: Option<u64>,
    table: Table,
    /// The Required Insert Counts of the requests that wait for the table.
    blocked: Vec<u64>,
    /// The decoder stream of the endpoint, while it cannot write there.
    held: Option<MemoryReceiveStream>,
    /// How many streams were cancelled while it was held.
    cancelled: usize,
    /// The most instructions for the requests that were read while it was held.
    read: usize,
}

impl Peer {
    fn fail(&mut self, code: u64) {
        if self.expected == Expected::Alive {
            self.expected = Expected::Failed(code);
        }
    }

    fn fail_h3(&mut self, code: ErrorCode) {
        self.fail(code.value().get());
    }

    /// Opens a unidirectional stream that starts with `stream_type`.
    fn open(&mut self, stream_type: u64) -> MemorySendStream {
        let stream = self.layer.open_unidirectional();
        stream.write(&var_int(stream_type));
        self.streams.push(stream.clone());
        stream
    }

    /// Opens a critical stream, or a second one of its kind.
    fn open_critical(&mut self, stream_type: u64) {
        let stream = self.open(stream_type);
        let kept = match stream_type {
            0 => &mut self.control,
            2 => &mut self.encoder,
            _ => &mut self.decoder,
        };
        if kept.is_some() {
            self.fail_h3(ErrorCode::H3_STREAM_CREATION_ERROR);
        } else {
            *kept = Some(stream);
        }
    }

    /// The frame for the control stream that `input` describes.
    fn control_frame(&mut self, input: &mut Input<'_>) -> Vec<u8> {
        let kind = input.byte() % 12;
        let id = input.var_int().get();
        // A payload that holds more, or less, than the identifier.
        let broken = matches!(kind, 4..=6) && input.byte() % 8 == 0;
        let identifier = |frame_type| {
            let mut payload = var_int(id);
            if broken {
                payload.push(0);
            }
            frame(frame_type, &payload)
        };
        if !self.settings && kind > 3 {
            // A frame that no control stream takes breaks two rules when it
            // comes first (RFC 9114 §6.2.1, §7.2); the endpoint reports that.
            let refused = kind == 7 || kind == 5 && self.role == Role::Client;
            self.fail_h3(if refused {
                ErrorCode::H3_FRAME_UNEXPECTED
            } else {
                ErrorCode::H3_MISSING_SETTINGS
            });
        }
        match kind {
            // SETTINGS, more often than the others.
            0..=3 => {
                if self.settings {
                    self.fail_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                }
                self.settings = true;
                let mut payload = Vec::new();
                let mut seen = Vec::new();
                for _ in 0..input.byte() % 4 {
                    // Known ones, one of a part this endpoint does not have,
                    // those of HTTP/2, and a reserved one.
                    let identifier =
                        [0x01, 0x06, 0x07, 0x33, 0x04, 0x21][usize::from(input.byte() % 24).min(5)];
                    let value = input.var_int().get();
                    payload.extend(var_int(identifier));
                    payload.extend(var_int(value));
                    let known = matches!(identifier, 0x01 | 0x06 | 0x07);
                    if identifier == 0x04 || known && seen.contains(&identifier) {
                        self.fail_h3(ErrorCode::H3_SETTINGS_ERROR);
                    }
                    seen.push(identifier);
                }
                frame(SETTINGS, &payload)
            }
            4 => {
                let increased = self.goaway.is_some_and(|previous| id > previous);
                if broken {
                    self.fail_h3(ErrorCode::H3_FRAME_ERROR);
                } else if increased || self.role == Role::Client && !id.is_multiple_of(4) {
                    self.fail_h3(ErrorCode::H3_ID_ERROR);
                }
                self.goaway = Some(id);
                identifier(GOAWAY)
            }
            5 => {
                let decreased = self.max_push_id.is_some_and(|previous| id < previous);
                if self.role == Role::Client {
                    self.fail_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                } else if broken {
                    self.fail_h3(ErrorCode::H3_FRAME_ERROR);
                } else if decreased {
                    self.fail_h3(ErrorCode::H3_ID_ERROR);
                }
                self.max_push_id = Some(id);
                identifier(MAX_PUSH_ID)
            }
            6 => {
                self.fail_h3(if broken {
                    ErrorCode::H3_FRAME_ERROR
                } else {
                    ErrorCode::H3_ID_ERROR
                });
                identifier(CANCEL_PUSH)
            }
            7 => {
                self.fail_h3(ErrorCode::H3_FRAME_UNEXPECTED);
                let frame_type = [DATA, HEADERS, PUSH_PROMISE, 0x02, 0x06, 0x08, 0x09];
                frame(frame_type[(id % 7) as usize], &[0; 2])
            }
            // Of a type that is reserved for this, or unknown.
            8 | 9 => frame(0x21 + 0x1f * (id % 1000), input.bytes(3)),
            _ => frame(0x4242, input.bytes(70)),
        }
    }

    /// The instruction for the encoder stream that `input` describes.
    fn encoder_instruction(&mut self, input: &mut Input<'_>) -> Vec<u8> {
        let kind = input.byte() % 6;
        let index = u64::from(input.byte());
        let length = usize::from(input.byte());
        let mut value = prefixed(0, 7, length as u64);
        value.resize(value.len() + length, b'v');
        let table = &mut self.table;
        let (fits, mut octets) = match kind {
            0 => {
                let capacity = index * 24;
                let fits = capacity <= TABLE_CAPACITY;
                if fits {
                    table.capacity = capacity;
                    table.shrink_to(capacity);
                }
                return self.instruct(fits, prefixed(0x20, 5, capacity));
            }
            1 => {
                let place = table.relative(index % 8);
                let entry = place.map(|place| (table.entries[place], table.names[place]));
                let fits =
                    entry.is_some_and(|(size, name)| table.insert(name, size as usize - 32 - name));
                return self.instruct(fits, prefixed(0, 5, index % 8));
            }
            2 => {
                let (index, name) = STATIC_NAMES[(index % 3) as usize];
                (table.insert(name, length), prefixed(0xc0, 6, index))
            }
            3 => {
                let name = table.relative(index % 8).map(|place| table.names[place]);
                let fits = name.is_some_and(|name| table.insert(name, length));
                (fits, prefixed(0x80, 6, index % 8))
            }
            _ => {
                let name = index as usize % 40 + 1;
                let mut octets = prefixed(0x40, 5, name as u64);
                octets.resize(octets.len() + name, b'n');
                (table.insert(name, length), octets)
            }
        };
        octets.extend(value);
        self.instruct(fits, octets)
    }

    fn instruct(&mut self, fits: bool, octets: Vec<u8>) -> Vec<u8> {
        if fits {
            let inserts = self.table.inserts;
            let before = self.blocked.len();
            self.blocked.retain(|required| *required > inserts);
            self.read(before - self.blocked.len());
        } else {
            self.fail(QPACK_ENCODER_STREAM_ERROR);
        }
        octets
    }

    /// The endpoint decodes the sections of `requests`: it acknowledges those
    /// that refer to the table, and cancels the streams, since each task drops
    /// the reader after the head.
    fn read(&mut self, requests: usize) {
        if self.held.is_some() {
            self.read += 2 * requests;
        }
    }

    /// The instruction for the decoder stream that `input` describes. The
    /// endpoint sends no section, so there is nothing to acknowledge.
    fn decoder_instruction(&mut self, input: &mut Input<'_>) -> Vec<u8> {
        let kind = input.byte() % 4;
        let number = input.var_int().get();
        match kind {
            0 => {
                self.fail(QPACK_DECODER_STREAM_ERROR);
                prefixed(0x80, 7, number)
            }
            1 => {
                self.fail(QPACK_DECODER_STREAM_ERROR);
                prefixed(0, 6, number)
            }
            _ => prefixed(0x40, 6, number),
        }
    }

    /// A request, whose section refers to the newest of the entries it needs.
    fn request(&mut self, input: &mut Input<'_>) -> Vec<u8> {
        let ahead = u64::from(input.byte() % 24);
        let required = if ahead > 20 {
            0
        } else {
            self.table.inserts + ahead
        };
        let mut section = if required == 0 {
            vec![0]
        } else {
            // RFC 9204 §4.5.1.1
            prefixed(0, 8, required % (2 * (TABLE_CAPACITY / 32)) + 1)
        };
        // The Base is the Required Insert Count; GET, https, / and an
        // authority of one octet.
        section.extend([0, 0xd1, 0xd7, 0xc1, 0x50, 1, b'a']);
        if required != 0 {
            section.push(0x80);
        }
        if required > self.table.inserts {
            self.blocked.push(required);
            if self.blocked.len() > BLOCKED_STREAMS {
                self.fail(QPACK_DECOMPRESSION_FAILED);
            }
        } else {
            if required != 0 && self.table.entries.is_empty() {
                self.fail(QPACK_DECOMPRESSION_FAILED);
            }
            self.read(1);
        }
        frame(HEADERS, &section)
    }
}

/// Writes `octets` in two parts, the first of `cut` octets.
fn write(endpoint: &mut Endpoint<Choices>, stream: &MemorySendStream, octets: &[u8], cut: u8) {
    let (first, rest) = octets.split_at(usize::from(cut).min(octets.len()));
    stream.write(first);
    if !first.is_empty() {
        endpoint.settle();
    }
    stream.write(rest);
}

/// Opens the critical streams of the endpoint, the decoder stream last and
/// with room for a few octets only.
fn hold_decoder_stream(
    endpoint: &mut Endpoint<Choices>,
    own: &MemoryLayer,
    peer: &mut Peer,
    room: u8,
) {
    own.limit_unidirectional_streams(2);
    endpoint.settle();
    own.limit_next_write(usize::from(room) + 1);
    own.limit_unidirectional_streams(3);
    endpoint.settle();
    while let Some(stream) = peer.layer.accept_unidirectional() {
        peer.held = Some(stream);
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let (client, server) = memory_layers();
    let options = input.byte();
    let (role, own, other) = if options & 1 == 0 {
        (Role::Server, server, client)
    } else {
        (Role::Client, client, server)
    };
    let driver =
        ConnectionDriver::<Choices>::with_config(own.clone(), role, ConnectionConfig::default());
    let mut endpoint = Endpoint::new(own.clone(), driver);
    let mut peer = Peer {
        role,
        layer: other,
        expected: Expected::Alive,
        streams: Vec::new(),
        replies: Vec::new(),
        control: None,
        encoder: None,
        decoder: None,
        settings: false,
        goaway: None,
        max_push_id: None,
        table: Table::default(),
        blocked: Vec::new(),
        held: None,
        cancelled: 0,
        read: 0,
    };
    if options & 2 != 0 {
        hold_decoder_stream(&mut endpoint, &own, &mut peer, options >> 4);
    }
    // One task accepts, and each request gets a task that reads its head.
    let requests = Rc::new(RefCell::new(Vec::new()));
    if role == Role::Server {
        let handle = endpoint.handle.clone();
        let requests = requests.clone();
        endpoint.spawn(async move {
            while let Ok(request) = handle.accept_request().await {
                requests.borrow_mut().push(request);
            }
        });
    }
    let acceptors = endpoint.waiting();
    // How many requests gave neither a head nor a malformed one.
    let failed = Rc::new(Cell::new(0));

    while !input.is_empty() && endpoint.end.is_none() {
        let operation = input.byte();
        let cut = input.byte();
        match operation % 16 {
            0 => peer.open_critical(0),
            1 => peer.open_critical(2),
            2 => peer.open_critical(3),
            3..=5 => {
                if let Some(stream) = peer.control.clone() {
                    let octets = peer.control_frame(&mut input);
                    write(&mut endpoint, &stream, &octets, cut);
                }
            }
            6..=8 => {
                if let Some(stream) = peer.encoder.clone() {
                    let octets = peer.encoder_instruction(&mut input);
                    write(&mut endpoint, &stream, &octets, cut);
                }
            }
            9 => {
                if let Some(stream) = peer.decoder.clone() {
                    let octets = peer.decoder_instruction(&mut input);
                    write(&mut endpoint, &stream, &octets, cut);
                }
            }
            10 | 11 => {
                let streams = peer.layer.open_bidirectional();
                if role == Role::Client {
                    // RFC 9114 §6.1: none is negotiated.
                    peer.fail_h3(ErrorCode::H3_STREAM_CREATION_ERROR);
                    streams.send.write(&frame(HEADERS, &[]));
                } else {
                    let octets = peer.request(&mut input);
                    write(&mut endpoint, &streams.send, &octets, cut);
                }
                peer.streams.push(streams.send);
                peer.replies.push(streams.receive);
            }
            12 => match cut % 4 {
                0 => {
                    peer.open(1);
                    peer.fail_h3(if role == Role::Server {
                        ErrorCode::H3_STREAM_CREATION_ERROR
                    } else {
                        ErrorCode::H3_ID_ERROR
                    });
                }
                _ => {
                    let stream = peer.open(0x21 + 0x1f * u64::from(input.byte()));
                    stream.write(input.bytes(4));
                    endpoint.settle();
                    if endpoint.end.is_none() {
                        assert_eq!(stream.stopped(), Some(ErrorCode::H3_STREAM_CREATION_ERROR));
                    }
                }
            },
            // Streams that start with a frame no request starts with, which
            // the endpoint refuses, and cancels for the encoder.
            13 if role == Role::Server => {
                for _ in 0..cut {
                    let streams = peer.layer.open_bidirectional();
                    streams.send.write(&frame(0x4242, &[]));
                    drop(streams);
                    if peer.held.is_some() {
                        peer.cancelled += 1;
                    }
                }
            }
            14 => {
                let critical = [&peer.control, &peer.encoder, &peer.decoder];
                let Some(stream) = critical[usize::from(cut % 3)].clone() else {
                    continue;
                };
                peer.fail_h3(ErrorCode::H3_CLOSED_CRITICAL_STREAM);
                if cut & 0x80 == 0 {
                    stream.end();
                } else {
                    let mut stream = stream;
                    stream.reset(ErrorCode::H3_NO_ERROR);
                }
            }
            15 if cut & 0x80 != 0 => {
                // Anything at all, on any stream or a new one.
                peer.expected = Expected::Unknown;
                let number = usize::from(input.byte());
                let stream = match peer.streams.get(number) {
                    Some(stream) => stream.clone(),
                    None if number.is_multiple_of(2) => peer.layer.open_bidirectional().send,
                    None => peer.layer.open_unidirectional(),
                };
                stream.write(input.bytes(usize::from(cut & 0x1f)));
                match cut & 0x60 {
                    0x20 => stream.end(),
                    0x40 => {
                        let mut stream = stream.clone();
                        stream.reset(ErrorCode::H3_NO_ERROR);
                    }
                    _ => {}
                }
                peer.streams.push(stream);
            }
            _ => {
                if let Some(held) = peer.held.take() {
                    held.grant_write(usize::MAX);
                }
            }
        }
        endpoint.settle();
        loop {
            let accepted = core::mem::take(&mut *requests.borrow_mut());
            if accepted.is_empty() {
                break;
            }
            for mut request in accepted {
                let failed = failed.clone();
                endpoint.spawn(async move {
                    let head = request.receive.next_frame::<RequestStreamFrame<_>>().await;
                    // The entry it refers to can repeat a pseudo-header.
                    if !matches!(
                        head,
                        Ok(Some(RequestStreamFrame::Headers(_)))
                            | Err(ReadRequestStreamError::Malformed { .. })
                    ) {
                        failed.set(failed.get() + 1);
                    }
                });
            }
            endpoint.settle();
        }
        if peer.cancelled + peer.read > DECODER_BACKLOG {
            // How many of them the write that is held up took is not modelled.
            peer.expected = Expected::Unknown;
        }
        if peer.cancelled > 2 * DECODER_BACKLOG {
            // The step before left the connection open, and this one sent
            // nothing else.
            let Some(ConnectionEnd::Failed { error }) = &endpoint.end else {
                panic!("the instructions pile up: {:?}", endpoint.end);
            };
            assert_eq!(error.code(), ErrorCode::H3_EXCESSIVE_LOAD);
        }
        match (peer.expected, &endpoint.end) {
            (Expected::Alive, end) => {
                assert_eq!(*end, None);
                assert_eq!(failed.get(), 0, "a section that is well-formed");
                assert_eq!(endpoint.waiting(), acceptors + peer.blocked.len());
            }
            (Expected::Failed(code), Some(ConnectionEnd::Failed { error })) => {
                assert_eq!(error.code().value().get(), code, "{error:?}");
            }
            (Expected::Failed(code), end) => panic!("no failure with {code:#x}: {end:?}"),
            (Expected::Unknown, _) => {}
        }
    }
    if endpoint.end.is_some() {
        assert_eq!(endpoint.waiting(), 0, "the end wakes every task");
    }
});
