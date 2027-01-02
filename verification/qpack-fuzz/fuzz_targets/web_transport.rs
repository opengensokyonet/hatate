//! Fuzz what the peer of a WebTransport session sends: the capsules on the
//! CONNECT stream, cut and joined in any way, its response, and data streams of
//! this session and of others, before and after the session is established. One
//! real endpoint runs the session in either role, and an application that
//! opens streams, reads capsules in part, drops waits, capsules, and the
//! reader, and ends the session.
//!
//! An independent reading of the capsules says what the application is told and
//! how the session ends, and a model of the data streams which of them are
//! held, given to the application, or refused. After arbitrary bytes on another
//! stream the endpoint only has to end well or go on.
#![no_main]

#[path = "web_transport/application.rs"]
mod application;
mod hostile;
#[path = "web_transport/model.rs"]
mod model;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use application::{Common, Ended, Outcome, Writer, client, command, content, server};
use hatate_connection::{
    ConnectionConfig, ConnectionCore, Http, LayerChoices,
    error::ConnectionEnd,
    quic::{ResetStream as _, StreamIdentity as _},
    test_support::{
        MemoryBidirectionalStream, MemoryLayer, MemoryReceiveStream, MemorySendStream,
        memory_layers,
    },
};
use hatate_connection_web_transport::Config;
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_web_transport::{WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE};
use hostile::{Endpoint, Input, Shared, field_lines, frame, var_int};
use libfuzzer_sys::fuzz_target;
use model::{End, Ending};
use nitori_hetero::list::list;

struct Selected;
hatate_connection::composition!(
    impl for Selected: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        hatate_connection_web_transport::Part,
    ]
);

type Connection = Shared<Selected>;

/// The streams that are held before the session is established, by default.
const EARLY: usize = 4;
const STREAMS: usize = 16;

/// Where the session is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Before,
    Established,
    Over,
}

/// What became of a data stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Held,
    Given,
    Refused(ErrorCode),
    /// The session was established and over at once.
    GivenOrGone,
}

/// A data stream of the peer.
struct DataStream {
    send: MemorySendStream,
    /// Of a bidirectional stream.
    receive: Option<MemoryReceiveStream>,
    id: u64,
    session: u64,
    octets: u64,
    /// How the peer ended it, by FIN or not.
    end: Option<bool>,
    fate: Fate,
}

struct Peer {
    /// Of the endpoint.
    role: Role,
    layer: MemoryLayer,
    common: Rc<Common>,
    connect: Option<MemoryBidirectionalStream>,
    /// The number of the CONNECT stream.
    id: u64,
    phase: Phase,
    /// Whether the session was ever established.
    established: bool,
    /// How the application is told that there is no session.
    refusal: Option<Outcome>,
    /// The response had a field that it must not have.
    prohibited: bool,
    /// The application, or its response, ended the session.
    local: bool,
    bidirectional: u64,
    streams: Vec<DataStream>,
    failed: Option<ErrorCode>,
    unknown: bool,
}

impl Peer {
    /// Whether the stream `session` may still ask for a session.
    fn may_be_session(&self, session: u64) -> bool {
        if self.connect.is_some() && session == self.id {
            return self.phase != Phase::Over;
        }
        // The endpoint opens no other request, and the peer's others are
        // data streams.
        self.role == Role::Server && session / 4 >= self.bidirectional
    }

    /// Where a stream goes when its header is read.
    fn arrive(&self, session: u64) -> Fate {
        let ours = self.connect.is_some() && session == self.id;
        if ours && self.phase == Phase::Established {
            Fate::Given
        } else if !self.may_be_session(session) {
            Fate::Refused(WT_SESSION_GONE)
        } else if self.held() >= EARLY {
            Fate::Refused(WT_BUFFERED_STREAM_REJECTED)
        } else {
            Fate::Held
        }
    }

    fn held(&self) -> usize {
        self.streams
            .iter()
            .filter(|stream| stream.fate == Fate::Held)
            .count()
    }

    /// Follows the session to `phase`.
    fn advance(&mut self, phase: Phase, at_once: bool) {
        self.phase = phase;
        for place in 0..self.streams.len() {
            let session = self.streams[place].session;
            if self.streams[place].fate != Fate::Held {
                continue;
            }
            let ours = self.connect.is_some() && session == self.id;
            self.streams[place].fate = if ours && at_once {
                Fate::GivenOrGone
            } else if ours && phase == Phase::Established {
                Fate::Given
            } else if self.may_be_session(session) {
                Fate::Held
            } else {
                Fate::Refused(WT_SESSION_GONE)
            };
        }
    }

    /// Follows the session, and compares what the endpoint did.
    fn check(&mut self, endpoint: &Endpoint<Selected>) {
        if self.unknown {
            return;
        }
        if let Some(code) = self.failed {
            let Some(ConnectionEnd::Failed { error }) = &endpoint.end else {
                panic!("no failure with {code:?}: {:?}", endpoint.end);
            };
            assert_eq!(error.code(), code, "{error:?}");
            return;
        }
        assert_eq!(endpoint.end, None);
        let outcome = self.common.outcome.get();
        let reader_dropped = self.common.reader_dropped.get();
        let mut ended = outcome.is_some();
        if self.established {
            let reading = model::read(&self.common.content.borrow(), self.common.end.get());
            if !self.local && !reader_dropped {
                assert_eq!(*self.common.events.borrow(), reading.events);
                let expected = reading.ending.map(|ending| match ending {
                    Ending::Closed { .. } => Outcome::Closed,
                    Ending::Malformed(fault) => Outcome::Malformed(fault),
                    Ending::Reset => Outcome::ReadFailed,
                });
                assert_eq!(outcome, expected, "{reading:?}");
            } else if !self.local {
                assert!(reading.events.starts_with(&self.common.events.borrow()));
            }
            let over = self.local || reading.closed || reading.ending.is_some();
            ended |= reader_dropped && (self.local || reading.ending.is_some());
            if !ended {
                assert!(self.common.driving.get(), "driver stays alive while open");
            }
            let at_once = self.phase == Phase::Before;
            self.advance(
                if over {
                    Phase::Over
                } else {
                    Phase::Established
                },
                over && at_once,
            );
            if !self.local {
                self.check_connect(&reading);
            }
        } else {
            assert_eq!(outcome, self.refusal);
            if self.prohibited && self.common.end.get().is_none() {
                // The response is malformed (RFC 9114 §4.1.2).
                let connect = self.connect.as_ref().expect("it had a response");
                assert_eq!(connect.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
            }
            self.advance(
                if outcome.is_some() {
                    Phase::Over
                } else {
                    self.phase
                },
                false,
            );
        }
        if ended {
            // After a close of this endpoint the driver, and nothing else, waits
            // for the peer to end the stream (draft §6).
            let waits = self.common.closed.get() && self.common.end.get().is_none();
            assert_eq!(self.common.driving.get(), waits, "whether the driver waits");
            assert_eq!(
                endpoint.waiting(),
                usize::from(waits),
                "the end wakes every other task"
            );
        }
        for stream in &self.streams {
            self.check_stream(stream);
        }
    }

    /// How the endpoint ends the CONNECT stream.
    fn check_connect(&self, reading: &model::Reading) {
        let connect = self.connect.as_ref().expect("there is a session");
        connect.receive.read_available();
        let (own, stopped) = match reading.ending {
            None => {
                assert_eq!(connect.receive.reset_code(), None);
                if self.common.end.get().is_none() {
                    assert_eq!(connect.send.stopped(), None);
                }
                return;
            }
            // It ended its side when it read the close.
            Some(Ending::Reset) if reading.closed => {
                assert!(connect.receive.finished());
                return;
            }
            Some(Ending::Reset) => (Some(WT_SESSION_GONE), None),
            Some(Ending::Malformed(_)) => (
                Some(ErrorCode::H3_MESSAGE_ERROR),
                Some(ErrorCode::H3_MESSAGE_ERROR),
            ),
            Some(Ending::Closed { trailing }) => {
                assert!(
                    connect.receive.finished()
                        || trailing
                            && connect.receive.reset_code() == Some(ErrorCode::H3_MESSAGE_ERROR)
                );
                if trailing && self.common.end.get().is_none() {
                    assert_eq!(connect.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
                }
                return;
            }
        };
        assert_eq!(connect.receive.reset_code(), own);
        if self.common.end.get().is_none() {
            assert_eq!(connect.send.stopped(), stopped);
        }
    }

    fn check_stream(&self, stream: &DataStream) {
        let streams = self.common.streams.borrow();
        let got = streams.get(&stream.id);
        match stream.fate {
            Fate::Held | Fate::Refused(_) => assert!(got.is_none(), "it was given"),
            Fate::GivenOrGone => {}
            Fate::Given => {
                let got = got.expect("the stream was given");
                match self.phase {
                    // The application opened it, and reads nothing yet.
                    Phase::Before => assert!(got.end.is_none() && got.octets == 0),
                    Phase::Established => {
                        let end = stream.end.map(|finished| {
                            if finished {
                                Ended::Finished
                            } else {
                                Ended::Reset(ErrorCode::H3_NO_ERROR)
                            }
                        });
                        assert_eq!(got.end, end);
                        if stream.end != Some(false) {
                            assert_eq!(got.octets, stream.octets);
                        }
                    }
                    Phase::Over if stream.end.is_none() => {
                        assert_eq!(got.end, Some(Ended::Gone));
                    }
                    Phase::Over => assert!(got.end.is_some()),
                }
            }
        }
        if stream.end.is_some() {
            return;
        }
        let gone = self.phase == Phase::Over;
        let code = match stream.fate {
            Fate::Refused(code) => Some(code),
            Fate::Given | Fate::GivenOrGone if gone => Some(WT_SESSION_GONE),
            _ => None,
        };
        assert_eq!(stream.send.stopped(), code, "{:?}", stream.fate);
        if let (Fate::Refused(code), Some(receive)) = (stream.fate, &stream.receive) {
            assert_eq!(receive.reset_code(), Some(code));
        }
    }
}

/// Writes `octets` in two parts, the first of `cut` octets.
fn write(endpoint: &mut Endpoint<Selected>, stream: &MemorySendStream, octets: &[u8], cut: usize) {
    let (first, rest) = octets.split_at(cut.min(octets.len()));
    stream.write(first);
    if !first.is_empty() {
        endpoint.settle();
    }
    stream.write(rest);
}

/// A capsule, mostly one that the session knows.
fn capsule(input: &mut Input<'_>) -> Vec<u8> {
    let kind = input.byte();
    let length = usize::from(input.byte());
    match kind & 0x0f {
        0..=2 => {
            let mut value = vec![0, 0, 0, kind >> 4];
            // The longest message is of 1024 octets.
            let length = if length < 0xf0 { length } else { length + 777 };
            value.resize(4 + length, b'm');
            match kind >> 4 {
                0x0c => value.truncate(3),
                // Not UTF-8.
                0x0d => value.push(0xff),
                0x0e => value.extend("é".bytes()),
                _ => {}
            }
            frame(0x2843, &value)
        }
        3 | 4 => frame(0x78ae, if kind < 0xf0 { &[] } else { &[0] }),
        5 | 6 => frame(0x190b_4d38 + u64::from(kind >> 4), &vec![1; length % 9]),
        // A length that the peer never sends all of.
        7 => [var_int(0x17), var_int(1 << 40)].concat(),
        _ => frame(u64::from(kind >> 4), input.bytes(length % 80)),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let options = input.byte();
    let (client_layer, server_layer) = memory_layers();
    let (role, own, layer) = if options & 1 == 0 {
        (Role::Server, server_layer, client_layer)
    } else {
        (Role::Client, client_layer, server_layer)
    };
    let driver = ConnectionCore::<Selected>::with_settings(
        own.clone(),
        role,
        ConnectionConfig::default(),
        hatate_connection::protocol::PartLocals(list![
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            hatate_connection_datagram::Config::enabled(),
            Config::enabled(),
        ]),
    )
    .unwrap();
    let mut endpoint = Endpoint::new(own, driver);
    let count = usize::from(input.byte() % 32);
    let common = Rc::new(Common {
        spawner: endpoint.spawner.clone(),
        script: RefCell::new(input.bytes(count).iter().copied().collect()),
        content: RefCell::default(),
        end: Cell::new(None),
        responses: RefCell::default(),
        events: RefCell::default(),
        outcome: Cell::new(None),
        reader_dropped: Cell::new(false),
        driving: Cell::new(false),
        closed: Cell::new(false),
        writer: RefCell::new(None),
        session: RefCell::new(None),
        streams: RefCell::default(),
        arbitrary: RefCell::default(),
    });
    let control = layer.open_unidirectional();
    control.write(&var_int(0));
    // Extended CONNECT, which a server ignores, HTTP Datagrams and
    // WebTransport.
    let settings = [&[8, 1, 0x33, 1][..], &var_int(0x20b8_933b), &[1]].concat();
    control.write(&frame(
        4,
        &settings[if role == Role::Server { 2 } else { 0 }..],
    ));
    endpoint.settle();
    let mut peer = Peer {
        role,
        layer,
        common: common.clone(),
        connect: None,
        id: 0,
        phase: Phase::Before,
        established: false,
        refusal: None,
        prohibited: false,
        local: false,
        bidirectional: 0,
        streams: Vec::new(),
        failed: None,
        unknown: false,
    };
    if role == Role::Server {
        endpoint.spawn(server(endpoint.handle.clone(), common.clone()));
    } else {
        endpoint.spawn(client(endpoint.handle.clone(), common.clone()));
    }
    // What is spawned holds the spawner, until it runs.
    endpoint.settle();
    if role == Role::Client {
        peer.connect = peer.layer.accept_bidirectional();
        assert!(peer.connect.is_some(), "a request was sent");
    }

    while !input.is_empty() && endpoint.end.is_none() {
        let operation = input.byte();
        let cut = usize::from(input.byte());
        let open = common.end.get().is_none();
        match operation & 0x0f {
            0 if role == Role::Server && peer.connect.is_none() => {
                let stream = peer.layer.open_bidirectional();
                peer.id = peer.bidirectional * 4;
                peer.bidirectional += 1;
                let mut section = vec![0, 0];
                section.extend(field_lines([
                    (":method", "CONNECT"),
                    (":protocol", "webtransport-h3"),
                    (":scheme", "https"),
                    (":authority", "a"),
                    (":path", "/"),
                ]));
                write(&mut endpoint, &stream.send, &frame(1, &section), cut);
                peer.connect = Some(stream);
            }
            // The application opens a stream, also before there is a response.
            0 if peer.streams.len() < STREAMS && common.session.borrow().is_some() => {
                endpoint.spawn(application::open(common.clone()));
                endpoint.settle();
                let Some(stream) = peer.layer.accept_bidirectional() else {
                    // The phase is not followed after arbitrary bytes.
                    assert!(peer.unknown || peer.phase == Phase::Over);
                    continue;
                };
                let header = [var_int(0x41), var_int(peer.id)].concat();
                let sent = stream.receive.read_available();
                // Arbitrary bytes can have been a session of their own.
                assert!(peer.unknown || sent == header, "{sent:?}");
                peer.streams.push(DataStream {
                    id: stream.send.stream_id().get().get(),
                    send: stream.send,
                    receive: Some(stream.receive),
                    session: peer.id,
                    octets: 0,
                    end: None,
                    fate: Fate::Given,
                });
            }
            1 => {
                let statuses = [200, 200, 103, 404, 204];
                let status = statuses[usize::from(operation >> 4) % statuses.len()];
                if peer.phase != Phase::Before || peer.connect.is_none() || peer.established {
                    continue;
                }
                if role == Role::Server {
                    common.respond(Some(status));
                    peer.established = status == 200;
                    if status == 404 {
                        peer.refusal = Some(Outcome::Rejected);
                    }
                } else if open {
                    let text = status.to_string();
                    let mut lines = vec![(":status", text.as_str())];
                    let prohibited = cut & 0x80 != 0;
                    if prohibited {
                        lines.push(("content-length", "0"));
                    }
                    let section = [vec![0, 0], field_lines(lines)].concat();
                    let connect = peer.connect.as_ref().unwrap().send.clone();
                    write(&mut endpoint, &connect, &frame(1, &section), cut & 0x7f);
                    peer.established = status == 200 && !prohibited;
                    if prohibited && status == 200 {
                        peer.refusal = Some(Outcome::NoResponse);
                        peer.prohibited = true;
                    } else if status != 200 && status != 103 {
                        peer.refusal = Some(Outcome::Rejected);
                    }
                }
            }
            // Capsules, or anything at all in their place.
            2..=7 => {
                let Some(connect) = &peer.connect else {
                    continue;
                };
                if !open || role == Role::Client && !peer.established {
                    continue;
                }
                let octets = match operation & 0x0f {
                    7 => {
                        let count = usize::from(operation >> 4);
                        input.bytes(count).to_vec()
                    }
                    _ => capsule(&mut input),
                };
                common.content.borrow_mut().extend(&octets);
                let connect = connect.send.clone();
                // Over two DATA frames.
                let split = usize::from(input.byte()).min(octets.len());
                let (first, second) = octets.split_at(split);
                let frames = [frame(0, first), frame(0, second)].concat();
                write(&mut endpoint, &connect, &frames, cut);
            }
            8 | 9 => {
                let Some(connect) = &mut peer.connect else {
                    continue;
                };
                if !open {
                    continue;
                }
                if role == Role::Client && !peer.established {
                    peer.refusal.get_or_insert(Outcome::NoResponse);
                }
                if operation & 0x0f == 8 {
                    common.end.set(Some(End::Finished));
                    connect.send.end();
                } else {
                    common.end.set(Some(End::Reset));
                    if !peer.established {
                        // Nothing read it, and it is lost.
                        common.content.borrow_mut().clear();
                    }
                    connect.send.reset(ErrorCode::H3_NO_ERROR);
                }
            }
            10 | 11 if peer.streams.len() < STREAMS => {
                let (stream_type, send, receive, id) = if operation & 1 == 0 {
                    let send = peer.layer.open_unidirectional();
                    (0x54, send.clone(), None, send.stream_id())
                } else {
                    let stream = peer.layer.open_bidirectional();
                    peer.bidirectional += 1;
                    let id = stream.send.stream_id();
                    (0x41, stream.send, Some(stream.receive), id)
                };
                let choice = input.byte();
                let session = match choice & 0x0f {
                    0..=9 => peer.id,
                    10..=14 => u64::from(choice >> 4) * 4,
                    _ => u64::from(choice >> 4),
                };
                let mut header = Vec::new();
                if operation & 0x80 != 0 && role == Role::Server && receive.is_some() {
                    // Only the first frame may be the signal (draft §4.3),
                    // whether preceded by a reserved or an unknown frame.
                    let prefix = if choice & 0x80 == 0 { 0x21 } else { 0x2a };
                    header.extend(frame(prefix, &[]));
                    peer.failed = Some(ErrorCode::H3_FRAME_UNEXPECTED);
                }
                header.extend(var_int(stream_type));
                header.extend(var_int(session));
                if !session.is_multiple_of(4) && peer.failed.is_none() {
                    peer.failed = Some(ErrorCode::H3_ID_ERROR);
                }
                write(&mut endpoint, &send, &header, cut);
                // The number of this stream is no request any more, and what
                // waited for one goes first.
                peer.advance(peer.phase, false);
                let fate = peer.arrive(session);
                peer.streams.push(DataStream {
                    send,
                    receive,
                    id: id.get().get(),
                    session,
                    octets: 0,
                    end: None,
                    fate,
                });
            }
            12 | 13 => {
                let count = peer.streams.len().max(1);
                let Some(stream) = peer.streams.get_mut(usize::from(operation >> 4) % count) else {
                    continue;
                };
                if stream.end.is_some() {
                    continue;
                }
                if operation & 1 == 0 {
                    let start = stream.octets;
                    stream.octets += cut as u64;
                    let octets: Vec<u8> = (start..stream.octets).map(content).collect();
                    stream.send.write(&octets);
                } else {
                    stream.end = Some(cut & 1 == 0);
                    if cut & 1 == 0 {
                        stream.send.end();
                    } else {
                        stream.send.reset(ErrorCode::H3_NO_ERROR);
                    }
                }
            }
            14 => {
                let kind = operation >> 4 & 3;
                let writer = common.writer.borrow_mut().take();
                let Some(writer) = writer else {
                    continue;
                };
                peer.local |= kind != 3 && peer.phase == Phase::Established;
                let shared = common.clone();
                endpoint.spawn(async move {
                    let writer = match writer {
                        Writer::Server(writer) => {
                            Writer::Server(command(writer, kind, &shared).await)
                        }
                        Writer::Client(writer) => {
                            Writer::Client(command(writer, kind, &shared).await)
                        }
                    };
                    *shared.writer.borrow_mut() = Some(writer);
                });
            }
            15 => {
                // Anything at all, on another stream.
                peer.unknown = true;
                let octets = input.bytes(cut & 0x3f);
                let send = if cut & 0x40 == 0 {
                    peer.layer.open_unidirectional()
                } else {
                    peer.layer.open_bidirectional().send
                };
                let id = send.stream_id().get().get();
                common.arbitrary.borrow_mut().push(id);
                send.write(octets);
                if cut & 0x80 != 0 {
                    send.end();
                }
            }
            _ => {}
        }
        endpoint.settle();
        peer.check(&endpoint);
    }
    if endpoint.end.is_some() {
        common.respond(None);
        endpoint.settle();
        assert_eq!(endpoint.waiting(), 0, "the end wakes every task");
    }
});
