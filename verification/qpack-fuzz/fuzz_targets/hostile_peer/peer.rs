//! The peer, which keeps no rule: what it does in a step, and which ends of the
//! connection that allows.
mod critical;
mod requests;
mod streams;

use std::{
    future::Future as _,
    pin::pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    ConnectionHandle,
    quic::{
        BidirectionalStream, DatagramLayer as _, QuicLayer as _, ResetStream as _,
        StopSending as _, StreamIdentity as _,
    },
    test_support::{MemoryLayer, MemoryReceiveStream, MemorySendStream},
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use sakuya_var_int::VarInt;

use crate::{
    application::{self, Common, Connection, GIVEN_UP, Kind, Writer},
    codes::{
        self, Expected, H3_DATAGRAM_ERROR, QPACK_DECODER_STREAM_ERROR, QPACK_DECOMPRESSION_FAILED,
        QPACK_ENCODER_STREAM_ERROR,
    },
    hostile::{Endpoint, Input, field_lines, frame, prefixed, table::Table, var_int},
    memory,
};

const DATA: u64 = 0x00;
const HEADERS: u64 = 0x01;
const CANCEL_PUSH: u64 = 0x03;
const SETTINGS: u64 = 0x04;
const PUSH_PROMISE: u64 = 0x05;
const GOAWAY: u64 = 0x07;
const MAX_PUSH_ID: u64 = 0x0d;
const WT_SIGNAL: u64 = 0x41;
const WT_STREAM: u64 = 0x54;

const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const H3_DATAGRAM: u64 = 0x33;
const WT_ENABLED: u64 = 0x20b8_933b;

/// SETTINGS_QPACK_BLOCKED_STREAMS of the endpoint.
const BLOCKED_STREAMS: usize = 16;
/// What the endpoint holds of the field sections that the peer neither
/// acknowledges nor cancels: 1024 of them, each with its references. One took
/// 257 octets when it was measured.
const UNACKNOWLEDGED: usize = 1024 * 288;
/// What it holds of the datagrams for requests that it does not have yet: 64 of
/// them with 64 KiB, and a record of each.
const UNCLAIMED: usize = (64 << 10) + 64 * 512;
/// With fewer instructions the endpoint does not end the connection because
/// they pile up. It takes 1024, some of them for the last requests here.
const BACKLOG: usize = 1000;
/// The peer gives up its oldest stream when it has more.
const STREAMS: usize = 64;

/// How far the peer came on a request stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// No final head yet.
    Fresh,
    Head,
    Trailers,
    /// A tunnel, or something the peer does not follow.
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    Request,
    /// A data stream of WebTransport, or one of an unknown type.
    Data,
    /// A data stream whose header still lacks the identifier of its session.
    Sessionless,
    /// A bidirectional stream that has carried nothing yet.
    Silent,
}

struct Stream {
    id: u64,
    send: Option<MemorySendStream>,
    receive: Option<MemoryReceiveStream>,
    purpose: Purpose,
    state: State,
    /// The last frame is not whole.
    midway: bool,
    /// The Required Insert Count of its last section.
    required: u64,
}

/// A unidirectional stream of the endpoint.
struct Taken {
    stream: MemoryReceiveStream,
    kind: Option<u8>,
}

impl Taken {
    /// Whether it is the control stream or one of QPACK.
    fn is_critical(&self) -> bool {
        matches!(self.kind, Some(0 | 2 | 3))
    }
}

pub struct Peer {
    /// Of the endpoint.
    role: Role,
    layer: MemoryLayer,
    /// The layer of the endpoint, for the credit that the peer gives.
    own: MemoryLayer,
    handle: ConnectionHandle<Connection>,
    common: Rc<Common>,
    pub expected: Expected,
    streams: Vec<Stream>,
    taken: Vec<Taken>,
    /// The streams that the peer gave up, until the endpoint ends them.
    stopped_streams: Vec<MemoryReceiveStream>,
    /// How many streams the peer opened while the application accepts none.
    pub unaccepted: usize,
    /// How many streams and sections there were: the endpoint can have an
    /// instruction for each on its decoder stream.
    told: usize,
    control: Option<MemorySendStream>,
    encoder: Option<MemorySendStream>,
    decoder: Option<MemorySendStream>,
    /// The decoder stream of the endpoint, while it cannot write there.
    held: Option<MemoryReceiveStream>,
    settings: bool,
    /// They enable WebTransport, which lets a server open bidirectional
    /// streams (RFC 9114 §6.1).
    web_transport: bool,
    goaway: Option<u64>,
    max_push_id: Option<u64>,
    table: Table,
    /// A section referred to the table.
    references: bool,
    /// What the sections can wait for on the streams that are no more in
    /// `streams`: the peer ended them, and does not reset them any more.
    left: Vec<u64>,
    /// The highest request stream that was opened.
    last_request: u64,
    /// A datagram can have been for a stream that is yet to come.
    early_datagrams: bool,
    /// The request that can be a session.
    session: u64,
    /// How many streams of each direction the endpoint may open.
    credit: Option<u64>,
    /// The peer stopped a critical stream, which the endpoint finds out when it
    /// writes there again.
    stopped: bool,
    /// The peer closed the connection.
    pub closed: bool,
    /// The application did.
    pub closed_here: bool,
    /// A request that keeps the rules is answered.
    pub answers: bool,
}

impl Peer {
    pub fn new(
        role: Role,
        layer: MemoryLayer,
        own: MemoryLayer,
        handle: ConnectionHandle<Connection>,
        common: Rc<Common>,
    ) -> Self {
        Self {
            role,
            layer,
            own,
            handle,
            common,
            expected: Expected::default(),
            streams: Vec::new(),
            taken: Vec::new(),
            stopped_streams: Vec::new(),
            unaccepted: 0,
            told: 0,
            control: None,
            encoder: None,
            decoder: None,
            held: None,
            settings: false,
            web_transport: false,
            goaway: None,
            max_push_id: None,
            table: Table::default(),
            references: false,
            left: Vec::new(),
            last_request: 0,
            early_datagrams: false,
            session: 0,
            credit: None,
            stopped: false,
            closed: false,
            closed_here: false,
            answers: true,
        }
    }

    /// How many streams of the peer are open that it did not give up.
    pub fn open_of_peer(&self) -> usize {
        let own = u64::from(self.role == Role::Server);
        let ids = self.streams.iter().map(|stream| stream.id);
        ids.filter(|id| id & 1 != own).count()
    }

    /// How many streams are open, or wait for the application though the peer
    /// gave them up.
    pub fn open(&self) -> usize {
        self.streams.len() + self.taken.len() + self.stopped_streams.len() + self.unaccepted
    }

    /// How many of [`Self::open`] the application did not accept: those that
    /// the peer gave up are there twice.
    pub fn not_accepted(&self) -> usize {
        self.unaccepted + self.stopped_streams.len().min(self.unaccepted)
    }

    /// The application accepts what waits, and what comes.
    pub fn go_on(&mut self) {
        self.common.pause(false);
        self.unaccepted = 0;
    }

    /// Runs the endpoint, and takes what it sent.
    pub fn settle(&mut self, endpoint: &mut Endpoint<application::Selected>) {
        loop {
            memory::running(|| endpoint.settle());
            if !self.take() {
                break;
            }
        }
        self.layer.release_unused();
        if self.held.is_some() && self.told >= BACKLOG {
            self.expected.allow_h3(ErrorCode::H3_EXCESSIVE_LOAD);
        }
        if self.references && self.table.inserts > self.table.entries.len() as u64 {
            // The entry that a section needs can be gone.
            self.expected.allow(QPACK_DECOMPRESSION_FAILED);
        }
    }

    /// Takes what the endpoint sent, and acknowledges the ends of its streams.
    /// Whether it did one.
    fn take(&mut self) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        while let Poll::Ready(Ok(datagram)) = pin!(self.layer.receive_datagram()).poll(&mut cx) {
            drop(datagram);
        }
        let mut acknowledged = false;
        while let Some(stream) = self.layer.accept_unidirectional() {
            self.taken.push(Taken { stream, kind: None });
        }
        while let Some(stream) = self.layer.accept_bidirectional() {
            let id = stream.send.stream_id().get().get();
            let octets = stream.receive.read_available();
            let purpose = if self.role == Role::Server || octets.starts_with(&[0x40, 0x41]) {
                Purpose::Data
            } else {
                self.session = id;
                self.last_request = self.last_request.max(id);
                Purpose::Request
            };
            self.told += 1;
            self.streams.push(Stream {
                id,
                send: Some(stream.send),
                receive: Some(stream.receive),
                purpose,
                state: State::Fresh,
                midway: false,
                required: 0,
            });
        }
        let alive = self.own.closed().is_none();
        self.taken.retain_mut(|taken| {
            let octets = taken.stream.read_available();
            taken.kind = taken.kind.or(octets.first().copied());
            let ended = acknowledge(&taken.stream);
            acknowledged |= ended;
            if let Some(code) = taken.stream.reset_code() {
                assert!(!alive || codes::ends_a_stream(code), "{code:?}");
            }
            assert!(
                !(alive && ended && taken.is_critical()),
                "a critical stream"
            );
            !ended
        });
        for stream in &mut self.streams {
            if let Some(receive) = &stream.receive {
                receive.read_available();
                if let Some(code) = receive.reset_code() {
                    assert!(!alive || codes::ends_a_stream(code), "{code:?}");
                }
                if acknowledge(receive) {
                    acknowledged = true;
                    stream.receive = None;
                }
            }
            if let Some(code) = stream.send.as_ref().and_then(MemorySendStream::stopped) {
                assert!(!alive || codes::ends_a_stream(code), "{code:?}");
                stream.send = None;
                // The endpoint does not wait for its section any more.
                stream.required = 0;
            }
        }
        self.streams.retain(|stream| {
            let open = stream.send.is_some() || stream.receive.is_some();
            if !open {
                self.left.push(stream.required);
            }
            open
        });
        self.stopped_streams.retain(|receive| {
            receive.read_available();
            if let Some(code) = receive.reset_code() {
                assert!(!alive || codes::ends_a_stream(code), "{code:?}");
            }
            let ended = acknowledge(receive);
            acknowledged |= ended;
            !ended
        });
        acknowledged
    }

    fn push(&mut self, stream: Stream) {
        self.told += 1;
        if stream.id.is_multiple_of(4) {
            self.last_request = self.last_request.max(stream.id);
        }
        self.unaccepted += usize::from(self.common.paused.get());
        if self.streams.len() >= STREAMS {
            let oldest = self.streams.remove(0);
            self.give_up(oldest);
        }
        self.streams.push(stream);
    }

    fn open_unidirectional(&mut self, purpose: Purpose, header: &[u8]) {
        let send = self.layer.open_unidirectional();
        send.write(header);
        self.push(Stream {
            id: send.stream_id().get().get(),
            send: Some(send),
            receive: None,
            purpose,
            state: State::Other,
            midway: false,
            required: 0,
        });
    }

    fn open_bidirectional(&mut self, purpose: Purpose) -> MemorySendStream {
        let stream = self.layer.open_bidirectional();
        let send = stream.send.clone();
        self.push(Stream {
            id: send.stream_id().get().get(),
            send: Some(stream.send),
            receive: Some(stream.receive),
            purpose,
            state: State::Fresh,
            midway: false,
            required: 0,
        });
        send
    }

    /// Lets the endpoint open its critical streams, the decoder stream last
    /// and with room for `room` octets only.
    pub fn hold_decoder_stream(
        &mut self,
        endpoint: &mut Endpoint<application::Selected>,
        room: usize,
    ) {
        self.own.limit_unidirectional_streams(2);
        self.settle(endpoint);
        self.own.limit_next_write(room + 1);
        self.own.limit_unidirectional_streams(3);
        self.settle(endpoint);
        self.held = self.taken.last().map(|taken| taken.stream.clone());
        self.limit_streams(8);
    }

    /// Lets the endpoint open `total` streams of each direction.
    pub fn limit_streams(&mut self, total: u64) {
        self.credit = Some(total);
        self.own.limit_unidirectional_streams(total);
        self.own.limit_bidirectional_streams(total);
    }

    /// Lets the endpoint open as many streams as it wants.
    pub fn lift_limits(&mut self) {
        if self.credit.is_some() {
            self.limit_streams(1 << 40);
        }
    }

    /// One of the streams, 0 the newest.
    fn pick(&mut self, input: &mut Input<'_>) -> Option<&mut Stream> {
        let count = self.streams.len();
        let back = usize::from(input.byte()) % count.max(1);
        self.streams.get_mut(count.checked_sub(back + 1)?)
    }

    /// What the peer does next.
    pub fn step(
        &mut self,
        endpoint: &mut Endpoint<application::Selected>,
        input: &mut Input<'_>,
        operation: u8,
    ) {
        match operation {
            0 | 1 => {
                if let Some(control) = self.control.clone() {
                    let octets = self.control_frame(input);
                    self.write(endpoint, &control, &octets, input);
                }
            }
            2 | 3 => {
                if let Some(encoder) = self.encoder.clone() {
                    let (octets, fits) = self.table.instruction(input);
                    if !fits {
                        self.expected.fail(QPACK_ENCODER_STREAM_ERROR);
                    }
                    self.write(endpoint, &encoder, &octets, input);
                }
            }
            4 => {
                if let Some(decoder) = self.decoder.clone() {
                    let octets = self.decoder_instruction(input);
                    self.write(endpoint, &decoder, &octets, input);
                }
            }
            5 | 6 => self.request(endpoint, input),
            7 => {
                let Some(back) = self.on_request(input) else {
                    return;
                };
                self.head(endpoint, input, back);
            }
            8 | 9 => self.data(endpoint, input),
            10 => self.capsule(endpoint, input),
            11 => self.other_frame(input),
            12 => {
                let Some(stream) = self.pick(input) else {
                    return;
                };
                let (midway, purpose) = (stream.midway, stream.purpose);
                let Some(send) = stream.send.take() else {
                    return;
                };
                send.end();
                if midway {
                    self.expected.allow_h3(ErrorCode::H3_FRAME_ERROR);
                }
                if purpose == Purpose::Silent && self.role == Role::Client {
                    // It never says what it is for: no octet came on it.
                    self.expected
                        .allow_in_step(ErrorCode::H3_STREAM_CREATION_ERROR);
                }
            }
            13 => {
                if let Some(stream) = self.pick(input)
                    && let Some(mut send) = stream.send.take()
                {
                    send.reset(ErrorCode::H3_REQUEST_CANCELLED);
                }
            }
            14 => self.stop(input),
            15 => self.unidirectional(input),
            16 => self.bidirectional(endpoint, input),
            17 | 18 => self.datagram(input),
            19 => match input.byte() % 4 {
                0 => {
                    if let Some(held) = self.held.take() {
                        held.grant_write(usize::MAX);
                    }
                }
                _ => {
                    if let Some(credit) = self.credit {
                        self.limit_streams(credit + u64::from(input.byte() % 8));
                    }
                }
            },
            20 => self.command(endpoint, input),
            21 => self.arbitrary(input),
            22 => {
                let choice = input.byte();
                if choice < 8 {
                    self.layer.close(ErrorCode::H3_NO_ERROR);
                    self.closed = true;
                } else {
                    self.own.set_datagram_send_queue_full(choice & 1 == 0);
                }
            }
            23 => self.cut_frame(input),
            _ => {
                let choice = input.byte();
                if choice < 16 {
                    let critical = [&self.control, &self.encoder, &self.decoder];
                    let Some(mut stream) = critical[usize::from(choice % 3)].clone() else {
                        return;
                    };
                    self.expected.fail_h3(ErrorCode::H3_CLOSED_CRITICAL_STREAM);
                    if choice & 8 == 0 {
                        stream.end();
                    } else {
                        stream.reset(ErrorCode::H3_NO_ERROR);
                    }
                } else {
                    self.open_critical([0, 2, 3][usize::from(choice % 3)]);
                }
            }
        }
    }

    /// Writes `octets` in two parts.
    fn write(
        &mut self,
        endpoint: &mut Endpoint<application::Selected>,
        stream: &MemorySendStream,
        octets: &[u8],
        input: &mut Input<'_>,
    ) {
        let cut = usize::from(input.byte()).min(octets.len());
        let (first, rest) = octets.split_at(cut);
        if !first.is_empty() && !rest.is_empty() {
            stream.write(first);
            self.settle(endpoint);
        } else {
            stream.write(first);
        }
        stream.write(rest);
    }

    /// The application does something of its own accord.
    fn command(&mut self, endpoint: &mut Endpoint<application::Selected>, input: &mut Input<'_>) {
        let choice = input.byte();
        match choice % 8 {
            0 => {
                let Some(writer) = self.common.writer.borrow_mut().take() else {
                    return;
                };
                let (common, kind) = (self.common.clone(), choice >> 3);
                endpoint.spawn(async move {
                    let writer = match writer {
                        Writer::Server(writer) => {
                            Writer::Server(application::command(writer, kind).await)
                        }
                        Writer::Client(writer) => {
                            Writer::Client(application::command(writer, kind).await)
                        }
                    };
                    *common.writer.borrow_mut() = Some(writer);
                });
            }
            1 | 2 => {
                endpoint.spawn(application::open(choice & 1 == 0, self.common.clone()));
            }
            3 => {
                let id = VarInt::from_u32(u32::from(choice >> 3) * 4);
                if memory::running(|| self.handle.send_goaway(GoawayId::new(id))).is_ok() {
                    self.answers &= self.role == Role::Client;
                }
            }
            4 if choice >> 3 == 0 => {
                self.closed_here = memory::running(|| self.handle.close(GIVEN_UP)).is_ok();
            }
            6 if self.common.paused.get() => self.go_on(),
            6 => self.common.pause(true),
            _ => {
                let count = usize::from(choice >> 3);
                self.common.script.borrow_mut().extend(input.bytes(count));
            }
        }
    }

    /// Anything at all, on a stream or in a datagram.
    fn arbitrary(&mut self, input: &mut Input<'_>) {
        self.expected.anything();
        // It can be a GOAWAY frame.
        self.answers &= self.role == Role::Server;
        let choice = input.byte();
        let octets = |input: &mut Input<'_>| {
            let count = usize::from(input.byte() & 0x3f);
            input.bytes(count).to_vec()
        };
        let critical = match choice % 9 {
            0..=2 => {
                let Some(stream) = self.pick(input) else {
                    return;
                };
                stream.state = State::Other;
                if let Some(send) = &stream.send {
                    send.write(&octets(input));
                }
                return;
            }
            3 => {
                self.send_datagram(&octets(input));
                return;
            }
            4 => {
                let octets = octets(input);
                self.open_unidirectional(Purpose::Data, &octets);
                return;
            }
            5 => {
                let send = self.open_bidirectional(Purpose::Request);
                send.write(&octets(input));
                return;
            }
            6 => &self.control,
            7 => &self.encoder,
            _ => &self.decoder,
        };
        if let Some(stream) = critical {
            stream.write(&octets(input));
        }
    }

    fn give_up(&mut self, stream: Stream) {
        if let Some(mut send) = stream.send {
            send.reset(GIVEN_UP);
        } else {
            self.left.push(stream.required);
        }
        if let Some(mut receive) = stream.receive {
            receive.stop_sending(GIVEN_UP);
            self.stopped_streams.push(receive);
        }
    }

    /// Gives every stream up, and tells the encoder of the endpoint. How many
    /// octets the endpoint can still hold for what the peer does not end.
    pub fn give_all_up(&mut self) -> usize {
        for stream in core::mem::take(&mut self.streams) {
            self.give_up(stream);
        }
        for taken in &mut self.taken {
            if !taken.is_critical() {
                taken.stream.stop_sending(GIVEN_UP);
            }
        }
        let mut kept = 0;
        match &self.decoder {
            Some(decoder) if !self.expected.is_arbitrary() => {
                for stream in (0..=self.last_request).step_by(4) {
                    decoder.write(&prefixed(0x40, 6, stream));
                }
            }
            _ => kept += UNACKNOWLEDGED,
        }
        if self.early_datagrams || self.expected.is_arbitrary() {
            kept += UNCLAIMED;
        }
        kept
    }

    /// A request that keeps the rules is answered, whatever else is open, and
    /// so is one whose section has to wait for the dynamic table.
    pub fn exchange(&mut self, endpoint: &mut Endpoint<application::Selected>) {
        self.common.script.borrow_mut().clear();
        self.lift_limits();
        self.settle(endpoint);
        self.exchange_one(endpoint, false);
        if endpoint.end.is_none() && self.can_block() {
            self.instruction(&[0, 170]);
            self.exchange_one(endpoint, true);
        }
    }

    /// Writes an instruction that the endpoint takes, as [`Table`] reads it.
    fn instruction(&mut self, choice: &[u8]) {
        let (octets, fits) = self.table.instruction(&mut Input(choice));
        assert!(fits);
        self.encoder.as_ref().unwrap().write(&octets);
    }

    /// Exchanges the message of the peer, whole: a request, or the response to
    /// one that the endpoint sends for it. The section refers to an entry
    /// that comes after it, if it is `blocked`.
    fn message(
        &mut self,
        endpoint: &mut Endpoint<application::Selected>,
        blocked: bool,
    ) -> Option<BidirectionalStream<MemoryReceiveStream, MemorySendStream>> {
        let required = if blocked { self.table.inserts + 1 } else { 0 };
        let section = |lines: &[(&str, &str)]| {
            let mut section = Table::required(required);
            section.push(0);
            section.extend(field_lines(lines.iter().copied()));
            if blocked {
                section.push(0x80);
            }
            frame(HEADERS, &section)
        };
        let stream = if self.role == Role::Server {
            let stream = self.layer.open_bidirectional();
            stream.send.write(&section(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
            ]));
            stream.send.end();
            Some(stream)
        } else {
            let task = application::request(self.handle.clone(), Kind::Get, self.common.clone());
            endpoint.spawn(task);
            self.settle(endpoint);
            if self.has_ended(endpoint) {
                return None;
            }
            let stream = self.streams.last().expect("no request");
            let send = stream.send.as_ref().expect("the request was given up");
            send.write(&section(&[(":status", "200")]));
            send.write(&frame(DATA, b"content"));
            send.end();
            None
        };
        self.settle(endpoint);
        stream
    }

    /// Whether the connection ended for what the peer does with the critical
    /// streams of the endpoint: it stopped one, or does not read the decoder
    /// stream, whose instructions pile up.
    fn has_ended(&self, endpoint: &Endpoint<application::Selected>) -> bool {
        (self.stopped || self.held.is_some()) && endpoint.end.is_some()
    }

    /// Blocks one stream more than the endpoint allows, which ends the
    /// connection while the application waits on all of them.
    pub fn block_too_many(&mut self, endpoint: &mut Endpoint<application::Selected>) {
        if !self.can_block() {
            return;
        }
        let mut streams = Vec::new();
        for _ in 0..BLOCKED_STREAMS {
            streams.push(self.message(endpoint, true));
            if self.has_ended(endpoint) {
                return;
            }
            assert!(endpoint.end.is_none(), "{:?}", endpoint.end);
        }
        self.expected.fail(QPACK_DECOMPRESSION_FAILED);
        self.message(endpoint, true);
    }

    /// Whether the endpoint takes a section that waits for an entry, and no
    /// other one waits.
    fn can_block(&self) -> bool {
        self.encoder.is_some() && !self.can_wait()
    }

    /// Whether a section can wait for an entry that did not come.
    pub fn can_wait(&self) -> bool {
        self.expected.is_arbitrary() || self.blocked() != 0
    }

    /// How many sections can wait for entries that did not come.
    fn blocked(&self) -> usize {
        let streams = self.streams.iter().map(|stream| stream.required);
        let sections = streams.chain(self.left.iter().copied());
        sections
            .filter(|required| *required > self.table.inserts)
            .count()
    }

    fn exchange_one(&mut self, endpoint: &mut Endpoint<application::Selected>, blocked: bool) {
        let before = self.common.exchanged.get();
        let stream = self.message(endpoint, blocked);
        if blocked && endpoint.end.is_none() {
            assert_eq!(self.common.exchanged.get(), before, "a missing entry");
            self.instruction(&[2, 1, 1]);
            self.settle(endpoint);
        }
        if self.has_ended(endpoint) {
            return;
        }
        if let Some(stream) = stream {
            assert!(stream.receive.finished(), "no response");
            assert!(stream.receive.read_available().starts_with(&[1]));
        }
        assert_eq!(self.common.exchanged.get(), before + 1, "no exchange");
    }
}

/// Acknowledges the end of a stream, once the endpoint ended it. Whether it did.
fn acknowledge(stream: &MemoryReceiveStream) -> bool {
    if let Some(size) = stream.reliable_size() {
        stream.acknowledge_reset(size);
    } else if stream.finished() {
        stream.acknowledge_fin();
    } else if stream.reset_code().is_none() {
        return false;
    }
    true
}
