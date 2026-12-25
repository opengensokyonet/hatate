//! Fuzz the dynamic QPACK encoder and decoder end-to-end over public APIs
//! (`ConnectionDriver`, `MemoryLayer`, `ConnectionConfig`, `DynamicTablePolicy`,
//! `ConnectionHandle`, `RequestStreamWriter`, and `RequestStreamReader`):
//! drives arbitrary three-state `FieldIndexing` (`Allow`, `NoInsert`, `Never`),
//! multi-stream requests, 1xx/final responses, trailers, acknowledgments, and
//! early stream resets/cancellations, verifying zero protocol failures and
//! exact decoded `Headers` round-trips.
#![no_main]

use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    future::Future,
    num::NonZeroU64,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    ConnectionConfig, ConnectionDriver, ConnectionHandle, DynamicTablePolicy, Headers,
    HeadersFrame, InsertCandidate, LayerChoices, NameListPolicy, PseudoHeaders, QpackConfig,
    ReceiveEnd, ReferenceCandidate, RequestPseudoHeaders, RequestStreamFrame, RequestStreamReader,
    RequestStreamWriter, SendEnd, SharedConnectionDriver,
    error::ConnectionEnd,
    quic::{BidirectionalStream, StreamId},
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::{
    field::{FieldIndexing, FieldLine, FieldName, FieldSection, FieldValue, WithIndexing},
    method::Method,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use libfuzzer_sys::fuzz_target;
use nitori_bytes::AsBuf;
use nitori_codec::EncodeInto as _;
use sakuya_var_int::VarInt;

type Shared = Rc<RefCell<ConnectionDriver<LayerChoices<MemoryLayer, FuzzPolicy>>>>;

#[derive(Clone, Debug)]
struct FuzzPolicy {
    insert: InsertChoice,
    /// Whether references to entries with fewer than [`DRAINING`] octets left
    /// until their eviction are declined.
    drain: bool,
}

#[derive(Clone, Debug)]
enum InsertChoice {
    AllowAll { max_divisor: u64 },
    NameList(NameListPolicy),
}

impl Default for FuzzPolicy {
    fn default() -> Self {
        Self {
            insert: InsertChoice::NameList(NameListPolicy::default()),
            drain: false,
        }
    }
}

impl DynamicTablePolicy for FuzzPolicy {
    fn should_insert<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        candidate: InsertCandidate<'_, N, V>,
    ) -> bool {
        match &mut self.insert {
            InsertChoice::AllowAll { max_divisor } => {
                let limit = candidate.table_capacity().get() / *max_divisor;
                candidate.entry_size().get() <= limit
            }
            InsertChoice::NameList(inner) => inner.should_insert(candidate),
        }
    }

    fn should_reference<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        candidate: ReferenceCandidate<'_, N, V>,
    ) -> bool {
        assert!(candidate.outstanding_sections() < candidate.outstanding_limit());
        !self.drain || candidate.bytes_until_eviction().get() >= DRAINING
    }
}

struct Conn {
    handle: ConnectionHandle<Shared>,
    driver: SharedConnectionDriver<Shared>,
    end: Option<ConnectionEnd>,
}

impl Conn {
    fn new(
        layer: MemoryLayer,
        role: Role,
        config: ConnectionConfig<LayerChoices<MemoryLayer, FuzzPolicy>>,
    ) -> Self {
        let shared = Rc::new(RefCell::new(ConnectionDriver::with_config(
            layer, role, config,
        )));
        Self {
            handle: ConnectionHandle::new(shared.clone()),
            driver: SharedConnectionDriver::new(shared),
            end: None,
        }
    }

    fn step(&mut self) {
        if self.end.is_none()
            && let Poll::Ready(end) =
                Pin::new(&mut self.driver).poll(&mut Context::from_waker(Waker::noop()))
        {
            assert!(
                !matches!(end, ConnectionEnd::Failed { .. }),
                "honest connection pair must never fail: {end:?}"
            );
            self.end = Some(end);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientSendStage {
    Head,
    Body,
    Done,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerSendStage {
    Head,
    Body,
    Done,
}

struct ClientSideStream {
    id: StreamId,
    reader: Option<RequestStreamReader<ReceiveEnd<Shared, hatate_connection::Client>>>,
    writer: Option<RequestStreamWriter<SendEnd<Shared, hatate_connection::Client>>>,
    send_stage: ClientSendStage,
}

struct ServerSideStream {
    id: StreamId,
    reader: Option<RequestStreamReader<ReceiveEnd<Shared, hatate_connection::Server>>>,
    writer: Option<RequestStreamWriter<SendEnd<Shared, hatate_connection::Server>>>,
    send_stage: ServerSendStage,
}

#[derive(Default)]
struct ExpectedPipe {
    c2s: VecDeque<Headers>,
    s2c: VecDeque<Headers>,
}

const CAPACITIES: [u32; 8] = [0, 31, 64, 82, 128, 256, 512, 4096];
const NAMES: [&str; 8] = [
    "x-alpha",
    "x-beta",
    "x-gamma",
    "x-delta",
    "user-agent",
    "accept",
    "x-custom",
    "cookie",
];
const VALUES: [&str; 8] = [
    "v1",
    "v2",
    "hatate-fuzz/1.0",
    "application/json",
    "repeated-shared-value",
    "longer-value-to-trigger-dynamic-evictions-123456",
    "",
    "x",
];
const PATHS: [&str; 4] = ["/", "/a", "/b", "/c"];

/// The octets until eviction below which an entry counts as draining.
const DRAINING: u64 = 64;

fn make_policy(mode: u8, drain: bool) -> FuzzPolicy {
    let insert = match mode % 4 {
        0 => InsertChoice::AllowAll { max_divisor: 2 },
        1 => InsertChoice::AllowAll { max_divisor: 4 },
        2 => InsertChoice::NameList(NameListPolicy::default()),
        _ => InsertChoice::NameList(
            NameListPolicy::new([
                Bytes::from_static(b"x-alpha"),
                Bytes::from_static(b"x-beta"),
                Bytes::from_static(b"x-gamma"),
                Bytes::from_static(b"user-agent"),
            ])
            .with_max_entry_divisor(NonZeroU64::new(2).unwrap()),
        ),
    };
    FuzzPolicy { insert, drain }
}

fn take_byte(cursor: &mut &[u8]) -> Option<u8> {
    let (&b, rest) = cursor.split_first()?;
    *cursor = rest;
    Some(b)
}

fn build_fields(cursor: &mut &[u8], count: usize) -> FieldSection {
    let mut fields = FieldSection::new();
    for _ in 0..count {
        let Some(spec) = take_byte(cursor) else {
            break;
        };
        let name = NAMES[usize::from(spec & 0x07)];
        let val = VALUES[usize::from((spec >> 3) & 0x07)];
        let indexing = match (spec >> 6) & 0x03 {
            0 => FieldIndexing::Allow,
            1 => FieldIndexing::NoInsert,
            _ => FieldIndexing::Never,
        };
        fields.append(FieldLine {
            name: FieldName::from_static(name).unwrap(),
            value: FieldValue::from_static(val).unwrap(),
            indexing,
        });
    }
    fields
}

fn marked<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

fn make_request_headers(cursor: &mut &[u8], path_idx: u8, field_count: usize) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: marked(Method::GET),
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(Authority::new(b"example.com").unwrap())),
            path: marked(
                PathAndQuery::from_static(PATHS[usize::from(path_idx) % PATHS.len()]).unwrap(),
            ),
        }),
        fields: build_fields(cursor, field_count),
    }
}

fn make_response_headers(cursor: &mut &[u8], status: u16, field_count: usize) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(marked(StatusCode::new(status).unwrap())),
        fields: build_fields(cursor, field_count),
    }
}

fn make_trailers(cursor: &mut &[u8], field_count: usize) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Trailers,
        fields: build_fields(cursor, field_count),
    }
}

fn is_default_sensitive(name: &[u8]) -> bool {
    matches!(
        name,
        b"authorization" | b"proxy-authorization" | b"cookie" | b"set-cookie"
    )
}

fn expected_decoded(sent: &Headers) -> Headers {
    let mut fields = FieldSection::new();
    for line in sent.fields.iter() {
        let indexing = match line.indexing {
            FieldIndexing::Never => FieldIndexing::Never,
            FieldIndexing::Allow | FieldIndexing::NoInsert => {
                if is_default_sensitive(line.name.as_bytes()) {
                    FieldIndexing::Never
                } else {
                    FieldIndexing::Allow
                }
            }
        };
        fields.append(FieldLine {
            name: line.name.clone(),
            value: line.value.clone(),
            indexing,
        });
    }
    Headers {
        pseudo: sent.pseudo.clone(),
        fields,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut cursor = data;
    let Some(c_cap_sel) = take_byte(&mut cursor) else {
        return;
    };
    let Some(s_cap_sel) = take_byte(&mut cursor) else {
        return;
    };
    let Some(policy_sel) = take_byte(&mut cursor) else {
        return;
    };
    let Some(init_steps) = take_byte(&mut cursor) else {
        return;
    };

    let client_cfg = ConnectionConfig {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::from_u32(
                CAPACITIES[usize::from(c_cap_sel) % CAPACITIES.len()],
            ),
            encoder_policy: make_policy(policy_sel, policy_sel & 0x10 != 0),
            decoder_origins: (),
        },
        reserved_values: Default::default(),
    };
    let server_cfg = ConnectionConfig {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::from_u32(
                CAPACITIES[usize::from(s_cap_sel) % CAPACITIES.len()],
            ),
            encoder_policy: make_policy(policy_sel >> 2, policy_sel & 0x20 != 0),
            decoder_origins: (),
        },
        reserved_values: Default::default(),
    };

    let (cl, sl) = memory_layers();
    let mut client = Conn::new(cl, Role::Client, client_cfg);
    let mut server = Conn::new(sl, Role::Server, server_cfg);

    for _ in 0..(init_steps % 10) {
        client.step();
        server.step();
    }

    let mut client_streams: Vec<ClientSideStream> = Vec::new();
    let mut server_streams: Vec<ServerSideStream> = Vec::new();
    let mut expected: BTreeMap<StreamId, ExpectedPipe> = BTreeMap::new();
    let mut cx = Context::from_waker(Waker::noop());

    const MAX_STREAMS: usize = 6;
    const MAX_OPS: usize = 96;

    for _ in 0..MAX_OPS {
        let Some(op) = take_byte(&mut cursor) else {
            break;
        };
        match op % 13 {
            // Step both connection drivers.
            0 => {
                let steps = (take_byte(&mut cursor).unwrap_or(1) % 6) + 1;
                for _ in 0..steps {
                    client.step();
                    server.step();
                }
            }
            // Client opens a request stream.
            1 => {
                if client_streams.len() < MAX_STREAMS
                    && let Poll::Ready(Ok(BidirectionalStream { receive, mut send })) =
                        pin!(client.handle.open_request()).poll(&mut cx)
                {
                    let id = send.http().id();
                    expected.entry(id).or_default();
                    client_streams.push(ClientSideStream {
                        id,
                        reader: Some(receive),
                        writer: Some(send),
                        send_stage: ClientSendStage::Head,
                    });
                }
            }
            // Server accepts a request stream.
            2 => {
                if server_streams.len() < MAX_STREAMS
                    && let Poll::Ready(Ok(BidirectionalStream { receive, mut send })) =
                        pin!(server.handle.accept_request()).poll(&mut cx)
                {
                    let id = send.http().id();
                    expected.entry(id).or_default();
                    server_streams.push(ServerSideStream {
                        id,
                        reader: Some(receive),
                        writer: Some(send),
                        send_stage: ServerSendStage::Head,
                    });
                }
            }
            // Client writes request head or trailers.
            3 => {
                if client_streams.is_empty() {
                    continue;
                }
                let idx = usize::from(take_byte(&mut cursor).unwrap_or(0)) % client_streams.len();
                let arg = take_byte(&mut cursor).unwrap_or(0);
                let cs = &mut client_streams[idx];
                let Some(writer) = cs.writer.as_mut() else {
                    continue;
                };
                let headers = match cs.send_stage {
                    ClientSendStage::Head => {
                        make_request_headers(&mut cursor, arg, usize::from(arg & 0x03) + 1)
                    }
                    ClientSendStage::Body => make_trailers(&mut cursor, usize::from(arg & 0x03)),
                    ClientSendStage::Done => continue,
                };
                let drop_writer = match pin!(HeadersFrame(&headers).encode_into(writer))
                    .poll(&mut cx)
                {
                    Poll::Ready(Ok(())) => {
                        expected
                            .entry(cs.id)
                            .or_default()
                            .c2s
                            .push_back(expected_decoded(&headers));
                        cs.send_stage = match cs.send_stage {
                            ClientSendStage::Head => ClientSendStage::Body,
                            ClientSendStage::Body | ClientSendStage::Done => ClientSendStage::Done,
                        };
                        false
                    }
                    Poll::Ready(Err(_)) | Poll::Pending => true,
                };
                if drop_writer {
                    cs.writer = None;
                }
            }
            // Client finishes or resets/drops writer.
            4 => {
                if client_streams.is_empty() {
                    continue;
                }
                let idx = usize::from(take_byte(&mut cursor).unwrap_or(0)) % client_streams.len();
                let mode = take_byte(&mut cursor).unwrap_or(0) % 3;
                let cs = &mut client_streams[idx];
                let Some(writer) = cs.writer.take() else {
                    continue;
                };
                match mode {
                    0 => {
                        let _ = writer.finish();
                    }
                    1 => {
                        writer.reset(ErrorCode::H3_REQUEST_CANCELLED);
                    }
                    _ => {
                        drop(writer);
                    }
                }
            }
            // Client reads next frame from server.
            5 => {
                if client_streams.is_empty() {
                    continue;
                }
                let idx = usize::from(take_byte(&mut cursor).unwrap_or(0)) % client_streams.len();
                let cs = &mut client_streams[idx];
                let Some(reader) = cs.reader.as_mut() else {
                    continue;
                };
                let exp = expected.entry(cs.id).or_default();
                if exp.s2c.is_empty() {
                    continue;
                }
                let drop_reader = match pin!(reader.next_frame::<Headers>()).poll(&mut cx) {
                    Poll::Ready(Ok(Some(RequestStreamFrame::Headers(got)))) => {
                        let Ok(got) = got.headers;
                        let want = exp.s2c.pop_front().expect("checked non-empty");
                        assert_eq!(got, want, "client decoded mismatched response headers");
                        false
                    }
                    Poll::Ready(Ok(Some(_))) => {
                        unreachable!("fuzzer sends no DATA or extension frames");
                    }
                    Poll::Ready(Ok(None)) | Poll::Ready(Err(_)) | Poll::Pending => true,
                };
                if drop_reader {
                    cs.reader = None;
                }
            }
            // Client drops reader early (triggers STOP_SENDING + StreamCancellation).
            6 => {
                if client_streams.is_empty() {
                    continue;
                }
                let idx = usize::from(take_byte(&mut cursor).unwrap_or(0)) % client_streams.len();
                client_streams[idx].reader = None;
            }
            // Server reads next frame from client.
            7 => {
                if server_streams.is_empty() {
                    continue;
                }
                let idx = usize::from(take_byte(&mut cursor).unwrap_or(0)) % server_streams.len();
                let ss = &mut server_streams[idx];
                let Some(reader) = ss.reader.as_mut() else {
                    continue;
                };
                let exp = expected.entry(ss.id).or_default();
                if exp.c2s.is_empty() {
                    continue;
                }
                let drop_reader = match pin!(reader.next_frame::<Headers>()).poll(&mut cx) {
                    Poll::Ready(Ok(Some(RequestStreamFrame::Headers(got)))) => {
                        let Ok(got) = got.headers;
                        let want = exp.c2s.pop_front().expect("checked non-empty");
                        assert_eq!(got, want, "server decoded mismatched request headers");
                        false
                    }
                    Poll::Ready(Ok(Some(_))) => {
                        unreachable!("fuzzer sends no DATA or extension frames");
                    }
                    Poll::Ready(Ok(None)) | Poll::Ready(Err(_)) | Poll::Pending => true,
                };
                if drop_reader {
                    ss.reader = None;
                }
            }
            // Server writes 1xx, final response, or trailers.
            8 | 9 => {
                if server_streams.is_empty() {
                    continue;
                }
                let idx = usize::from(take_byte(&mut cursor).unwrap_or(0)) % server_streams.len();
                let arg = take_byte(&mut cursor).unwrap_or(0);
                let ss = &mut server_streams[idx];
                let Some(writer) = ss.writer.as_mut() else {
                    continue;
                };
                let (headers, next_stage) = match ss.send_stage {
                    ServerSendStage::Head => {
                        if op % 13 == 8 && (arg & 0x80) != 0 {
                            (
                                make_response_headers(
                                    &mut cursor,
                                    103,
                                    usize::from(arg & 0x03) + 1,
                                ),
                                ServerSendStage::Head,
                            )
                        } else {
                            (
                                make_response_headers(
                                    &mut cursor,
                                    200,
                                    usize::from(arg & 0x03) + 1,
                                ),
                                ServerSendStage::Body,
                            )
                        }
                    }
                    ServerSendStage::Body => (
                        make_trailers(&mut cursor, usize::from(arg & 0x03)),
                        ServerSendStage::Done,
                    ),
                    ServerSendStage::Done => continue,
                };
                let drop_writer =
                    match pin!(HeadersFrame(&headers).encode_into(writer)).poll(&mut cx) {
                        Poll::Ready(Ok(())) => {
                            expected
                                .entry(ss.id)
                                .or_default()
                                .s2c
                                .push_back(expected_decoded(&headers));
                            ss.send_stage = next_stage;
                            false
                        }
                        Poll::Ready(Err(_)) | Poll::Pending => true,
                    };
                if drop_writer {
                    ss.writer = None;
                }
            }
            // Server finishes or resets/drops writer.
            10 => {
                if server_streams.is_empty() {
                    continue;
                }
                let idx = usize::from(take_byte(&mut cursor).unwrap_or(0)) % server_streams.len();
                let mode = take_byte(&mut cursor).unwrap_or(0) % 3;
                let ss = &mut server_streams[idx];
                let Some(writer) = ss.writer.take() else {
                    continue;
                };
                match mode {
                    0 => {
                        let _ = writer.finish();
                    }
                    1 => {
                        writer.reset(ErrorCode::H3_REQUEST_REJECTED);
                    }
                    _ => drop(writer),
                }
            }
            // Server drops reader early (triggers STOP_SENDING + StreamCancellation).
            11 => {
                if server_streams.is_empty() {
                    continue;
                }
                let idx = usize::from(take_byte(&mut cursor).unwrap_or(0)) % server_streams.len();
                server_streams[idx].reader = None;
            }
            // Drain finished streams from the tables so new ones can open.
            _ => {
                client_streams.retain(|s| s.reader.is_some() || s.writer.is_some());
                server_streams.retain(|s| s.reader.is_some() || s.writer.is_some());
            }
        }
        client.step();
        server.step();
    }

    // Drop remaining streams, settle both connections, close cleanly, and verify no protocol errors.
    client_streams.clear();
    server_streams.clear();
    for _ in 0..20 {
        client.step();
        server.step();
    }
    let _ = client.handle.close(ErrorCode::H3_NO_ERROR);
    let _ = server.handle.close(ErrorCode::H3_NO_ERROR);
    for _ in 0..20 {
        client.step();
        server.step();
    }
});
