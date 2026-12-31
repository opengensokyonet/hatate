//! Follow QPACK references from application fields back to both streams.
#[path = "origins/eviction.rs"]
mod eviction;
#[path = "origins/reject.rs"]
mod reject;
#[path = "origins/resume.rs"]
mod resume;

use super::{CLONES, LIMIT, MarkedLayer, Marks, drive};
use crate::common::{
    CONTROL_WITH_SETTINGS, poll_once,
    qpack::{CAPACITY_220, insert_with_literal_name, insert_with_static_name},
};
use hatate_connection::{
    BuildHeaders, Client, ConnectionChoices, ConnectionCore, ConnectionDriver, ConnectionHandle,
    DecodedField, DecoderOrigins, Headers, HeadersFrame, Insertion, PseudoHeaders, RangesOnly,
    ReceiveEnd, ReceivedFieldLine, ReceivedStart, RequestPseudoHeaders, RequestStreamFrame,
    RequestStreamRole, Server, WithReadSegments,
    quic::{StreamId, StreamIdentity},
    test_support::{MemorySendStream, memory_layers},
};
use hatate_qpack::{
    encoder_instruction::{EncoderInstruction, NameReference},
    field_line::{FieldLine as QpackLine, write_field_line},
};
use hatate_wire::Role;
use iku_semantics::field::WithIndexing;
use iku_uri::Authority;
use nitori_codec::EncodeInto as _;
use sakuya_var_int::VarIntWidth;
use std::{cell::RefCell, num::NonZeroUsize, ops::Range, pin::pin, rc::Rc};

struct Tracked<D>(std::marker::PhantomData<D>);
impl<D: DecoderOrigins<Marks> + 'static> ConnectionChoices for Tracked<D> {
    type Layer = MarkedLayer;
    type DecoderOrigins = D;
}

// A reserved frame, a HEADERS frame with non-minimal type and length,
// then the prefix, four pseudo-headers and three ordinary fields.
const REQUEST: [u8; 21] = [
    0x21, 2, 0x61, 0x62, 0x40, 1, 0x80, 0, 0, 11, 5, 0, 0xd1, 0xd7, 0xc1, 0x83, 0x81, 0x40, 1,
    b'c', 0x80,
];
const PSEUDO: [&[u8]; 4] = [b":method", b":scheme", b":path", b":authority"];
const FIELD_RANGES: [Range<u64>; 7] = [12..13, 13..14, 14..15, 15..16, 16..17, 17..20, 20..21];

struct Peer {
    send: MemorySendStream,
    encoder: MemorySendStream,
    inserts: Vec<u8>,
}

fn with_dynamic_request<D: DecoderOrigins<Marks> + Default + 'static>(
    width: usize,
    blocked: bool,
    test: impl AsyncFnOnce(ReceiveEnd<Rc<RefCell<ConnectionCore<Tracked<D>>>>, Server>, Peer),
) {
    let previous = LIMIT.replace(NonZeroUsize::new(width).unwrap());
    let (peer, server) = memory_layers();
    let shared = Rc::new(RefCell::new(ConnectionCore::<Tracked<D>>::new(
        MarkedLayer(server),
        Role::Server,
    )));
    let driver = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let control = peer.open_unidirectional();
    control.write(&CONTROL_WITH_SETTINGS);
    let encoder = peer.open_unidirectional();
    // Four-byte encoder stream type, then a capacity update.
    encoder.write(&[0x80, 0, 0, 2]);
    encoder.write(&CAPACITY_220);
    let mut inserts = insert_with_static_name(0, b"e");
    inserts.extend(insert_with_literal_name(b"x", b"a"));
    // Duplicate x: a, then insert x: b using the duplicate's name.
    inserts.extend([0x00, 0x80, 1, b'b']);
    if !blocked {
        encoder.write(&inserts);
    }
    let raw = peer.open_bidirectional();
    raw.send.write(&REQUEST);
    drive(driver, async {
        let request = handle.accept_request().await.unwrap();
        test(
            request.receive,
            Peer {
                send: raw.send,
                encoder,
                inserts,
            },
        )
        .await;
    });
    LIMIT.set(previous);
}

struct Key(usize);

#[derive(Default)]
struct History {
    items: Vec<Instruction>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Instruction {
    stream: StreamId,
    index: u64,
    range: Range<u64>,
    fields: Vec<Vec<u8>>,
    parent: Option<usize>,
}

#[derive(Debug)]
struct Source {
    stream: StreamId,
    range: Range<u64>,
    reads: Vec<(Range<u64>, Vec<u8>)>,
    history: Vec<Instruction>,
    name: Vec<u8>,
    value: Vec<u8>,
}

impl DecoderOrigins<Marks> for History {
    type Entry = Key;
    type Line = Source;
    type Capture = WithReadSegments;

    fn insert<S: AsRef<[u8]>>(&mut self, input: Insertion<'_, S, Marks, Key>) -> Key {
        let fields = match input.instruction {
            EncoderInstruction::InsertWithNameReference(n) => {
                let name = match &n.name {
                    NameReference::Relative { index } => &index.metadata,
                    NameReference::Static { index } => &index.metadata,
                };
                vec![name.0.clone(), n.value.metadata.0.clone()]
            }
            EncoderInstruction::InsertWithLiteralName(i) => {
                vec![i.name.metadata.0.clone(), i.value.metadata.0.clone()]
            }
            EncoderInstruction::Duplicate(d) => vec![d.index.metadata.0.clone()],
            _ => panic!("capacity is not an insertion"),
        };
        let parent = input.reference.map(|r| {
            assert_eq!(r.index.get(), self.items[r.entry.0].index);
            r.entry.0
        });
        let key = Key(self.items.len());
        assert_eq!(input.index.get(), key.0 as u64);
        self.items.push(Instruction {
            stream: input.stream,
            index: input.index.get(),
            range: input.range,
            fields,
            parent,
        });
        key
    }

    fn field(&mut self, input: DecodedField<'_, Marks, Key>) -> Source {
        let reads = input
            .reads
            .expect("enabled reads")
            .iter()
            .map(|m| (m.range.clone(), m.metadata.0.clone()))
            .collect();
        let mut history = Vec::new();
        let mut from = input.reference.map(|r| {
            assert_eq!(r.index.get(), self.items[r.entry.0].index);
            r.entry.0
        });
        while let Some(i) = from {
            let item = &self.items[i];
            history.push(item.clone());
            from = item.parent;
        }
        Source {
            stream: input.stream,
            range: input.range,
            reads,
            history,
            name: input.name.to_vec(),
            value: input.value.to_vec(),
        }
    }
}

struct Full<O> {
    start: ReceivedStart<RequestPseudoHeaders, Marks, O>,
    lines: Vec<ReceivedFieldLine<O>>,
}
impl<O> BuildHeaders for Full<O> {
    type Output = Self;
    type Error = ();
    type Start = ReceivedStart<RequestPseudoHeaders, Marks, O>;
    type Line = ReceivedFieldLine<O>;

    fn begin(start: Self::Start) -> Result<Self, ()> {
        Ok(Self {
            start,
            lines: Vec::new(),
        })
    }

    fn push(&mut self, line: Self::Line) -> Result<(), ()> {
        self.lines.push(line);
        Ok(())
    }

    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<Self, ()> {
        Ok(self)
    }
}

struct Reduced(Vec<ShortLine>);

struct TrailerStart;

impl From<ReceivedStart<RequestPseudoHeaders, Marks, Source, &Marks>> for TrailerStart {
    fn from(start: ReceivedStart<RequestPseudoHeaders, Marks, Source, &Marks>) -> Self {
        assert!(matches!(start.pseudo, PseudoHeaders::Trailers));
        assert!(start.lines.is_empty());
        assert_eq!(start.header.type_metadata().0, [1]);
        assert_eq!(start.header.length_metadata().0, [3]);
        Self
    }
}

struct ShortLine {
    range: Range<u64>,
    index: Option<u64>,
}

impl From<ReceivedFieldLine<Source>> for ShortLine {
    fn from(value: ReceivedFieldLine<Source>) -> Self {
        Self {
            range: value.origin.range,
            index: value.origin.history.first().map(|h| h.index),
        }
    }
}

impl BuildHeaders for Reduced {
    type Output = Self;
    type Error = ();
    type Start = TrailerStart;
    type Line = ShortLine;

    fn begin(_: TrailerStart) -> Result<Self, ()> {
        Ok(Self(Vec::new()))
    }

    fn push(&mut self, line: ShortLine) -> Result<(), ()> {
        self.0.push(line);
        Ok(())
    }

    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<Self, ()> {
        Ok(self)
    }
}

/// What the builder made of a HEADERS frame.
fn built<T, E: std::fmt::Debug, D>(frame: Option<RequestStreamFrame<Result<T, E>, D>>) -> T {
    match frame {
        Some(RequestStreamFrame::Headers(received)) => received.unwrap(),
        Some(RequestStreamFrame::Data(_)) => panic!("unexpected DATA"),
        None => panic!("the message ended"),
    }
}

fn check_start<O>(start: &ReceivedStart<RequestPseudoHeaders, Marks, O>) {
    assert!(matches!(start.pseudo, PseudoHeaders::Request(_)));
    assert_eq!(start.header.type_metadata().0, [0x40, 1]);
    assert_eq!(start.header.length_metadata().0, [0x80, 0, 0, 11]);
    assert_eq!(start.header.r#type().width(), VarIntWidth::Two);
    assert_eq!(start.header.length().width(), VarIntWidth::Four);
    assert_eq!(start.prefix.metadata.0, [5, 0]);
}

fn check_head(full: &Full<Source>, id: StreamId, enc_id: StreamId, width: usize) {
    let start = &full.start;
    check_start(start);
    assert_eq!(
        start
            .lines
            .iter()
            .map(|line| line.name.as_ref())
            .collect::<Vec<_>>(),
        PSEUDO
    );
    assert!(matches!(start.lines[3].wire, QpackLine::Indexed { .. }));
    assert_eq!(full.lines.len(), 3);
    let all = start
        .lines
        .iter()
        .map(|l| &l.origin)
        .chain(full.lines.iter().map(|l| &l.origin))
        .collect::<Vec<_>>();
    assert_eq!(
        all.iter().map(|o| o.name.as_slice()).collect::<Vec<_>>(),
        [
            b":method".as_slice(),
            b":scheme",
            b":path",
            b":authority",
            b"x",
            b"x",
            b"x"
        ]
    );
    for (source, range) in all.iter().zip(FIELD_RANGES) {
        assert_eq!(source.stream, id);
        assert_eq!(source.range, range);
        let mut cursor = range.start;
        for (whole, marks) in &source.reads {
            let part = whole.start.max(range.start)..whole.end.min(range.end);
            assert!(!part.is_empty());
            assert_eq!(part.start, cursor);
            assert_eq!(marks, &REQUEST[whole.start as usize..whole.end as usize]);
            cursor = part.end;
        }
        assert_eq!(cursor, range.end);
        for entry in &source.history {
            assert_eq!(entry.stream, enc_id);
            assert_ne!(entry.stream, id);
        }
    }
    assert_eq!(all[3].history[0].range, 7..10);
    assert_eq!(all[3].history[0].fields, [vec![0xc0], vec![1, b'e']]);
    assert_eq!(all[5].history[1].fields, [vec![0x00]]);
    assert!(all[..3].iter().all(|h| h.history.is_empty()));
    assert_eq!(all[4].value, b"a");
    assert_eq!(all[5].value, b"c");
    assert_eq!(all[6].value, b"b");
    assert_eq!(
        all[5]
            .history
            .iter()
            .map(|h| h.range.clone())
            .collect::<Vec<_>>(),
        [15..18, 14..15, 10..14]
    );
    assert_eq!(all[4].history, all[5].history[1..]);
    assert_eq!(all[6].history, all[5].history);
    assert_eq!(all[5].history[2].fields, [vec![0x41, b'x'], vec![1, b'a']]);
    assert_eq!(all[5].history[0].fields, [vec![0x80], vec![1, b'b']]);
    assert!(matches!(full.lines[0].wire, QpackLine::Indexed { .. }));
    assert!(matches!(
        full.lines[1].wire,
        QpackLine::LiteralWithNameReference { .. }
    ));
    assert_eq!(full.lines[1].line.value.as_bytes(), b"c");
    if width == 3 {
        assert_eq!(all[4].reads[0].0, 15..18);
        assert_eq!(all[5].reads[0].0, 15..18);
        assert_eq!(all[5].reads[1].0, 18..21);
    }
}

fn run_case(width: usize, blocked: bool) {
    with_dynamic_request::<History>(width, blocked, async |mut reader, peer| {
        let id = peer.send.stream_id();
        let enc_id = peer.encoder.stream_id();
        let full = {
            CLONES.set(0);
            let mut next = pin!(
                reader
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Full<Source>>()
            );
            if blocked {
                assert!(poll_once(&mut next).is_pending());
                peer.encoder.write(&peer.inserts);
            }
            built(next.await.unwrap())
        };
        assert_eq!(CLONES.get(), 2);
        check_head(&full, id, enc_id, width);

        // Leave DATA unread and collect only the trailer's range and index.
        peer.send.write(&[0, 3, 1, 2, 3, 1, 3, 5, 0, 0x80]);
        peer.send.end();
        let Some(RequestStreamFrame::Data(_)) = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("DATA")
        };

        CLONES.set(0);
        let reduced = built(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Reduced>()
                .await
                .unwrap(),
        );
        assert_eq!(CLONES.get(), 0);
        assert_eq!(reduced.0.len(), 1);
        assert_eq!(reduced.0[0].range, 30..31);
        assert_eq!(reduced.0[0].index, Some(3));
        assert!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn field_origins_survive_split_reads_and_qpack_blocking() {
    for width in 1..=12 {
        for blocked in [false, true] {
            run_case(width, blocked)
        }
    }
}

#[test]
fn non_sync_metadata_can_still_travel_with_a_send_reader() {
    use std::sync::{Arc, Mutex};
    type Shared = Arc<Mutex<ConnectionCore<Tracked<History>>>>;
    fn send<T: Send>(_: &T) {}
    fn check<R: RequestStreamRole>(mut reader: ReceiveEnd<Shared, R>) {
        send(
            &reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Full<Source>>(),
        );
        let stream = &mut reader;
        send(
            &stream
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Reduced>(),
        );
    }
    let _ = (check::<Client>, check::<Server>);
}

#[derive(Default)]
struct Counts;
struct Duplicates(u64);
#[derive(Debug, PartialEq)]
struct Summary {
    range: Range<u64>,
    duplicates: Option<u64>,
}

impl DecoderOrigins<Marks> for Counts {
    type Entry = Duplicates;
    type Line = Summary;
    type Capture = RangesOnly;

    fn insert<S: AsRef<[u8]>>(&mut self, input: Insertion<'_, S, Marks, Duplicates>) -> Duplicates {
        let parent = input.reference.map_or(0, |r| r.entry.0);
        let extra = u64::from(matches!(
            input.instruction,
            EncoderInstruction::Duplicate(_)
        ));
        Duplicates(parent + extra)
    }

    fn field(&mut self, input: DecodedField<'_, Marks, Duplicates>) -> Summary {
        assert!(input.reads.is_none());
        Summary {
            range: input.range,
            duplicates: input.reference.map(|r| r.entry.0),
        }
    }
}

#[test]
fn ranges_and_duplicate_counts_without_read_segments() {
    for width in [1, 3, 12] {
        with_dynamic_request::<Counts>(width, false, async |mut reader, _peer| {
            let header = built(
                reader
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Full<Summary>>()
                    .await
                    .unwrap(),
            );
            assert_eq!(
                header.start.lines[3].origin,
                Summary {
                    range: 15..16,
                    duplicates: Some(0)
                }
            );
            assert_eq!(
                header
                    .lines
                    .into_iter()
                    .map(|line| line.origin)
                    .collect::<Vec<_>>(),
                [
                    Summary {
                        range: 16..17,
                        duplicates: Some(1)
                    },
                    Summary {
                        range: 17..20,
                        duplicates: Some(1)
                    },
                    Summary {
                        range: 20..21,
                        duplicates: Some(1)
                    },
                ]
            );
        });
    }
}

#[test]
fn the_default_decoder_keeps_the_head_and_ordinary_lines_without_pseudo_sources() {
    with_dynamic_request::<()>(3, false, async |mut reader, _peer| {
        let full = built(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Full<()>>()
                .await
                .unwrap(),
        );
        check_start(&full.start);
        assert!(full.start.lines.is_empty());
        assert_eq!(full.lines.len(), 3);
        let mut encoded = Vec::new();
        for line in full.lines {
            write_field_line(&mut encoded, QpackLine::from(&line.wire)).unwrap();
        }
        assert_eq!(encoded, &REQUEST[16..]);
    });
}

#[test]
fn ranges_only_keeps_pseudo_sources_even_with_unit_records() {
    thread_local! {
        static FIELDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[derive(Default)]
    struct Ranges;

    impl DecoderOrigins<Marks> for Ranges {
        type Entry = ();
        type Line = ();
        type Capture = RangesOnly;

        fn insert<S: AsRef<[u8]>>(&mut self, _: Insertion<'_, S, Marks, ()>) {}

        fn field(&mut self, input: DecodedField<'_, Marks, ()>) {
            assert!(input.reads.is_none());
            let i = FIELDS.get();
            assert_eq!(input.range, FIELD_RANGES[i]);
            FIELDS.set(i + 1);
        }
    }

    with_dynamic_request::<Ranges>(3, false, async |mut reader, _peer| {
        FIELDS.set(0);
        let full = built(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Full<()>>()
                .await
                .unwrap(),
        );
        check_start(&full.start);
        assert_eq!(FIELDS.get(), FIELD_RANGES.len());
        assert_eq!(full.start.lines.len(), PSEUDO.len());
        let mut encoded = Vec::new();
        for (line, name) in full.start.lines.iter().zip(PSEUDO) {
            assert_eq!(line.name.as_ref(), name);
            write_field_line(&mut encoded, QpackLine::from(&line.wire)).unwrap();
        }
        assert_eq!(encoded, &REQUEST[12..16]);
    });
}

#[test]
fn ordinary_headers_do_not_clone_frame_metadata() {
    with_dynamic_request::<()>(3, false, async |mut reader, _peer| {
        CLONES.set(0);
        assert!(matches!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap(),
            Some(RequestStreamFrame::Headers(_))
        ));
        assert_eq!(CLONES.get(), 0);
    });
}

#[test]
fn trailer_position_counts_each_byte_once_across_reads_skips_and_cancellation() {
    use nitori_io::{
        ReadChunkExt as _, SkipExt as _,
        calls::{ReadToEndExt as _, ReadToEndHostExt as _},
    };

    #[derive(Clone, Copy, Debug)]
    enum Consume {
        Read,
        ReadChunk,
        Skip,
        Advance,
        CancelSkip,
        CancelTrailerHeader,
    }
    for mode in [
        Consume::Read,
        Consume::ReadChunk,
        Consume::Skip,
        Consume::Advance,
        Consume::CancelSkip,
        Consume::CancelTrailerHeader,
    ] {
        with_dynamic_request::<History>(2, false, async |mut reader, peer| {
            assert!(matches!(
                reader
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
                    .await
                    .unwrap(),
                Some(RequestStreamFrame::Headers(_))
            ));
            peer.send.write(&[0, 4, b'b']);
            if !matches!(mode, Consume::CancelSkip) {
                peer.send.write(b"ody");
            }
            {
                let Some(RequestStreamFrame::Data(mut payload)) = reader
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
                    .await
                    .unwrap()
                else {
                    panic!("missing DATA")
                };
                match mode {
                    Consume::Read => {
                        let mut body = Vec::new();
                        let read = payload.read_to_end(&mut body).await.unwrap();
                        assert_eq!(body, b"body");
                        assert_eq!(read.metadata.0, body);
                    }
                    Consume::ReadChunk => {
                        for byte in b"body" {
                            let read = payload
                                .read_chunk(NonZeroUsize::MIN)
                                .await
                                .unwrap()
                                .unwrap();
                            assert_eq!(read.metadata.0, [*byte]);
                        }
                    }
                    Consume::Skip => {
                        assert_eq!(payload.skip(3usize).await.unwrap(), Some(3));
                    }
                    _ => {}
                }
            }
            if matches!(mode, Consume::CancelSkip) {
                {
                    let mut next = pin!(
                        reader
                            .part_mut::<hatate_connection::Http>()
                            .next_frame::<Reduced>()
                    );
                    assert!(poll_once(&mut next).is_pending());
                }
                peer.send.write(b"ody");
            }

            // Unknown and reserved frames, then only the type of HEADERS.
            peer.send
                .write(&[0x2a, 3, b'x', b'y', b'z', 0x21, 1, b't', 1]);

            if matches!(mode, Consume::CancelTrailerHeader) {
                let mut stream = pin!(
                    reader
                        .part_mut::<hatate_connection::Http>()
                        .data_stream()
                        .unwrap()
                );
                let mut body = Vec::new();
                {
                    let mut read = pin!(stream.as_mut().read_to_end(&mut body));
                    assert!(poll_once(&mut read).is_pending());
                }
                assert_eq!(body, b"body");
                assert!(matches!(
                    reader
                        .part_mut::<hatate_connection::Http>()
                        .next_frame::<Reduced>()
                        .await,
                    Err(hatate_connection::ReadRequestStreamError::Interrupted)
                ));
                return;
            }
            peer.send.write(&[3, 5, 0, 0x80]);
            peer.send.end();
            let Reduced(lines) = built(
                reader
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Reduced>()
                    .await
                    .unwrap(),
            );
            assert_eq!(lines.len(), 1);
            // Request (21), DATA (6), skipped frames (8), header and prefix (4).
            assert_eq!(lines[0].range, 39..40, "{mode:?}");
            assert_eq!(lines[0].index, Some(3));
        });
    }
}

#[test]
fn informational_and_final_responses_each_begin_with_their_own_status_source() {
    use crate::common::request_headers;
    use iku_semantics::method::Method;

    let (client, peer) = memory_layers();
    let shared = Rc::new(RefCell::new(ConnectionCore::<Tracked<History>>::new(
        MarkedLayer(client),
        Role::Client,
    )));
    let driver = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared).unwrap();
    let control = peer.open_unidirectional();
    control.write(&CONTROL_WITH_SETTINGS);
    drive(driver, async {
        let mut request = handle.open_request().await.unwrap();
        HeadersFrame(&request_headers(Method::GET, "/", &[]))
            .encode_into(request.send.part_mut::<hatate_connection::Http>())
            .await
            .unwrap();
        let raw = peer.accept_bidirectional().unwrap();
        // 103 with a two-byte type, 200 with a two-byte length.
        raw.send
            .write(&[0x40, 1, 3, 0, 0, 0xd8, 1, 0x40, 3, 0, 0, 0xd9]);
        raw.send.end();

        for (status, ty, length, range) in [
            (103, &[0x40, 1][..], &[3][..], 5..6),
            (200, &[1][..], &[0x40, 3][..], 11..12),
        ] {
            let Full { start, lines } = built(
                request
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Full<Source>>()
                    .await
                    .unwrap(),
            );
            assert!(lines.is_empty());
            let PseudoHeaders::Response(response) = start.pseudo else {
                panic!("expected a response")
            };
            assert_eq!(response.value.get(), status);
            assert_eq!(
                request
                    .receive
                    .part::<hatate_connection::Http>()
                    .past_head(),
                status == 200
            );
            assert_eq!(start.header.type_metadata().0, ty);
            assert_eq!(start.header.length_metadata().0, length);
            assert_eq!(start.prefix.metadata.0, [0, 0]);
            let [line] = start.lines.as_slice() else {
                panic!("expected only :status")
            };
            assert_eq!(line.name.as_ref(), b":status");
            assert!(matches!(line.wire, QpackLine::Indexed { .. }));
            assert_eq!(line.origin.range, range);
            assert_eq!(line.origin.value, response.value.to_ascii_digits());
            assert_eq!(line.origin.stream, raw.send.stream_id());
        }
    });
}
