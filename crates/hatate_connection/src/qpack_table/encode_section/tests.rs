use alloc::{rc::Rc, vec::Vec};
use core::cell::RefCell;
use core::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes, BytesMut, buf::IntoIter};
use hatate_qpack::{
    decoder_instruction::{
        DecoderInstruction, Increment, InsertCountIncrement, SectionAcknowledgment,
        StreamId as InstructionStreamId,
    },
    encoder_instruction::{EncoderStream, EncoderStreamLimits},
    field_line::{FieldLine as WireFieldLine, TableIndex},
    integer::PrefixedField,
    section::{
        AbsoluteIndex, FieldSectionPayload, InsertCount, SectionPrefix, SectionStatus, read_section,
    },
};
use iku_semantics::{
    field::{FieldIndexing, FieldLine as HttpFieldLine, FieldName, FieldSection, FieldValue},
    method::Method,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_buffer::record_queue::ring::RingRecordQueue;
use nitori_bytes::AsBuf;
use nitori_call::ReceiverAccess;
use nitori_codec::host::{DecodeHostExt as _, EncodeHostExt as _};
use nitori_io::{Read, ReadChunk, Value};
use sakuya_var_int::VarInt;

use super::*;
use crate::{
    EncoderEntryMeta, Headers, HeadersKind, PseudoHeaders, RequestPseudoHeaders,
    policy::{DynamicTablePolicy, InsertCandidate},
    qpack_table::decoder::{DecoderTable, EntryBytes},
    request_stream::tests::received::marked,
    test_support::{HeadersOutcome, decode_headers},
};

mod references;
mod retention;

fn stream(id: u32) -> StreamId {
    StreamId::new(VarInt::from_u32(id))
}

type Ring = RingRecordQueue<EncoderEntryMeta>;

type SeenCandidates = Rc<RefCell<Vec<(Vec<u8>, Vec<u8>)>>>;

#[derive(Clone, Debug, Default)]
struct RecordingPolicy {
    seen: SeenCandidates,
    allow: bool,
}

impl RecordingPolicy {
    fn allow_all() -> (Self, SeenCandidates) {
        let seen = Rc::new(RefCell::new(Vec::new()));
        (
            Self {
                seen: seen.clone(),
                allow: true,
            },
            seen,
        )
    }
}

impl DynamicTablePolicy for RecordingPolicy {
    fn should_insert<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        candidate: InsertCandidate<'_, N, V>,
    ) -> bool {
        self.seen.borrow_mut().push((
            IntoIter::new(candidate.name().as_buf()).collect(),
            IntoIter::new(candidate.value().as_buf()).collect(),
        ));
        self.allow
    }
}

#[nitori_call::call(sync)]
async fn apply_encoder_bytes<F: ReadChunk<Metadata = ()>>(
    bytes: &mut impl ReceiverAccess<Family = F>,
    decoder: &mut DecoderTable,
    peer_max: VarInt,
) -> Result<(), crate::qpack_table::EncoderInstructionError>
where
    <F as Read>::Error: core::fmt::Debug,
{
    let mut stream = EncoderStream::new(bytes, EncoderStreamLimits::for_table_capacity(peer_max));
    while let Some(instr) = stream
        .next_instruction::<EntryBytes, Vec<u8>, (), _>()
        .await
        .unwrap()
    {
        decoder.apply(instr)?;
    }
    Ok(())
}

fn setup_tables(
    capacity: u32,
) -> (
    QpackTables<RecordingPolicy, Ring>,
    DecoderTable,
    SeenCandidates,
) {
    let cap = VarInt::from_u32(capacity);
    let (policy, seen) = RecordingPolicy::allow_all();
    let mut tables = QpackTables::new(cap, policy, (), &crate::wakes::Wakes::default());
    tables.apply_peer_settings(cap);
    // Simulate encoder stream open & initial SetDynamicTableCapacity written.
    let cx = Context::from_waker(Waker::noop());
    let mut decoder = DecoderTable::new(cap);
    if let Poll::Ready(octets) = tables.poll_encoder_instruction_octets(&cx) {
        Bytes::from(octets)
            .sync_apply_encoder_bytes_unpin(&mut decoder, cap)
            .unwrap();
    }
    tables.finish_encoder_instruction_write();
    (tables, decoder, seen)
}

fn flush_encoder_instructions<P, S: EncoderStore>(
    tables: &mut QpackTables<P, S>,
    decoder: &mut DecoderTable,
    peer_max: VarInt,
) -> Vec<u8> {
    let cx = Context::from_waker(Waker::noop());
    let mut written = Vec::new();
    while let Poll::Ready(octets) = tables.poll_encoder_instruction_octets(&cx) {
        written.extend_from_slice(&octets);
        Bytes::from(octets)
            .sync_apply_encoder_bytes_unpin(decoder, peer_max)
            .unwrap();
        tables.finish_encoder_instruction_write();
    }
    written
}

fn encode_payload<P: DynamicTablePolicy, S: EncoderStore>(
    tables: &mut QpackTables<P, S>,
    id: StreamId,
    headers: &Headers,
) -> FieldSectionPayload<Bytes, Bytes> {
    tables
        .encode_headers(id, headers.clone())
        .unwrap()
        .0
        .into_payload()
}

fn encode_to_bytes(payload: FieldSectionPayload<Bytes, Bytes>) -> Bytes {
    let mut out = BytesMut::new();
    out.sync_encode_unpin(payload).unwrap();
    out.freeze()
}

fn parse_wire_lines(
    wire: Bytes,
    decoder: &DecoderTable,
) -> (
    SectionPrefix,
    InsertCount,
    Vec<WireFieldLine<Bytes, Vec<u8>>>,
) {
    let mut rest = wire;
    let prefix = rest.sync_decode_unpin::<SectionPrefix>().unwrap();
    let SectionStatus::Ready(section) =
        read_section::<_, Vec<u8>, _>(prefix, rest, decoder, 16384, 16384).unwrap()
    else {
        panic!("zero-blocking section must not block");
    };
    let ric = section.required_insert_count;
    let lines = section.fields.map(|r| r.unwrap().line).collect();
    (prefix, ric, lines)
}

fn get_headers(extra: &[(&'static str, &'static str, FieldIndexing)]) -> Headers {
    let mut fields = FieldSection::new();
    for &(name, value, indexing) in extra {
        fields.append(HttpFieldLine {
            name: FieldName::from_static(name).unwrap(),
            value: FieldValue::from_static(value).unwrap(),
            indexing,
        });
    }
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: marked(Method::GET),
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(Authority::new(b"example.com").unwrap())),
            path: marked(PathAndQuery::from_static("/").unwrap()),
        }),
        fields,
    }
}

fn trailers_with(extra: &[(&'static str, &'static str, FieldIndexing)]) -> Headers {
    let mut fields = FieldSection::new();
    for &(name, value, indexing) in extra {
        fields.append(HttpFieldLine {
            name: FieldName::from_static(name).unwrap(),
            value: FieldValue::from_static(value).unwrap(),
            indexing,
        });
    }
    Headers {
        pseudo: PseudoHeaders::Trailers,
        fields,
    }
}

#[test]
fn segmented_candidates_reach_the_policy_and_pending_literal_in_wire_order() {
    let (mut tables, _, seen) = setup_tables(256);
    let mut batch = Vec::new();
    let mut references = Vec::new();
    let pending = {
        let name = *b"x-example";
        let value = *b"Value";
        tables.encode_field(
            FlattenedField {
                name: (&name[..3]).chain(&name[3..]),
                value: (&value[..2]).chain(&value[2..]),
                indexing: FieldIndexing::Allow,
            },
            true,
            true,
            &mut batch,
            &mut references,
        )
    };
    let PendingLine::LiteralWithLiteralName {
        never_index,
        name,
        value,
    } = pending
    else {
        panic!("an unacknowledged insertion must still be sent literally");
    };
    assert!(!never_index);
    assert_eq!(&name[..], b"x-example");
    assert_eq!(&value[..], b"Value");
    assert_eq!(&*seen.borrow(), &[(name.to_vec(), value.to_vec())]);
    assert!(!batch.is_empty());
    assert!(references.is_empty());
}

#[test]
fn static_lookup_matches_wire_bytes_at_every_split() {
    let cases = [
        (
            b"content-type".as_slice(),
            b"application/json".as_slice(),
            (Some(46), Some(44)),
        ),
        (b"content-type", b"application/JSON", (None, Some(44))),
        (b"Content-Type", b"application/json", (None, None)),
        (b"content-type", b"", (None, Some(44))),
        (b":authority", b"", (Some(0), Some(0))),
    ];
    for (name_bytes, value_bytes, expected) in cases {
        for name_split in 0..=name_bytes.len() {
            let (first, last) = name_bytes.split_at(name_split);
            let name = first.chain(last);
            for value_split in 0..=value_bytes.len() {
                let (first, last) = value_bytes.split_at(value_split);
                let value = first.chain(last);
                assert_eq!(
                    lookup_static(&name, &value),
                    expected,
                    "{name_bytes:?} at {name_split}, {value_bytes:?} at {value_split}",
                );
                assert_eq!(value.remaining(), value_bytes.len());
            }
            assert_eq!(name.remaining(), name_bytes.len());
        }
    }
}

#[test]
fn static_lookup_borrows_the_remainder_of_advanced_chains() {
    let mut name = b"_content".as_slice().chain(b"-type".as_slice());
    let mut value = b"_application/".as_slice().chain(b"json".as_slice());
    name.advance(1);
    value.advance(1);

    assert_eq!(lookup_static(&name, &value), (Some(46), Some(44)));
    assert_eq!(name.chunk(), b"content");
    assert_eq!(name.remaining(), b"content-type".len());
    assert_eq!(value.chunk(), b"application/");
    assert_eq!(value.remaining(), b"application/json".len());
}

#[test]
fn inserts_for_future_sections_without_blocking_current_section_and_respects_backpressure() {
    let (mut tables, mut decoder, _) = setup_tables(512);
    let peer_max = VarInt::from_u32(512);
    let headers = get_headers(&[("x-custom", "val", FieldIndexing::Allow)]);

    // First section inserts `:authority: example.com` (0) and `x-custom: val` (1),
    // but does NOT reference them (RIC == 0, zero blocking).
    let payload1 = encode_payload(&mut tables, stream(0), &headers);
    assert_eq!(payload1.prefix(), SectionPrefix::default());
    let wire1 = encode_to_bytes(payload1);
    let HeadersOutcome::Ready {
        headers: decoded1,
        required_insert_count: 0,
    } = decode_headers(HeadersKind::Request, wire1, 16384, &decoder)
    else {
        panic!("expected ready with RIC 0");
    };
    assert_eq!(decoded1, headers);
    assert_eq!(tables.encoder.inserted(), InsertCount::new(2));

    // Before the pending encoder batch is flushed, `can_insert()` is false
    // (backpressure), so encoding another field emits no new insertions.
    let other = trailers_with(&[("x-another", "v2", FieldIndexing::Allow)]);
    let payload_bp = encode_payload(&mut tables, stream(4), &other);
    assert_eq!(payload_bp.prefix(), SectionPrefix::default());
    assert_eq!(tables.encoder.inserted(), InsertCount::new(2));

    // Flush encoder instructions to peer decoder and acknowledge via InsertCountIncrement(2).
    let flushed = flush_encoder_instructions(&mut tables, &mut decoder, peer_max);
    assert!(!flushed.is_empty());
    tables
        .encoder
        .apply(&DecoderInstruction::InsertCountIncrement(
            InsertCountIncrement {
                increment: Value {
                    value: PrefixedField::shortest(Increment::new(
                        core::num::NonZeroU64::new(2).unwrap(),
                    )),
                    metadata: (),
                },
            },
        ))
        .unwrap();

    // Now the next section hits both dynamic entries (`:authority` and `x-custom`)
    // with relative indices and RIC = Base = 2.
    let payload2 = encode_payload(&mut tables, stream(8), &headers);
    let wire2 = encode_to_bytes(payload2);
    let (prefix2, ric2, lines2) = parse_wire_lines(wire2.clone(), &decoder);
    assert_eq!(ric2, InsertCount::new(2));
    assert!(!prefix2.is_negative());
    assert_eq!(prefix2.delta_base().value().get(), 0);
    assert!(matches!(
        lines2[2],
        WireFieldLine::Indexed {
            index: TableIndex::Relative { .. }
        }
    ));
    assert!(matches!(
        lines2[4],
        WireFieldLine::Indexed {
            index: TableIndex::Relative { .. }
        }
    ));
    let HeadersOutcome::Ready {
        headers: decoded2,
        required_insert_count: 2,
    } = decode_headers(HeadersKind::Request, wire2, 16384, &decoder)
    else {
        panic!("expected ready with RIC 2");
    };
    assert_eq!(decoded2, headers);

    // Acknowledge stream 8 via SectionAcknowledgment -> releases ref_counts.
    tables
        .encoder
        .apply(&DecoderInstruction::SectionAcknowledgment(
            SectionAcknowledgment {
                stream_id: Value {
                    value: PrefixedField::shortest(InstructionStreamId::new(VarInt::from_u32(8))),
                    metadata: (),
                },
            },
        ))
        .unwrap();
}

#[test]
fn no_insert_and_never_respect_policy_and_indexing_rules() {
    let (mut tables, mut decoder, seen) = setup_tables(512);
    let peer_max = VarInt::from_u32(512);

    // Populate and acknowledge `x-known: one` (abs 0) and `x-name-only: a` (abs 1).
    let seed = trailers_with(&[
        ("x-known", "one", FieldIndexing::Allow),
        ("x-name-only", "a", FieldIndexing::Allow),
    ]);
    let _ = tables.encode_headers(stream(0), seed);
    flush_encoder_instructions(&mut tables, &mut decoder, peer_max);
    tables
        .encoder
        .apply(&DecoderInstruction::InsertCountIncrement(
            InsertCountIncrement {
                increment: Value {
                    value: PrefixedField::shortest(Increment::new(
                        core::num::NonZeroU64::new(2).unwrap(),
                    )),
                    metadata: (),
                },
            },
        ))
        .unwrap();
    seen.borrow_mut().clear();

    let mixed = trailers_with(&[
        // NoInsert exact match -> uses DynamicIndexed!
        ("x-known", "one", FieldIndexing::NoInsert),
        // NoInsert fresh value -> must NOT insert or call policy, uses dynamic name ref, N=0.
        ("x-name-only", "b", FieldIndexing::NoInsert),
        // NoInsert brand new -> must NOT insert or call policy, literal name, N=0.
        ("x-fresh-noinsert", "v", FieldIndexing::NoInsert),
        // Never exact match in static table (cookie: "") -> must NOT use Indexed, N=1!
        ("cookie", "", FieldIndexing::Never),
        // Never exact match in dynamic table (x-known: one) -> must NOT use DynamicIndexed;
        // uses dynamic name ref (abs 0) with N=1!
        ("x-known", "one", FieldIndexing::Never),
        // Never brand new -> must NOT insert or call policy, literal name with N=1!
        ("x-never", "secret", FieldIndexing::Never),
    ]);

    let payload = encode_payload(&mut tables, stream(4), &mixed);
    assert!(
        seen.borrow().is_empty(),
        "NoInsert and Never must never consult policy"
    );
    assert_eq!(tables.encoder.inserted(), InsertCount::new(2));

    let wire = encode_to_bytes(payload);
    let (_, ric, lines) = parse_wire_lines(wire.clone(), &decoder);
    assert_eq!(ric, InsertCount::new(2));
    assert!(matches!(
        lines[0],
        WireFieldLine::Indexed {
            index: TableIndex::Relative { .. }
        }
    ));
    assert!(matches!(
        lines[1],
        WireFieldLine::LiteralWithNameReference {
            never_index: false,
            name: TableIndex::Relative { .. },
            ..
        }
    ));
    assert!(matches!(
        lines[2],
        WireFieldLine::LiteralWithLiteralName {
            never_index: false,
            ..
        }
    ));
    assert!(matches!(
        lines[3],
        WireFieldLine::LiteralWithNameReference {
            never_index: true,
            name: TableIndex::Static { .. },
            ..
        }
    ));
    assert!(matches!(
        lines[4],
        WireFieldLine::LiteralWithNameReference {
            never_index: true,
            name: TableIndex::Relative { .. },
            ..
        }
    ));
    assert!(matches!(
        lines[5],
        WireFieldLine::LiteralWithLiteralName {
            never_index: true,
            ..
        }
    ));

    let expected_decoded = trailers_with(&[
        ("x-known", "one", FieldIndexing::Allow),
        ("x-name-only", "b", FieldIndexing::Allow),
        ("x-fresh-noinsert", "v", FieldIndexing::Allow),
        ("cookie", "", FieldIndexing::Never),
        ("x-known", "one", FieldIndexing::Never),
        ("x-never", "secret", FieldIndexing::Never),
    ]);
    let HeadersOutcome::Ready { headers, .. } =
        decode_headers(HeadersKind::Trailers, wire, 16384, &decoder)
    else {
        panic!("expected ready");
    };
    assert_eq!(headers, expected_decoded);

    // The Never line did not evict or invalidate the existing `(x-known, one)` entry:
    // a subsequent Allow section still hits the dynamic table index.
    let followup = trailers_with(&[("x-known", "one", FieldIndexing::Allow)]);
    let followup_wire = encode_to_bytes(encode_payload(&mut tables, stream(8), &followup));
    let (_, followup_ric, followup_lines) = parse_wire_lines(followup_wire, &decoder);
    assert_eq!(followup_ric, InsertCount::new(1));
    assert!(matches!(
        followup_lines[0],
        WireFieldLine::Indexed {
            index: TableIndex::Relative { .. }
        }
    ));
}

#[test]
fn zero_capacity_never_inserts_and_emits_zero_ric() {
    let (mut tables, decoder, seen) = setup_tables(0);
    let headers = get_headers(&[
        ("user-agent", "hatate/1.0", FieldIndexing::Allow),
        ("accept", "*/*", FieldIndexing::Allow),
    ]);
    let payload = encode_payload(&mut tables, stream(0), &headers);
    assert_eq!(payload.prefix(), SectionPrefix::default());
    assert_eq!(tables.encoder.inserted(), InsertCount::ZERO);
    assert!(seen.borrow().is_empty());

    let wire = encode_to_bytes(payload);
    let HeadersOutcome::Ready {
        headers: decoded,
        required_insert_count: 0,
    } = decode_headers(HeadersKind::Request, wire, 16384, &decoder)
    else {
        panic!("expected ready with RIC 0");
    };
    assert_eq!(decoded, headers);
}

#[test]
fn repeated_reference_in_same_section_retains_once_and_blocks_eviction_in_same_section() {
    // Each `x-a: 1` is 3 + 1 + 32 = 36 bytes; capacity 72 holds 2 entries.
    let (mut tables, mut decoder, _) = setup_tables(72);
    let peer_max = VarInt::from_u32(72);

    let seed = trailers_with(&[
        ("x-a", "1", FieldIndexing::Allow),
        ("x-b", "2", FieldIndexing::Allow),
    ]);
    let _ = tables.encode_headers(stream(0), seed);
    flush_encoder_instructions(&mut tables, &mut decoder, peer_max);
    tables
        .encoder
        .apply(&DecoderInstruction::InsertCountIncrement(
            InsertCountIncrement {
                increment: Value {
                    value: PrefixedField::shortest(Increment::new(
                        core::num::NonZeroU64::new(2).unwrap(),
                    )),
                    metadata: (),
                },
            },
        ))
        .unwrap();

    // This section references abs 0 (`x-a: 1`) TWICE, and also has a third
    // `Allow` field (`x-c: 3`) that would need to evict abs 0! Because abs 0 was
    // retained on the first hit, `try_insert("x-c", "3")` must NOT evict it.
    let headers = trailers_with(&[
        ("x-a", "1", FieldIndexing::Allow),
        ("x-a", "1", FieldIndexing::Allow),
        ("x-c", "3", FieldIndexing::Allow),
    ]);
    let payload = encode_payload(&mut tables, stream(4), &headers);
    assert_eq!(
        tables.encoder.inserted(),
        InsertCount::new(2),
        "retained entry abs 0 blocks eviction within the same section"
    );
    assert!(tables.encoder.has_exact(b"x-a", b"1"));

    let wire = encode_to_bytes(payload);
    let HeadersOutcome::Ready {
        headers: decoded,
        required_insert_count: 1,
    } = decode_headers(HeadersKind::Trailers, wire, 16384, &decoder)
    else {
        panic!("expected ready with RIC 1");
    };
    assert_eq!(decoded, headers);

    // One SectionAcknowledgment on stream 4 releases the single retention,
    // after which a new insertion can evict abs 0.
    tables
        .encoder
        .apply(&DecoderInstruction::SectionAcknowledgment(
            SectionAcknowledgment {
                stream_id: Value {
                    value: PrefixedField::shortest(InstructionStreamId::new(VarInt::from_u32(4))),
                    metadata: (),
                },
            },
        ))
        .unwrap();
    assert!(tables.encoder.try_insert(b"x-c", b"3", true).is_some());
    assert!(!tables.encoder.has_exact(b"x-a", b"1"));
}

#[test]
fn flattened_pseudo_headers_match_the_base_request_and_response_forms() {
    let (mut tables, decoder, _) = setup_tables(0);
    let forms = [
        get_headers(&[("accept", "*/*", FieldIndexing::Allow)]),
        Headers {
            pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Asterisk {
                method_indexing: FieldIndexing::Allow,
                scheme: marked(Scheme::HTTPS),
                authority: Some(marked(Authority::new(b"example.com").unwrap())),
                path_indexing: FieldIndexing::Allow,
            }),
            fields: FieldSection::new(),
        },
        Headers {
            pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Connect {
                method_indexing: FieldIndexing::Allow,
                authority: marked(Authority::new(b"example.com:443").unwrap()),
            }),
            fields: FieldSection::new(),
        },
        Headers {
            pseudo: PseudoHeaders::Response(marked(StatusCode::new(200).unwrap())),
            fields: FieldSection::new(),
        },
    ];
    for (idx, headers) in forms.iter().enumerate() {
        let kind = headers.pseudo.kind();
        let payload = encode_payload(&mut tables, stream((idx as u32) * 4), headers);
        let wire = encode_to_bytes(payload);
        let HeadersOutcome::Ready {
            headers: decoded,
            required_insert_count: 0,
        } = decode_headers(kind, wire, 16384, &decoder)
        else {
            panic!("expected ready for form {idx}");
        };
        assert_eq!(&decoded, headers);
    }
}

#[test]
fn reference_to_oldest_entry_only_requires_one_more_than_its_index() {
    let (mut tables, mut decoder, _) = setup_tables(512);
    let peer_max = VarInt::from_u32(512);
    let seed = trailers_with(&[
        ("x-0", "v0", FieldIndexing::Allow),
        ("x-1", "v1", FieldIndexing::Allow),
    ]);
    let _ = tables.encode_headers(stream(0), seed);
    flush_encoder_instructions(&mut tables, &mut decoder, peer_max);
    tables
        .encoder
        .apply(&DecoderInstruction::InsertCountIncrement(
            InsertCountIncrement {
                increment: Value {
                    value: PrefixedField::shortest(Increment::new(
                        core::num::NonZeroU64::new(2).unwrap(),
                    )),
                    metadata: (),
                },
            },
        ))
        .unwrap();

    // Only references entry 0 (even though entry 1 is also known_received):
    // RIC == 1, Base == 1, relative index == 1 - 1 - 0 == 0.
    let only_zero = trailers_with(&[("x-0", "v0", FieldIndexing::Allow)]);
    let payload = encode_payload(&mut tables, stream(4), &only_zero);
    let wire = encode_to_bytes(payload);
    let (_, ric, lines) = parse_wire_lines(wire.clone(), &decoder);
    assert_eq!(ric, InsertCount::new(1));
    assert!(matches!(
        lines[0],
        WireFieldLine::Indexed {
            index: TableIndex::Relative { index }
        } if index.value().get() == 0
    ));
    let _ = AbsoluteIndex::ZERO;
}
