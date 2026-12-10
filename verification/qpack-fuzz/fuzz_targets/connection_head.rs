//! Read arbitrary field sections as the `Headers` of a request, a response
//! and trailers, as the reader of a request stream reads a HEADERS frame (the
//! prefix, then the lines of the kind of section, then the `Headers`), and
//! check what comes of them: no panic; headers that were read have the
//! pseudo-header fields of the kind they were read as, and write back, as the
//! writer of a request stream writes a HEADERS frame, to a section that reads
//! as the same headers against the empty table; headers that were read, or
//! whose message is malformed, have a section no larger than the limit, by an
//! independent count of the decoded lines.
//!
//! The input is `[kind, limit (2 octets), mode, ...]`. The kind is taken
//! modulo 3: request, response, trailers. Mode 0 reads the rest as a section
//! of the empty table. Any other mode builds a dynamic table from the rest:
//! a maximum capacity (2 octets), the number of evicted insertions (2
//! octets, shifted by an amount that the mode gives), a count of entries and
//! each entry's lengths and octets; the rest after that is the section.
#![no_main]

use bytes::{Bytes, BytesMut};
use hatate_connection::HeadersKind;
use hatate_connection::test_support::{HeadersOutcome, decode_headers, encode_headers};
use hatate_qpack::{
    field_line::FieldLine as WireFieldLine,
    section::{
        AbsoluteIndex, DynamicEntry, DynamicTable, EmptyTable, InsertCount, SectionPrefix,
        SectionStatus, read_section,
    },
};
use libfuzzer_sys::fuzz_target;
use nitori_codec::host::DecodeHostExt as _;
use sakuya_var_int::VarInt;

/// A table from the input, with its entries in a plain vector.
struct Table {
    max_capacity: u64,
    evicted: u64,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
}

impl DynamicTable for Table {
    type Bytes = Bytes;

    fn max_capacity(&self) -> VarInt {
        VarInt::try_from(self.max_capacity).unwrap_or(VarInt::MAX)
    }

    fn total_inserts(&self) -> InsertCount {
        InsertCount::new(self.evicted + self.entries.len() as u64)
    }

    fn entry(&self, absolute_index: AbsoluteIndex) -> Option<DynamicEntry<Bytes>> {
        let position = usize::try_from(absolute_index.get().checked_sub(self.evicted)?).ok()?;
        let (name, value) = self.entries.get(position)?;
        Some(DynamicEntry {
            name: Bytes::copy_from_slice(name),
            value: Bytes::copy_from_slice(value),
        })
    }
}

fn table_from(mode: u8, data: &[u8]) -> Option<(Table, &[u8])> {
    let [c1, c2, e1, e2, count, data @ ..] = data else {
        return None;
    };
    let mut data = data;
    let shift = u32::from(mode - 1) % 48;
    let mut table = Table {
        max_capacity: u64::from(u16::from_be_bytes([*c1, *c2])),
        evicted: u64::from(u16::from_be_bytes([*e1, *e2])) << shift,
        entries: Vec::new(),
    };
    for _ in 0..*count % 16 {
        let [lengths, tail @ ..] = data else { break };
        let (name, tail) = tail.split_at(usize::from(lengths & 0x0f).min(tail.len()));
        let (value, tail) = tail.split_at(usize::from(lengths >> 4).min(tail.len()));
        table.entries.push((name.to_vec(), value.to_vec()));
        data = tail;
    }
    Some((table, data))
}

struct WireFieldInfo {
    name: Vec<u8>,
    never_index: bool,
}

fn is_never_index<S, H>(line: &WireFieldLine<S, H>) -> bool {
    matches!(
        line,
        WireFieldLine::LiteralWithNameReference {
            never_index: true,
            ..
        } | WireFieldLine::LiteralWithLiteralName {
            never_index: true,
            ..
        }
    )
}

fn is_default_sensitive(name: &[u8]) -> bool {
    matches!(
        name,
        b"authorization" | b"proxy-authorization" | b"cookie" | b"set-cookie"
    )
}

/// The size of the section `payload` as RFC 9114 §4.2.2 counts it and each
/// non-pseudo field's wire `(name, never_index)` flag, or `None` where a line
/// does not decode or the section is blocked.
fn independent_inspect<T: DynamicTable<Bytes = Bytes>>(
    payload: &[u8],
    table: &T,
) -> Option<(u128, Vec<WireFieldInfo>)> {
    let mut rest = payload;
    let prefix = rest.sync_decode_unpin::<SectionPrefix>().ok()?;
    let SectionStatus::Ready(section) =
        read_section::<_, Vec<u8>, _>(prefix, rest, table, usize::MAX, usize::MAX).ok()?
    else {
        return None;
    };
    let mut size = 0u128;
    let mut regular_lines = Vec::new();
    for field in section.fields {
        let field = field.ok()?;
        let name = field.name.as_ref();
        size += (name.len() + field.value.as_ref().len() + 32) as u128;
        if !name.starts_with(b":") {
            regular_lines.push(WireFieldInfo {
                name: name.to_vec(),
                never_index: is_never_index(&field.line),
            });
        }
    }
    Some((size, regular_lines))
}

fn sample_indexing(never: bool) -> hatate_connection::Headers {
    let first_byte = if never { 0x31 } else { 0x21 };
    let wire = Bytes::copy_from_slice(&[0x00, 0x00, first_byte, b'x', 0x01, b'v']);
    let HeadersOutcome::Ready { headers, .. } =
        decode_headers(HeadersKind::Trailers, wire, usize::MAX, &EmptyTable)
    else {
        panic!("sample trailers must decode");
    };
    headers
}

fn check(
    kind: HeadersKind,
    limit: usize,
    payload: &[u8],
    table: &(impl DynamicTable<Bytes = Bytes> + Sized),
) {
    let outcome = decode_headers(kind, Bytes::copy_from_slice(payload), limit, table);
    let headers = match outcome {
        HeadersOutcome::Ready { headers, .. } => Some(headers),
        // A section whose message is malformed was read all the same: it
        // decodes, and within the limit.
        HeadersOutcome::Malformed { .. } => None,
        _ => return,
    };
    let (size, wire_regular) = independent_inspect(payload, table)
        .expect("headers were read from a section that does not decode");
    assert!(size <= limit as u128, "size {size} over limit {limit}");
    let Some(headers) = headers else {
        return;
    };
    assert_eq!(headers.pseudo.kind(), kind);

    let never_indexing = sample_indexing(true).fields.iter().next().unwrap().indexing;
    let allow_indexing = sample_indexing(false)
        .fields
        .iter()
        .next()
        .unwrap()
        .indexing;
    assert_eq!(headers.fields.len(), wire_regular.len());
    for (decoded_line, wire_info) in headers.fields.iter().zip(&wire_regular) {
        let expected = if wire_info.never_index || is_default_sensitive(&wire_info.name) {
            never_indexing
        } else {
            allow_indexing
        };
        assert_eq!(decoded_line.indexing, expected);
    }

    let mut written = BytesMut::new();
    encode_headers(&headers, &mut written);
    let written = written.freeze();
    let (_, written_regular) = independent_inspect(&written, &EmptyTable)
        .expect("encoded headers must decode against empty table");
    assert_eq!(written_regular.len(), headers.fields.len());
    for (decoded_line, written_info) in headers.fields.iter().zip(&written_regular) {
        assert_eq!(
            written_info.never_index,
            decoded_line.indexing == never_indexing
        );
    }
    match decode_headers(kind, written.clone(), usize::MAX, &EmptyTable) {
        HeadersOutcome::Ready {
            headers: again,
            required_insert_count: 0,
        } => assert_eq!(again, headers),
        other => panic!("written headers {headers:?} read as {other:?} from {written:?}"),
    }

    // Explicitly marking all fields as `Never` must survive `encode_headers` -> `decode_headers`
    // and force `never_index = true` on every non-pseudo wire field line.
    if !headers.fields.is_empty() {
        let mut all_never = headers;
        for line in all_never.fields.iter_mut() {
            line.indexing = never_indexing;
        }
        let mut never_written = BytesMut::new();
        encode_headers(&all_never, &mut never_written);
        let never_written = never_written.freeze();
        let (_, never_wire) = independent_inspect(&never_written, &EmptyTable)
            .expect("never-indexed headers must decode against empty table");
        assert!(never_wire.iter().all(|info| info.never_index));
        match decode_headers(kind, never_written.clone(), usize::MAX, &EmptyTable) {
            HeadersOutcome::Ready {
                headers: decoded_never,
                required_insert_count: 0,
            } => assert_eq!(decoded_never, all_never),
            other => panic!("never headers read as {other:?} from {never_written:?}"),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let [kind, high, low, mode, rest @ ..] = data else {
        return;
    };
    let kind = match kind % 3 {
        0 => HeadersKind::Request,
        1 => HeadersKind::Response,
        _ => HeadersKind::Trailers,
    };
    let limit = usize::from(u16::from_be_bytes([*high, *low]));
    if *mode == 0 {
        check(kind, limit, rest, &EmptyTable);
    } else if let Some((table, payload)) = table_from(*mode, rest) {
        check(kind, limit, payload, &table);
    }
});
