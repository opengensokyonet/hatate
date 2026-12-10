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
use hatate_qpack::section::{
    AbsoluteIndex, DynamicEntry, DynamicTable, EmptyTable, InsertCount, SectionPrefix,
    SectionStatus, read_section,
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

/// The size of the section `payload` as RFC 9114 §4.2.2 counts it, with each
/// line counted as the section reader of QPACK decodes it, or `None` where
/// a line does not decode or the section is blocked.
fn independent_size<T: DynamicTable<Bytes = Bytes>>(payload: &[u8], table: &T) -> Option<u128> {
    let mut rest = payload;
    let prefix = rest.sync_decode_unpin::<SectionPrefix>().ok()?;
    let SectionStatus::Ready(section) =
        read_section::<_, Vec<u8>, _>(prefix, rest, table, usize::MAX, usize::MAX).ok()?
    else {
        return None;
    };
    let mut size = 0u128;
    for field in section.fields {
        let field = field.ok()?;
        size += (field.name.as_ref().len() + field.value.as_ref().len() + 32) as u128;
    }
    Some(size)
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
    let size = independent_size(payload, table)
        .expect("headers were read from a section that does not decode");
    assert!(size <= limit as u128, "size {size} over limit {limit}");
    let Some(headers) = headers else {
        return;
    };
    assert_eq!(headers.pseudo.kind(), kind);

    let mut written = BytesMut::new();
    encode_headers(&headers, &mut written);
    let written = written.freeze();
    match decode_headers(kind, written.clone(), usize::MAX, &EmptyTable) {
        HeadersOutcome::Ready {
            headers: again,
            required_insert_count: 0,
        } => assert_eq!(again, headers),
        other => panic!("written headers {headers:?} read as {other:?} from {written:?}"),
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
