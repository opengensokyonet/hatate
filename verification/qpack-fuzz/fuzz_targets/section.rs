//! Compare section parsing with unrestricted single-line decoding plus
//! independent reconstruction of the Required Insert Count and Base,
//! independent resolution of references against the table and independent
//! decoded-size accounting. An accepted section of the empty table writes
//! back to the octets it was read from.
//!
//! The input is `[literal limit, section limit (2 octets), mode, ...]`. Mode
//! 0 reads the rest as a section of the empty table. Any other mode builds a
//! dynamic table from the rest: a maximum capacity (2 octets), the number of
//! evicted insertions (2 octets, shifted by an amount that the mode gives),
//! a count of entries and each entry's lengths and octets, then a style
//! octet. An even style reads what follows as a section, prefix included;
//! an odd one builds the prefix of a Required Insert Count and a Base that
//! the next two octets choose, and reads what follows as the lines.
#![no_main]

use bytes::{Bytes, BytesMut};
use hatate_qpack::{
    field_line::{FieldLine, TableIndex, read_field_line},
    integer::{self, PrefixedInt},
    section::{
        AbsoluteIndex, DecodeSectionPrefixError, DynamicEntry, DynamicTable, EmptyTable,
        EncodeSectionPrefixError, FieldSectionPayload, Fields, InsertCount, PrefixError, Section,
        SectionPrefix, SectionStatus, read_section,
    },
};
use libfuzzer_sys::fuzz_target;
use nitori_codec::host::{DecodeHostExt as _, EncodeHostExt as _};
use nitori_io::KnownLen as _;
use sakuya_var_int::VarInt;

type Line<'a> = FieldLine<&'a [u8], BytesMut>;

/// Why a section in memory could not be read.
#[derive(Debug)]
enum Failure {
    /// The prefix could not be read from the octets.
    Read,
    /// The prefix does not stand for a count and a Base against the table.
    Prefix(PrefixError),
}

/// A section in memory: its prefix read from the start of the octets, then
/// the lines after it.
fn read_whole<'t, 'a, T: DynamicTable>(
    wire: &'a [u8],
    table: &'t T,
    literal: usize,
    total: usize,
) -> Result<SectionStatus<'t, &'a [u8], BytesMut, T>, Failure> {
    let mut rest = wire;
    let prefix = rest
        .sync_decode_unpin::<SectionPrefix>()
        .map_err(|_: DecodeSectionPrefixError<!>| Failure::Read)?;
    read_section(prefix, rest, table, literal, total).map_err(Failure::Prefix)
}

/// A table from the input, with its entries in a plain vector.
struct Table {
    max_capacity: u64,
    evicted: u64,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Table {
    fn total(&self) -> u64 {
        self.evicted + self.entries.len() as u64
    }

    /// The entry by its absolute index, found without `DynamicTable`.
    fn lookup(&self, absolute: u64) -> Option<&(Vec<u8>, Vec<u8>)> {
        let position = absolute.checked_sub(self.evicted)?;
        self.entries.get(usize::try_from(position).ok()?)
    }
}

impl DynamicTable for Table {
    type Bytes = Bytes;

    fn max_capacity(&self) -> VarInt {
        VarInt::try_from(self.max_capacity).unwrap_or(VarInt::MAX)
    }

    fn total_inserts(&self) -> InsertCount {
        InsertCount::new(self.total())
    }

    fn entry(&self, absolute_index: AbsoluteIndex) -> Option<DynamicEntry<Bytes>> {
        let (name, value) = self.lookup(absolute_index.get())?;
        Some(DynamicEntry {
            name: Bytes::copy_from_slice(name),
            value: Bytes::copy_from_slice(value),
        })
    }
}

/// The Required Insert Count that an Encoded Insert Count stands for: the
/// one value in the window of the full range below the largest that the
/// table allows, that the encoder would have encoded as it is. Zero is
/// encoded as zero only.
fn expected_required(encoded: u64, table: &Table) -> Option<u64> {
    if encoded == 0 {
        return Some(0);
    }
    let max_entries = u128::from(table.max_capacity / 32);
    let full = 2 * max_entries;
    let largest = u128::from(table.total()) + max_entries;
    let offset = u128::from(encoded) - 1;
    if offset >= full || largest < offset {
        return None;
    }
    let required = offset + (largest - offset) / full * full;
    if required == 0 {
        return None;
    }
    u64::try_from(required).ok()
}

/// What a section's lines resolve against: its numbers and the table.
struct Context<'a> {
    table: &'a Table,
    required: u64,
    base: u64,
}

struct Resolved<'a> {
    name: &'a [u8],
    value: &'a [u8],
    longest_literal: usize,
    absolute_index: Option<u64>,
}

impl Context<'_> {
    /// The octets a line resolves to, or `None` where the section is
    /// invalid: a reference that the rules of RFC 9204 do not allow.
    fn resolve<'a>(&'a self, line: &'a Line<'_>) -> Option<Resolved<'a>> {
        let dynamic = |index: &TableIndex| {
            let absolute = match index {
                TableIndex::Relative { index } => {
                    self.base.checked_sub(index.value().get())?.checked_sub(1)?
                }
                TableIndex::PostBase { index } => {
                    u64::try_from(u128::from(self.base) + u128::from(index.value().get())).ok()?
                }
                TableIndex::Static { .. } => unreachable!(),
            };
            if absolute >= self.required {
                return None;
            }
            self.table.lookup(absolute).map(|entry| (absolute, entry))
        };
        match line {
            FieldLine::Indexed {
                index: TableIndex::Static { index },
            } => {
                let hatate_qpack::static_table::StaticEntry { name, value } = index.value().entry();
                Some(Resolved {
                    name,
                    value,
                    absolute_index: None,
                    longest_literal: 0,
                })
            }
            FieldLine::Indexed { index } => {
                let (absolute, (name, value)) = dynamic(index)?;
                Some(Resolved {
                    name,
                    value,
                    absolute_index: Some(absolute),
                    longest_literal: 0,
                })
            }
            FieldLine::LiteralWithNameReference { name, value, .. } => {
                let (absolute_index, name) = match name {
                    TableIndex::Static { index } => (None, index.value().entry().name),
                    name => {
                        let (absolute, entry) = dynamic(name)?;
                        (Some(absolute), entry.0.as_slice())
                    }
                };
                Some(Resolved {
                    absolute_index,
                    name,
                    value: value.as_ref(),
                    longest_literal: value.as_ref().len(),
                })
            }
            FieldLine::LiteralWithLiteralName { name, value, .. } => Some(Resolved {
                absolute_index: None,
                name: name.as_ref(),
                value: value.as_ref(),
                longest_literal: name.as_ref().len().max(value.as_ref().len()),
            }),
        }
    }
}

/// The result of walking the lines of a section.
struct Walk<'a> {
    /// The lines read, up to and including the first that was refused.
    rows: Vec<Line<'a>>,
    /// The octets of the lines that were accepted.
    accepted: usize,
}

/// Read the lines of `body` one at a time as the section's iterator does, and
/// check the iterator against them.
fn walk<'a, T: DynamicTable>(
    mut fields: Fields<'_, &'a [u8], BytesMut, T>,
    body: &'a [u8],
    context: &Context<'_>,
    literal: usize,
    total: usize,
) -> Walk<'a> {
    let mut rest = body;
    let mut consumed = 0;
    let mut walk = Walk {
        rows: Vec::new(),
        accepted: 0,
    };
    while !rest.is_empty() {
        let Ok(line) = read_field_line::<_, BytesMut>(&mut rest, usize::MAX) else {
            assert!(fields.next().unwrap().is_err());
            break;
        };
        let Some(expected) = context.resolve(&line) else {
            walk.rows.push(line);
            assert!(fields.next().unwrap().is_err());
            break;
        };
        consumed += expected.name.len() + expected.value.len() + 32;
        if consumed > total || expected.longest_literal > literal {
            assert!(fields.next().unwrap().is_err());
            break;
        }
        let sourced = fields.next_with_source().unwrap().unwrap();
        assert_eq!(sourced.encoded_len, body.len() - rest.len() - walk.accepted);
        assert_eq!(
            sourced.absolute_index.map(AbsoluteIndex::get),
            expected.absolute_index
        );
        let actual = sourced.field;
        assert_eq!(actual.name.as_ref(), expected.name);
        assert_eq!(actual.value.as_ref(), expected.value);
        assert_eq!(actual.line, line);
        walk.rows.push(line);
        walk.accepted = body.len() - rest.len();
    }
    assert!(fields.next().is_none());
    walk
}

fn put_integer(wire: &mut Vec<u8>, flags: u8, prefix_bits: u32, value: u64) {
    let limit = (1u64 << prefix_bits) - 1;
    if value < limit {
        wire.push(flags | value as u8);
        return;
    }
    wire.push(flags | limit as u8);
    let mut rest = value - limit;
    while rest >= 0x80 {
        wire.push(rest as u8 & 0x7f | 0x80);
        rest >>= 7;
    }
    wire.push(rest as u8);
}

/// Read `wire` as a section against `table`, and check what comes of it
/// against an independent reading of the prefix and of each line.
fn check(table: &Table, literal: usize, total: usize, wire: &[u8]) {
    let result = read_whole(wire, table, literal, total);
    // The prefix as the integer codec reads it, which has its own target.
    let mut rest = wire;
    let mut parse = || {
        let (first, tail) = rest.split_first()?;
        rest = tail;
        let encoded = integer::read::<8>(*first, &mut rest).ok()?;
        let (second, tail) = rest.split_first()?;
        rest = tail;
        let delta = integer::read::<7>(*second, &mut rest).ok()?;
        Some((
            encoded.value().get(),
            *second & 0x80 != 0,
            delta.value().get(),
        ))
    };
    let parsed = parse();
    // The prefix read octet by octet agrees with the integer codec, and
    // leaves the octets after it.
    let mut after = wire;
    let decoded = after.sync_decode_unpin::<SectionPrefix>();
    let Some((encoded, negative, delta)) = parsed else {
        assert!(decoded.is_err());
        assert!(matches!(result, Err(Failure::Read)));
        return;
    };
    let decoded = decoded.unwrap();
    assert_eq!(decoded.encoded_insert_count().value().get(), encoded);
    assert_eq!(decoded.is_negative(), negative);
    assert_eq!(decoded.delta_base().value().get(), delta);
    assert_eq!(after, rest);
    let Some(required) = expected_required(encoded, table) else {
        assert!(matches!(
            result,
            Err(Failure::Prefix(PrefixError::ImpossibleInsertCount { encoded_insert_count })) if encoded_insert_count == PrefixedInt::from(encoded)
        ));
        return;
    };
    let base = if negative {
        i128::from(required) - i128::from(delta) - 1
    } else {
        i128::from(required) + i128::from(delta)
    };
    let Ok(base) = u64::try_from(base) else {
        let Err(Failure::Prefix(error)) = result else {
            panic!("a prefix that the table refuses was not refused");
        };
        assert!(
            if negative {
                matches!(error, PrefixError::NegativeBase { .. })
            } else {
                matches!(error, PrefixError::BaseOverflow { .. })
            },
            "{error:?}"
        );
        return;
    };
    let section = match result.unwrap() {
        SectionStatus::Blocked {
            required_insert_count,
        } => {
            assert!(required > table.total());
            assert_eq!(required_insert_count, InsertCount::new(required));
            return;
        }
        SectionStatus::Ready(section) => section,
    };
    assert!(required <= table.total());
    assert_eq!(
        (section.required_insert_count, section.base),
        (InsertCount::new(required), InsertCount::new(base))
    );
    let context = Context {
        table,
        required,
        base,
    };
    let Section { fields, prefix, .. } = section;
    let walked = walk(fields, rest, &context, literal, total);
    let complete = walked.accepted == rest.len()
        && walked
            .rows
            .iter()
            .all(|line| context.resolve(line).is_some());
    let payload = FieldSectionPayload::new(prefix, walked.rows).unwrap();
    let expected_len = payload.known_len();
    let mut written = Vec::new();
    written.sync_encode_unpin(payload).unwrap();
    assert_eq!(written.len() as u64, expected_len);
    if complete {
        assert_eq!(written, wire);
    }
}

fn check_prefix_encode_roundtrip(table: &Table, required_byte: u8, base_byte: u8) {
    let max_cap = table.max_capacity();
    let max_entries = table.max_capacity / 32;

    // Zero RIC round-trip is valid for any capacity.
    let zero_base = u64::from(base_byte);
    let zero_prefix =
        SectionPrefix::encode(InsertCount::ZERO, InsertCount::new(zero_base), max_cap).unwrap();
    assert!(!zero_prefix.is_negative());
    let mut zero_bytes = Vec::new();
    let zero_expected_len = zero_prefix.known_len();
    zero_bytes.sync_encode_unpin(zero_prefix).unwrap();
    assert_eq!(zero_bytes.len() as u64, zero_expected_len);
    let SectionStatus::Ready(zero_sec) =
        read_section::<_, BytesMut, _>(zero_prefix, &[][..], table, 0, 0).unwrap()
    else {
        panic!("RIC=0 must never block");
    };
    assert_eq!(zero_sec.required_insert_count, InsertCount::ZERO);
    assert_eq!(zero_sec.base, InsertCount::new(zero_base));

    if max_entries == 0 {
        assert!(matches!(
            SectionPrefix::encode(InsertCount::new(1), InsertCount::new(1), max_cap),
            Err(EncodeSectionPrefixError { .. })
        ));
        return;
    }

    let min_in_window = table.total().saturating_sub(max_entries - 1).max(1);
    let max_in_window = table.total() + max_entries;
    let ric = min_in_window + u64::from(required_byte) % (max_in_window - min_in_window + 1);
    let base = if base_byte & 1 == 0 {
        ric + u64::from(base_byte >> 1)
    } else {
        ric - 1 - (u64::from(base_byte >> 1) % ric)
    };
    let encoded =
        SectionPrefix::encode(InsertCount::new(ric), InsertCount::new(base), max_cap).unwrap();
    assert_eq!(encoded.is_negative(), base < ric);
    let mut bytes = Vec::new();
    let expected_len = encoded.known_len();
    bytes.sync_encode_unpin(encoded).unwrap();
    assert_eq!(bytes.len() as u64, expected_len);
    let status = read_section::<_, BytesMut, _>(encoded, &[][..], table, 0, 0).unwrap();
    if ric <= table.total() {
        let SectionStatus::Ready(sec) = status else {
            panic!(
                "in-range RIC={ric} <= total={} must be ready",
                table.total()
            );
        };
        assert_eq!(sec.required_insert_count.get(), ric);
        assert_eq!(sec.base.get(), base);
    } else {
        let SectionStatus::Blocked {
            required_insert_count,
        } = status
        else {
            panic!("future RIC={ric} > total={} must block", table.total());
        };
        assert_eq!(required_insert_count.get(), ric);
    }
}

/// A table described by the start of `data`, and the rest of `data`.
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
        let (name, tail) = tail.split_at((usize::from(lengths & 0x0f)).min(tail.len()));
        let (value, tail) = tail.split_at((usize::from(lengths >> 4)).min(tail.len()));
        table.entries.push((name.to_vec(), value.to_vec()));
        data = tail;
    }
    Some((table, data))
}

fn dynamic_mode(mode: u8, literal: usize, total: usize, data: &[u8]) {
    let Some((table, data)) = table_from(mode, data) else {
        return;
    };
    let [style, data @ ..] = data else { return };
    if style & 1 == 0 {
        check(&table, literal, total, data);
        return;
    }
    let [required, base, lines @ ..] = data else {
        return;
    };
    check_prefix_encode_roundtrip(&table, *required, *base);
    // A Required Insert Count from below the table's insertions to above
    // them, and a Base around it.
    let required = u64::from(*required) % (table.total() + 8);
    let max_entries = table.max_capacity / 32;
    let encoded = if required == 0 {
        0
    } else if max_entries > 0 {
        required % (2 * max_entries) + 1
    } else {
        required
    };
    let negative = base & 1 == 1 && required > 0;
    let delta = u64::from(base >> 1);
    let delta = if negative { delta % required } else { delta };
    let mut wire = Vec::new();
    put_integer(&mut wire, 0, 8, encoded);
    put_integer(&mut wire, if negative { 0x80 } else { 0 }, 7, delta);
    wire.extend_from_slice(lines);
    check(&table, literal, total, &wire);
}

fn empty_mode(literal: usize, total: usize, body: &[u8]) {
    let empty = Table {
        max_capacity: 0,
        evicted: 0,
        entries: Vec::new(),
    };
    // Also exercise arbitrary section prefixes and fused termination. A
    // section read completely writes back to its octets.
    if let Ok(SectionStatus::Ready(Section {
        prefix, mut fields, ..
    })) = read_whole(body, &EmptyTable, literal, total)
    {
        let mut lines = Vec::new();
        let mut complete = true;
        for field in fields.by_ref() {
            match field {
                Ok(field) => lines.push(field.line),
                Err(_) => {
                    complete = false;
                    break;
                }
            }
        }
        assert!(fields.next().is_none());
        if complete {
            let mut written = Vec::new();
            let payload = FieldSectionPayload::new(prefix, lines).unwrap();
            let expected_len = payload.known_len();
            written.sync_encode_unpin(payload).unwrap();
            assert_eq!(written.len() as u64, expected_len);
            assert_eq!(written, body);
        }
    }
    // The independent reading of the same octets, against the empty table.
    check(&empty, literal, total, body);

    let mut wire = vec![0, 0];
    wire.extend_from_slice(body);
    let SectionStatus::Ready(Section {
        prefix,
        required_insert_count,
        base,
        fields,
    }) = read_whole(wire.as_slice(), &EmptyTable, literal, total).unwrap()
    else {
        panic!("the empty table blocked a section");
    };
    assert_eq!(prefix, SectionPrefix::default());
    assert_eq!(
        (required_insert_count, base),
        (InsertCount::ZERO, InsertCount::ZERO)
    );
    // The independent table is the empty one.
    let context = Context {
        table: &empty,
        required: 0,
        base: 0,
    };
    let walked = walk(fields, body, &context, literal, total);
    if walked
        .rows
        .iter()
        .any(|line| context.resolve(line).is_none())
    {
        let payload = FieldSectionPayload::new(prefix, walked.rows).unwrap();
        let expected_len = payload.known_len();
        let mut out = Vec::new();
        out.sync_encode_unpin(payload).unwrap();
        assert_eq!(out.len() as u64, expected_len);
        return;
    }
    // The accepted rows came from the start of `body`.
    let reference = &wire[..2 + walked.accepted];
    let mut dst = vec![0xaa; reference.len() - 1];
    let short_payload =
        FieldSectionPayload::new(prefix, walked.rows.iter().map(FieldLine::from)).unwrap();
    assert!(
        (&mut dst.as_mut_slice())
            .sync_encode_unpin(short_payload)
            .is_err()
    );
    assert_eq!(dst, &reference[..reference.len() - 1]);
    let mut exact = vec![0; reference.len()];
    let exact_payload = FieldSectionPayload::new(prefix, walked.rows).unwrap();
    (&mut exact.as_mut_slice())
        .sync_encode_unpin(exact_payload)
        .unwrap();
    assert_eq!(exact, reference);
}

fuzz_target!(|data: &[u8]| {
    let [literal, high, low, mode, rest @ ..] = data else {
        return;
    };
    let literal = usize::from(*literal);
    let total = usize::from(u16::from_be_bytes([*high, *low]));
    if *mode == 0 {
        empty_mode(literal, total, rest);
    } else {
        dynamic_mode(*mode, literal, total, rest);
    }
});
