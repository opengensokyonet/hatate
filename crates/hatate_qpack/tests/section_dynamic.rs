//! Sections read against a dynamic table: the examples of RFC 9204
//! Appendix B.2 to B.5 byte for byte, the Required Insert Count wrapping
//! around, blocking, and every failure of a reference.

mod support;

use bytes::{Bytes, BytesMut};
use hatate_qpack::{
    field_line::{FieldLine, TableIndex},
    integer::{self, PrefixedField, PrefixedInt},
    section::{
        AbsoluteIndex, DynamicEntry, DynamicTable, Field, FieldBytes, InsertCount, PrefixError,
        ReadError, ReferenceError, Section, SectionStatus,
    },
};
use sakuya_var_int::VarInt;
use std::collections::VecDeque;
use support::{raw, read_whole};

/// A dynamic table as the examples of RFC 9204 Appendix B keep it: an
/// entry takes its name and value and 32 octets, and an insertion evicts
/// the oldest entries until it fits.
struct ModelTable {
    max_capacity: VarInt,
    capacity: u64,
    size: u64,
    /// The insertions that were evicted.
    evicted: u64,
    entries: VecDeque<(&'static str, &'static str)>,
}

impl ModelTable {
    fn new(max_capacity: u64) -> Self {
        Self {
            max_capacity: VarInt::try_from(max_capacity).unwrap(),
            capacity: max_capacity,
            size: 0,
            evicted: 0,
            entries: VecDeque::new(),
        }
    }

    fn insert(&mut self, name: &'static str, value: &'static str) {
        let size = (name.len() + value.len() + 32) as u64;
        while self.size + size > self.capacity {
            let (name, value) = self.entries.pop_front().expect("the entry fits the table");
            self.size -= (name.len() + value.len() + 32) as u64;
            self.evicted += 1;
        }
        self.entries.push_back((name, value));
        self.size += size;
    }

    /// The entry with this absolute index, as the table in the example has it.
    fn get(&self, absolute_index: u64) -> (&'static str, &'static str) {
        self.entries[(absolute_index - self.evicted) as usize]
    }

    fn duplicate(&mut self, absolute_index: u64) {
        let (name, value) = self.get(absolute_index);
        self.insert(name, value);
    }
}

impl DynamicTable for ModelTable {
    type Bytes = Bytes;

    fn max_capacity(&self) -> VarInt {
        self.max_capacity
    }

    fn total_inserts(&self) -> InsertCount {
        InsertCount::new(self.evicted + self.entries.len() as u64)
    }

    fn entry(&self, absolute_index: AbsoluteIndex) -> Option<DynamicEntry<Bytes>> {
        let position = usize::try_from(absolute_index.get().checked_sub(self.evicted)?).ok()?;
        let (name, value) = self.entries.get(position)?;
        Some(DynamicEntry {
            name: Bytes::from_static(name.as_bytes()),
            value: Bytes::from_static(value.as_bytes()),
        })
    }
}

type Row = Result<(String, String), ReadError>;

/// What reading `wire` gives: its Required Insert Count and Base, and each
/// field as text, or the failure that ended the section.
fn read(table: &ModelTable, wire: &[u8]) -> (InsertCount, InsertCount, Vec<Row>) {
    let SectionStatus::Ready(Section {
        required_insert_count,
        base,
        fields,
        ..
    }) = read_whole::<_, BytesMut, _>(wire, table, 64, 4096).unwrap()
    else {
        panic!("blocked")
    };
    let rows = fields
        .map(|field| {
            field.map(|field| {
                let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
                (text(field.name.as_ref()), text(field.value.as_ref()))
            })
        })
        .collect();
    (required_insert_count, base, rows)
}

fn expect(rows: Vec<Row>) -> Vec<(String, String)> {
    rows.into_iter().map(|row| row.unwrap()).collect()
}

fn pair(name: &str, value: &str) -> (String, String) {
    (name.into(), value.into())
}

fn reference_error(row: Row) -> ReferenceError {
    match row {
        Err(ReadError::Reference { source }) => source,
        other => panic!("{other:?}"),
    }
}

/// The table of Appendix B.2: capacity 220, and the two insertions.
fn appendix_b2() -> ModelTable {
    let mut table = ModelTable::new(220);
    table.insert(":authority", "www.example.com");
    table.insert(":path", "/sample/path");
    assert_eq!(table.size, 106);
    table
}

#[test]
fn appendix_b2_reads_post_base_references() {
    let table = appendix_b2();
    // Stream 4: Required Insert Count = 2, Base = 0; two post-Base lines.
    let (required, base, rows) = read(&table, &[0x03, 0x81, 0x10, 0x11]);
    assert_eq!((required, base), (InsertCount::new(2), InsertCount::ZERO));
    assert_eq!(
        expect(rows),
        [
            pair(":authority", "www.example.com"),
            pair(":path", "/sample/path")
        ]
    );
}

#[test]
fn fields_hold_the_bytes_of_the_entries() {
    let table = appendix_b2();
    let SectionStatus::Ready(section) =
        read_whole::<_, BytesMut, _>(&[0x03, 0x81, 0x10][..], &table, 64, 4096).unwrap()
    else {
        panic!("blocked")
    };
    let field = section.fields.last().unwrap().unwrap();
    assert_eq!(
        field.name,
        FieldBytes::Dynamic(Bytes::from_static(b":authority"))
    );
    assert_eq!(
        field.value,
        FieldBytes::Dynamic(Bytes::from_static(b"www.example.com"))
    );
    assert_eq!(
        field.line,
        FieldLine::Indexed {
            index: TableIndex::PostBase {
                index: PrefixedField::shortest(PrefixedInt::ZERO)
            }
        }
    );
}

#[test]
fn appendix_b4_reads_relative_and_static_references() {
    let mut table = appendix_b2();
    // B.3: a speculative insertion. B.4: a duplicate of absolute index 0.
    table.insert("custom-key", "custom-value");
    assert_eq!(table.size, 160);
    table.duplicate(0);
    assert_eq!(
        (table.size, table.total_inserts()),
        (217, InsertCount::new(4))
    );
    // Stream 8: Required Insert Count = 4, Base = 4.
    let (required, base, rows) = read(&table, &[0x05, 0x00, 0x80, 0xc1, 0x81]);
    assert_eq!((required, base), (InsertCount::new(4), InsertCount::new(4)));
    assert_eq!(
        expect(rows),
        [
            pair(":authority", "www.example.com"),
            pair(":path", "/"),
            pair("custom-key", "custom-value"),
        ]
    );
}

#[test]
fn appendix_b5_evicts_the_oldest_entry() {
    let mut table = appendix_b2();
    table.insert("custom-key", "custom-value");
    table.duplicate(0);
    // B.5: relative index 1 of the encoder stream is absolute index 2.
    table.insert("custom-key", "custom-value2");
    assert_eq!(
        (table.size, table.evicted, table.total_inserts()),
        (215, 1, InsertCount::new(5))
    );
    // Required Insert Count 5 is encoded 5 mod 12 + 1 = 6.
    let (required, base, rows) = read(&table, &[0x06, 0x00, 0x80, 0x82, 0x83]);
    assert_eq!((required, base), (InsertCount::new(5), InsertCount::new(5)));
    assert_eq!(
        expect(rows),
        [
            pair("custom-key", "custom-value2"),
            pair("custom-key", "custom-value"),
            pair(":path", "/sample/path"),
        ]
    );
    // Absolute index 0 was evicted: relative index 4 from Base 5.
    let (_, _, rows) = read(&table, &[0x06, 0x00, 0x84]);
    assert_eq!(
        reference_error(rows.into_iter().next().unwrap()),
        ReferenceError::Evicted {
            absolute_index: AbsoluteIndex::ZERO
        }
    );
    // The stream-4 section of B.2 is read against a table that lost it.
    let (_, _, rows) = read(&table, &[0x03, 0x81, 0x10, 0x11]);
    assert_eq!(
        reference_error(rows.into_iter().next().unwrap()),
        ReferenceError::Evicted {
            absolute_index: AbsoluteIndex::ZERO
        }
    );
}

#[test]
fn a_section_whose_entries_have_not_arrived_is_blocked() {
    let mut table = ModelTable::new(220);
    let blocked = |table: &ModelTable| match read_whole::<_, BytesMut, _>(
        &[0x03, 0x81, 0x10, 0x11][..],
        table,
        64,
        4096,
    )
    .unwrap()
    {
        SectionStatus::Blocked {
            required_insert_count,
        } => Some(required_insert_count),
        SectionStatus::Ready(_) => None,
    };
    assert_eq!(blocked(&table), Some(InsertCount::new(2)));
    table.insert(":authority", "www.example.com");
    assert_eq!(blocked(&table), Some(InsertCount::new(2)));
    table.insert(":path", "/sample/path");
    assert_eq!(blocked(&table), None);
}

#[test]
fn a_bad_prefix_is_an_error_also_in_a_blocked_section() {
    let table = ModelTable::new(220);
    // Required Insert Count 2 with Delta Base 2 and the sign bit set.
    let error = read_whole::<_, BytesMut, _>(&[0x03, 0x82][..], &table, 64, 4096).err();
    assert!(matches!(
        error,
        Some(PrefixError::NegativeBase {
            required_insert_count,
            delta_base
        }) if required_insert_count == InsertCount::new(2) && delta_base == PrefixedInt::from(2u8)
    ));
    // The Encoded Insert Count 13 is beyond the full range of 12.
    let error = read_whole::<_, BytesMut, _>(&[0x0d, 0x00][..], &table, 64, 4096).err();
    assert!(matches!(
        error,
        Some(PrefixError::ImpossibleInsertCount {
            encoded_insert_count
        }) if encoded_insert_count == PrefixedInt::from(13u8)
    ));
}

/// A table whose first insertions are gone: `evicted` insertions came
/// before the three that it holds, so its total is `evicted + 3`.
fn old_table(evicted: u64) -> ModelTable {
    let mut table = ModelTable::new(220);
    table.evicted = evicted;
    table.entries = [("a", "1"), ("b", "2"), ("c", "3")].into();
    table
}

fn prefix(required: u64) -> Vec<u8> {
    // Six entries fit in 220 octets, so the count is encoded modulo 12. The
    // Delta Base is zero, so Base is the Required Insert Count.
    let shortest = PrefixedField::shortest(PrefixedInt::from(required % 12 + 1));
    let mut wire = Vec::new();
    integer::write::<8, _>(&mut wire, 0, shortest).unwrap();
    wire.push(0x00);
    wire
}

#[test]
fn the_required_insert_count_wraps_around_the_encoded_range() {
    for evicted in [0u64, 9, 12, 1000, (1 << 40) + 5] {
        // The table holds the entries a, b, c, so its total is `evicted + 3`.
        let table = old_table(evicted);
        let total = evicted + 3;
        // A count may be anywhere from five below the total (the table's
        // six entries) to six above it, and is read as itself.
        for required in total.saturating_sub(5).max(1)..=total + 6 {
            let wire = prefix(required);
            match read_whole::<_, BytesMut, _>(wire.as_slice(), &table, 64, 4096).unwrap() {
                SectionStatus::Ready(section) => {
                    assert!(required <= total, "{evicted} {required}");
                    assert_eq!(
                        (section.required_insert_count, section.base),
                        (InsertCount::new(required), InsertCount::new(required))
                    );
                }
                SectionStatus::Blocked {
                    required_insert_count,
                } => {
                    assert!(required > total, "{evicted} {required}");
                    assert_eq!(required_insert_count, InsertCount::new(required));
                }
            }
        }
        // The newest of its entries, by relative index 0, is the entry that
        // comes just before Base.
        for required in total - 2..=total {
            let mut wire = prefix(required);
            wire.push(0x80);
            let (count, base, rows) = read(&table, &wire);
            assert_eq!(
                (count, base),
                (InsertCount::new(required), InsertCount::new(required))
            );
            let expected = [("a", "1"), ("b", "2"), ("c", "3")][(required - 1 - evicted) as usize];
            assert_eq!(expect(rows), [pair(expected.0, expected.1)]);
        }
    }
}

#[test]
fn each_failing_reference_has_its_own_error() {
    // Entries a, b, c at absolute indices 1000 to 1002; Required Insert
    // Count 1003 is encoded 1003 mod 12 + 1 = 8.
    let table = old_table(1000);
    // Base = 1003 - 2 - 1 = 1000: post-Base 0 is `a`, relative 0 is 999.
    let (required, base, rows) = read(&table, &[0x08, 0x82, 0x10, 0x80]);
    assert_eq!(
        (required, base),
        (InsertCount::new(1003), InsertCount::new(1000))
    );
    let mut rows = rows.into_iter();
    assert_eq!(rows.next().unwrap().unwrap(), pair("a", "1"));
    assert_eq!(
        reference_error(rows.next().unwrap()),
        ReferenceError::Evicted {
            absolute_index: AbsoluteIndex::new(999)
        }
    );
    assert!(rows.next().is_none());
    // Post-Base index 2 is `c` (absolute 1002); 3 is absolute 1003, which is
    // not below the Required Insert Count.
    let (_, _, rows) = read(&table, &[0x08, 0x82, 0x12]);
    assert_eq!(expect(rows), [pair("c", "3")]);
    let (_, _, rows) = read(&table, &[0x08, 0x82, 0x13]);
    assert_eq!(
        reference_error(rows.into_iter().next().unwrap()),
        ReferenceError::NotRequired {
            absolute_index: AbsoluteIndex::new(1003),
            required_insert_count: InsertCount::new(1003)
        }
    );
    // Base 1003 (Delta Base 0): relative index 3 is absolute 999, evicted.
    let (_, _, rows) = read(&table, &[0x08, 0x00, 0x83]);
    assert_eq!(
        reference_error(rows.into_iter().next().unwrap()),
        ReferenceError::Evicted {
            absolute_index: AbsoluteIndex::new(999)
        }
    );
    // Required Insert Count 0 and Base 0: no relative index is below Base.
    let (required, base, rows) = read(&table, &[0x00, 0x00, 0x80]);
    assert_eq!((required, base), (InsertCount::ZERO, InsertCount::ZERO));
    assert_eq!(
        reference_error(rows.into_iter().next().unwrap()),
        ReferenceError::RelativeIndexOutOfRange {
            index: PrefixedInt::ZERO,
            base: InsertCount::ZERO
        }
    );
    // Relative index 5 from the same Base is absolute 997, evicted as well.
    let (_, _, rows) = read(&table, &[0x08, 0x00, 0x85]);
    assert_eq!(
        reference_error(rows.into_iter().next().unwrap()),
        ReferenceError::Evicted {
            absolute_index: AbsoluteIndex::new(997)
        }
    );
}

#[test]
fn a_post_base_index_can_overflow_u64() {
    // Required Insert Count 1003 and a Delta Base that makes Base u64::MAX.
    let table = old_table(1000);
    let mut wire = vec![0x08];
    let delta = PrefixedField::shortest(PrefixedInt::from(u64::MAX - 1003));
    integer::write::<7, _>(&mut wire, 0, delta).unwrap();
    wire.push(0x11);
    let (required, base, rows) = read(&table, &wire);
    assert_eq!(
        (required, base),
        (InsertCount::new(1003), InsertCount::new(u64::MAX))
    );
    assert_eq!(
        reference_error(rows.into_iter().next().unwrap()),
        ReferenceError::PostBaseOverflow {
            index: PrefixedInt::from(1u8),
            base: InsertCount::new(u64::MAX),
        }
    );
    // One more in the Delta Base overflows Base itself.
    let mut wire = vec![0x08];
    let delta = PrefixedField::shortest(PrefixedInt::from(u64::MAX - 1002));
    integer::write::<7, _>(&mut wire, 0, delta).unwrap();
    let error = read_whole::<_, BytesMut, _>(wire.as_slice(), &table, 64, 4096).err();
    assert!(matches!(
        error,
        Some(PrefixError::BaseOverflow {
            required_insert_count,
            ..
        }) if required_insert_count == InsertCount::new(1003)
    ));
}

#[test]
fn dynamic_names_take_a_literal_value_and_count_toward_the_size() {
    let table = appendix_b2();
    // Required Insert Count 2, Base 1. A post-Base name reference to
    // absolute index 1 with the value "hello", then a relative name
    // reference to absolute index 0 with the value "hi".
    let wire = b"\x03\x80\x00\x05hello\x40\x02hi";
    let (required, base, rows) = read(&table, wire);
    assert_eq!((required, base), (InsertCount::new(2), InsertCount::new(1)));
    assert_eq!(
        expect(rows),
        [pair(":path", "hello"), pair(":authority", "hi")]
    );
    // Each line counts 32 octets, its dynamic name and its value.
    let size = (32 + 5 + 5) + (32 + 10 + 2);
    for (limit, complete) in [(size, true), (size - 1, false)] {
        let section = read_whole::<_, BytesMut, _>(&wire[..], &table, 64, limit).unwrap();
        let SectionStatus::Ready(section) = section else {
            panic!()
        };
        let rows = section.fields.collect::<Vec<_>>();
        assert_eq!(rows.iter().all(Result::is_ok), complete);
        if !complete {
            assert!(matches!(rows.last(), Some(Err(ReadError::SectionTooLarge))));
        }
    }
    // The line is kept as read, so that it writes back the same octets.
    let SectionStatus::Ready(section) =
        read_whole::<_, BytesMut, _>(&b"\x03\x80\x00\x05hello"[..], &table, 64, 4096).unwrap()
    else {
        panic!()
    };
    let field: Field<_, BytesMut, _> = section.fields.last().unwrap().unwrap();
    assert!(matches!(
        field.line,
        FieldLine::LiteralWithNameReference {
            name: TableIndex::PostBase { .. },
            ..
        }
    ));
    assert_eq!(
        raw::<&[u8], BytesMut>(&b"hello"[..]),
        match field.line {
            FieldLine::LiteralWithNameReference { value, .. } => value,
            _ => unreachable!(),
        }
    );
}
