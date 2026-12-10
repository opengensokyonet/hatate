use super::*;
use crate::integer::PrefixedInt;
use crate::section::{AbsoluteIndex, DynamicEntry, EmptyTable};
use alloc::vec::Vec;
use bytes::Bytes;
use nitori_codec::host::{DecodeHostExt as _, EncodeHostExt as _};
use nitori_io::calls::ReadArrayError;

/// How reading a prefix and working out what it stands for failed.
#[derive(Debug)]
enum Failure {
    Decode(DecodeSectionPrefixError<!>),
    Prefix(PrefixError),
}

/// Reads the prefix at the start of `src`, which loses its octets, and
/// resolves it against `table`.
fn read_prefix(src: &mut &[u8], table: &impl DynamicTable) -> Result<Resolved, Failure> {
    let prefix = src
        .sync_decode_unpin::<SectionPrefix>()
        .map_err(Failure::Decode)?;
    resolve(prefix, table).map_err(Failure::Prefix)
}

/// A table with these counts and no entries.
struct Counts {
    max_capacity: VarInt,
    total_inserts: InsertCount,
}

impl DynamicTable for Counts {
    type Bytes = Bytes;

    fn max_capacity(&self) -> VarInt {
        self.max_capacity
    }

    fn total_inserts(&self) -> InsertCount {
        self.total_inserts
    }

    fn entry(&self, _absolute_index: AbsoluteIndex) -> Option<DynamicEntry<Bytes>> {
        None
    }
}

fn wire(encoded: u64, negative: bool, delta: u64) -> Vec<u8> {
    let mut wire = Vec::new();
    let shortest = |value: u64| PrefixedField::shortest(PrefixedInt::from(value));
    integer::write::<8, _>(&mut wire, 0, shortest(encoded)).unwrap();
    integer::write::<7, _>(&mut wire, if negative { 0x80 } else { 0 }, shortest(delta)).unwrap();
    wire
}

#[test]
fn accepts_nonnegative_base_and_stops_before_the_first_line() {
    for delta in [0, 1, 126, 127, (1 << 62) - 1, u64::MAX] {
        let delta_field = PrefixedField::shortest(PrefixedInt::from(delta));
        let mut wire = Vec::from([0]);
        integer::write::<7, _>(&mut wire, 0, delta_field).unwrap();
        wire.push(0xd1);
        let mut rest = wire.as_slice();
        let resolved = read_prefix(&mut rest, &EmptyTable).unwrap();
        assert_eq!(resolved.prefix.delta_base(), delta_field);
        assert!(!resolved.prefix.is_negative());
        assert_eq!(
            (resolved.required_insert_count, resolved.base),
            (InsertCount::ZERO, InsertCount::new(delta))
        );
        assert_eq!(rest, [0xd1]);
    }
    // Delta Base 127 with a redundant zero continuation.
    let mut rest = &[0x00, 0x7f, 0x80, 0x00, 0xd1][..];
    let resolved = read_prefix(&mut rest, &EmptyTable).unwrap();
    assert_eq!(
        resolved.prefix.delta_base(),
        PrefixedField::new::<7>(PrefixedInt::from(127u8), 1).unwrap()
    );
    assert_eq!(rest, [0xd1]);
}

#[test]
fn an_empty_table_admits_only_the_zero_insert_count_and_a_nonnegative_base() {
    for (wire, expected) in [(&[1, 0][..], 1u64), (&[0xff, 0, 0][..], 255u64)] {
        assert!(matches!(
            read_prefix(&mut &*wire, &EmptyTable),
            Err(Failure::Prefix(PrefixError::ImpossibleInsertCount { encoded_insert_count })) if encoded_insert_count == PrefixedInt::from(expected)
        ));
    }
    for (wire, delta) in [(&[0, 0x80][..], 0u64), (&[0, 0xff, 0][..], 127u64)] {
        assert!(matches!(
            read_prefix(&mut &*wire, &EmptyTable),
            Err(Failure::Prefix(PrefixError::NegativeBase { required_insert_count, delta_base }))
                if required_insert_count == InsertCount::ZERO && delta_base == PrefixedInt::from(delta)
        ));
    }
}

#[test]
fn identifies_truncation_and_integer_limits_at_the_correct_prefix_field() {
    let read = |mut wire: &[u8]| read_prefix(&mut wire, &EmptyTable).map(|_| ());
    let ended = |source: &ReadArrayError<!>| matches!(source, ReadArrayError::Incomplete { .. });
    assert!(matches!(
        read(&[]),
        Err(Failure::Decode(DecodeSectionPrefixError::InsertCountOctet { source }))
            if ended(&source)
    ));
    assert!(matches!(
        read(&[0xff]),
        Err(Failure::Decode(DecodeSectionPrefixError::InsertCountOctet { source }))
            if ended(&source)
    ));
    assert!(matches!(
        read(&[0]),
        Err(Failure::Decode(DecodeSectionPrefixError::DeltaBaseOctet { source }))
            if ended(&source)
    ));
    assert!(matches!(
        read(&[0, 0x7f]),
        Err(Failure::Decode(DecodeSectionPrefixError::DeltaBaseOctet { source }))
            if ended(&source)
    ));
    let mut wire = Vec::from([0xff]);
    wire.extend_from_slice(&[0x80; 10]);
    wire.push(0);
    let mut rest = wire.as_slice();
    assert!(matches!(
        read_prefix(&mut rest, &EmptyTable),
        Err(Failure::Decode(DecodeSectionPrefixError::InsertCount {
            source: integer::ReadError::TooLong
        }))
    ));
    assert_eq!(rest, [0]);
    let mut wire = Vec::from([0, 0x7f]);
    wire.extend_from_slice(&[0x80; 10]);
    wire.push(0);
    let mut rest = wire.as_slice();
    assert!(matches!(
        read_prefix(&mut rest, &EmptyTable),
        Err(Failure::Decode(DecodeSectionPrefixError::DeltaBase {
            source: integer::ReadError::TooLong
        }))
    ));
    assert_eq!(rest, [0]);
    // A digit past 64 bits.
    let mut wire = Vec::from([0xff]);
    wire.extend_from_slice(&[0xff; 9]);
    wire.push(0x7f);
    assert!(matches!(
        read(&wire),
        Err(Failure::Decode(DecodeSectionPrefixError::InsertCount {
            source: integer::ReadError::Overflow
        }))
    ));
}

#[test]
fn construction_checks_each_integer_at_its_prefix_width() {
    let zero = PrefixedField::shortest(PrefixedInt::ZERO);
    assert_eq!(
        SectionPrefix::new(zero, false, zero),
        Ok(SectionPrefix::default())
    );
    // 200 fits in the eight-bit prefix but needs a continuation in seven bits.
    let padded = PrefixedField::new::<7>(PrefixedInt::from(200u8), 1).unwrap();
    assert!(SectionPrefix::new(zero, true, padded).is_ok());
    let error = SectionPrefix::new(padded, false, zero).unwrap_err();
    assert_eq!(error.prefix_bits(), 8);
}

#[test]
fn the_rfc_example_reconstructs_nine() {
    // A 100-octet table holds three entries, so the count is encoded
    // modulo six; ten insertions and an encoded 4 make 9 (§4.5.1.1).
    assert_eq!(required_insert_count(4, 100, 10), Some(9));
}

#[test]
fn every_count_in_the_window_around_the_insertions_round_trips() {
    // Three entries: the encoder wraps modulo 6 and may require up to
    // three more than the decoder has received, or as little as one
    // more than the decoder's insertions less three.
    for total in 0..60u64 {
        for required in total.saturating_sub(2).max(1)..=total + 3 {
            let encoded = required % 6 + 1;
            assert_eq!(
                required_insert_count(encoded, 96, total),
                Some(required),
                "{required} after {total} insertions"
            );
        }
    }
}

#[test]
fn values_no_encoder_produces_are_refused() {
    // Six is the full range for a table of three entries.
    assert_eq!(required_insert_count(6, 96, 100), Some(101));
    assert_eq!(required_insert_count(7, 96, 100), None);
    // After no insertions the counts 1..=3 are encoded 2..=4. Zero is
    // encoded only as zero, and 5 and 6 would stand for 4 and 5, which
    // are past what three entries can hold.
    assert_eq!(required_insert_count(1, 96, 0), None);
    assert_eq!(required_insert_count(2, 96, 0), Some(1));
    assert_eq!(required_insert_count(4, 96, 0), Some(3));
    assert_eq!(required_insert_count(5, 96, 0), None);
    assert_eq!(required_insert_count(6, 96, 0), None);
    // With one wrap behind, the same encoded 1 stands for 6, not 0.
    assert_eq!(required_insert_count(1, 96, 4), Some(6));
    assert_eq!(required_insert_count(1, 96, 3), Some(6));
    assert_eq!(required_insert_count(1, 96, 2), None);
    // Below 32 octets of capacity there is no room for an entry, so
    // only zero is encoded.
    for capacity in [0, 31] {
        assert_eq!(required_insert_count(0, capacity, 5), Some(0));
        assert_eq!(required_insert_count(1, capacity, 5), None);
    }
    // One entry: the full range is 2.
    assert_eq!(required_insert_count(1, 32, 5), Some(6));
    assert_eq!(required_insert_count(2, 63, 5), Some(5));
    assert_eq!(required_insert_count(3, 63, 5), None);
    assert_eq!(required_insert_count(2, 64, 0), Some(1));
}

#[test]
fn counts_beyond_a_u64_are_refused() {
    // Two entries: the full range is 4, and the largest value is 2^64 + 1.
    assert_eq!(required_insert_count(1, 64, u64::MAX), None);
    assert_eq!(required_insert_count(4, 64, u64::MAX), Some(u64::MAX));
    assert_eq!(required_insert_count(u64::MAX, u64::MAX, 0), None);
}

#[test]
fn base_follows_the_sign_bit() {
    // Two entries, two insertions: encoded 3 stands for 2.
    let table = Counts {
        max_capacity: VarInt::from_u32(64),
        total_inserts: InsertCount::new(2),
    };
    let resolve = |encoded, negative, delta| {
        let wire = wire(encoded, negative, delta);
        read_prefix(&mut wire.as_slice(), &table)
            .map(|resolved| (resolved.required_insert_count, resolved.base))
    };
    assert_eq!(
        resolve(3, false, 0).unwrap(),
        (InsertCount::new(2), InsertCount::new(2))
    );
    assert_eq!(
        resolve(3, false, 5).unwrap(),
        (InsertCount::new(2), InsertCount::new(7))
    );
    assert_eq!(
        resolve(3, true, 0).unwrap(),
        (InsertCount::new(2), InsertCount::new(1))
    );
    assert_eq!(
        resolve(3, true, 1).unwrap(),
        (InsertCount::new(2), InsertCount::ZERO)
    );
    assert!(matches!(
        resolve(3, true, 2),
        Err(Failure::Prefix(PrefixError::NegativeBase {
            required_insert_count,
            delta_base
        })) if required_insert_count == InsertCount::new(2) && delta_base == PrefixedInt::from(2u8)
    ));
    assert_eq!(
        resolve(3, false, u64::MAX - 2).unwrap(),
        (InsertCount::new(2), InsertCount::new(u64::MAX))
    );
    assert!(matches!(
        resolve(3, false, u64::MAX - 1),
        Err(Failure::Prefix(PrefixError::BaseOverflow {
            required_insert_count,
            ..
        })) if required_insert_count == InsertCount::new(2)
    ));
    assert!(matches!(
        resolve(5, false, 0),
        Err(Failure::Prefix(PrefixError::ImpossibleInsertCount {
            encoded_insert_count
        })) if encoded_insert_count == PrefixedInt::from(5u8)
    ));
}

#[test]
fn encode_round_trips_with_resolve_and_codec() {
    // RFC 9204 §4.5.1.1 example: max_capacity = 100 (3 entries, wrap 6),
    // total_inserts = 10, required_insert_count = 9 -> encoded = 4.
    let rfc = SectionPrefix::encode(
        InsertCount::new(9),
        InsertCount::new(9),
        VarInt::from_u32(100),
    )
    .unwrap();
    assert_eq!(rfc.encoded_insert_count().value(), PrefixedInt::from(4u8));
    assert!(!rfc.is_negative());
    assert_eq!(rfc.delta_base().value(), PrefixedInt::ZERO);
    let rfc_table = Counts {
        max_capacity: VarInt::from_u32(100),
        total_inserts: InsertCount::new(10),
    };
    let resolved = resolve(rfc, &rfc_table).unwrap();
    assert_eq!(resolved.required_insert_count, InsertCount::new(9));
    assert_eq!(resolved.base, InsertCount::new(9));

    // Wrap-around across several capacities, positive and negative delta base.
    for capacity in [32u32, 64, 96, 220] {
        let max_capacity = VarInt::from_u32(capacity);
        let max_entries = u64::from(capacity / 32);
        for total in [0u64, 1, 5, 10, 60] {
            let table = Counts {
                max_capacity,
                total_inserts: InsertCount::new(total),
            };
            for ric in total.saturating_sub(max_entries.saturating_sub(1)).max(1)..=total {
                let ric = InsertCount::new(ric);
                for base in [
                    InsertCount::ZERO,
                    ric.checked_sub(1).unwrap(),
                    ric,
                    ric.checked_add(5).unwrap(),
                ] {
                    let prefix = SectionPrefix::encode(ric, base, max_capacity).unwrap();
                    let mut encoded = Vec::new();
                    encoded.sync_encode_unpin(prefix).unwrap();
                    assert_eq!(encoded.len() as u64, prefix.known_len());
                    let mut rest = encoded.as_slice();
                    let decoded = rest.sync_decode_unpin::<SectionPrefix>().unwrap();
                    assert!(rest.is_empty());
                    assert_eq!(decoded, prefix);
                    let resolved = resolve(decoded, &table).unwrap();
                    assert_eq!(resolved.required_insert_count, ric);
                    assert_eq!(resolved.base, base);
                }
            }
        }
    }

    // Zero RIC with arbitrary Base works even when max_capacity < 32.
    for capacity in [0u32, 31] {
        let max_capacity = VarInt::from_u32(capacity);
        for base in [0u64, 1, 500] {
            let prefix =
                SectionPrefix::encode(InsertCount::ZERO, InsertCount::new(base), max_capacity)
                    .unwrap();
            let mut encoded = Vec::new();
            encoded.sync_encode_unpin(prefix).unwrap();
            assert_eq!(encoded.len() as u64, prefix.known_len());
            let mut rest = encoded.as_slice();
            let decoded = rest.sync_decode_unpin::<SectionPrefix>().unwrap();
            assert_eq!(decoded, prefix);
            let resolved = resolve(decoded, &EmptyTable).unwrap();
            assert_eq!(resolved.required_insert_count, InsertCount::ZERO);
            assert_eq!(resolved.base, InsertCount::new(base));
        }
        let error = SectionPrefix::encode(InsertCount::new(1), InsertCount::ZERO, max_capacity)
            .unwrap_err();
        assert_eq!(error.required_insert_count(), InsertCount::new(1));
        assert_eq!(error.max_capacity(), max_capacity);
    }

    // Padded prefix preserves sign bit and padding when encoded via EncodeOn.
    let padded = SectionPrefix::new(
        PrefixedField::new::<8>(PrefixedInt::from(255u8), 2).unwrap(),
        true,
        PrefixedField::new::<7>(PrefixedInt::from(127u8), 1).unwrap(),
    )
    .unwrap();
    let mut encoded = Vec::new();
    encoded.sync_encode_unpin(padded).unwrap();
    assert_eq!(encoded.len() as u64, padded.known_len());
    assert_eq!(encoded, [0xff, 0x80, 0x80, 0x00, 0xff, 0x80, 0x00]);
    let decoded = encoded
        .as_slice()
        .sync_decode_unpin::<SectionPrefix>()
        .unwrap();
    assert_eq!(decoded, padded);
}

#[test]
fn varint_max_capacity_and_u64_max_insert_count_round_trip() {
    let max_count = InsertCount::new(u64::MAX);
    let table = Counts {
        max_capacity: VarInt::MAX,
        total_inserts: max_count,
    };
    for (ric, base) in [
        (InsertCount::ZERO, max_count),
        (max_count, InsertCount::ZERO),
        (max_count, max_count.checked_sub(1).unwrap()),
        (max_count, max_count),
        (InsertCount::new(u64::MAX - 10), max_count),
    ] {
        let prefix = SectionPrefix::encode(ric, base, VarInt::MAX).unwrap();
        let mut encoded = Vec::new();
        encoded.sync_encode_unpin(prefix).unwrap();
        assert_eq!(encoded.len() as u64, prefix.known_len());
        let mut rest = encoded.as_slice();
        let decoded = rest.sync_decode_unpin::<SectionPrefix>().unwrap();
        assert!(rest.is_empty());
        assert_eq!(decoded, prefix);
        let resolved = resolve(decoded, &table).unwrap();
        assert_eq!(resolved.required_insert_count, ric);
        assert_eq!(resolved.base, base);
    }
}
