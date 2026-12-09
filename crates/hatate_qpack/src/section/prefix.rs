//! Encoded field section prefix (RFC 9204 §4.5.1): the Encoded Insert Count
//! and the sign bit with Delta Base, and the Required Insert Count and Base
//! that they stand for.

use super::DynamicTable;
use crate::integer::{self, PaddingError, PrefixedField};
use core::ops::ControlFlow;
use nitori_call::ReceiverAccess;
use nitori_codec::DecodeOn;
use nitori_io::{Read, calls::ReadArrayError, prelude::*};
use snafu::{IntoError, ResultExt, Snafu};

/// A field section prefix with the details of its encoding: Encoded Insert
/// Count, the sign bit and Delta Base, each integer with its padding.
///
/// The default is the zero prefix `00 00`.
///
/// It is read from a byte source with [`DecodeOn`], one octet at a time, so
/// that a section can be read from a stream that gives its payload in
/// pieces; read it from a section in memory with `sync_decode` of
/// `nitori_codec` on a slice or on `Bytes`. What the prefix stands for is
/// worked out against the dynamic table by
/// [`read_section`](super::read_section), which takes the prefix and the rest
/// of the section. A decoding that is dropped before it completes has
/// consumed the octets it read; on a source that records interrupted values,
/// such as the payload of a frame, the source refuses later reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SectionPrefix {
    encoded_insert_count: PrefixedField,
    negative: bool,
    delta_base: PrefixedField,
}

impl SectionPrefix {
    /// A prefix of an Encoded Insert Count in an 8-bit prefix, the sign bit
    /// and a Delta Base in a 7-bit prefix.
    ///
    /// # Errors
    ///
    /// [`PaddingError`] if either integer's padding has no encoding at its
    /// prefix width.
    pub fn new(
        encoded_insert_count: PrefixedField,
        negative: bool,
        delta_base: PrefixedField,
    ) -> Result<Self, PaddingError> {
        encoded_insert_count.check::<8>()?;
        delta_base.check::<7>()?;
        Ok(Self {
            encoded_insert_count,
            negative,
            delta_base,
        })
    }

    /// The Encoded Insert Count.
    pub const fn encoded_insert_count(&self) -> PrefixedField {
        self.encoded_insert_count
    }

    /// The sign bit: whether Base lies below the Required Insert Count.
    pub const fn is_negative(&self) -> bool {
        self.negative
    }

    /// The Delta Base.
    pub const fn delta_base(&self) -> PrefixedField {
        self.delta_base
    }
}

impl<S> DecodeOn<S> for SectionPrefix
where
    S: ReceiverAccess<Family: Read<Metadata = ()>>,
{
    type Error = DecodeSectionPrefixError<<S::Family as Read>::Error>;

    async fn decode_on(io: &mut S) -> Result<Self, Self::Error> {
        use decode_section_prefix_error::*;
        let first = octet(io).await.context(InsertCountOctetSnafu)?;
        let encoded_insert_count = prefixed_integer::<8, _, _>(
            io,
            first,
            |source| InsertCountOctetSnafu.into_error(source),
            |source| InsertCountSnafu.into_error(source),
        )
        .await?;
        let first = octet(io).await.context(DeltaBaseOctetSnafu)?;
        let delta_base = prefixed_integer::<7, _, _>(
            io,
            first,
            |source| DeltaBaseOctetSnafu.into_error(source),
            |source| DeltaBaseSnafu.into_error(source),
        )
        .await?;
        Ok(Self {
            encoded_insert_count,
            negative: first & 0x80 != 0,
            delta_base,
        })
    }
}

async fn octet<F: Read<Metadata = ()>>(
    io: &mut impl ReceiverAccess<Family = F>,
) -> Result<u8, ReadArrayError<F::Error>> {
    let [byte] = io.read_array::<1>().await?.value;
    Ok(byte)
}

/// Reads the continuation octets of a prefixed integer of `N` prefix bits
/// whose first octet `first` was read, keeping the padding of its encoding.
async fn prefixed_integer<const N: u8, F: Read<Metadata = ()>, E>(
    io: &mut impl ReceiverAccess<Family = F>,
    first: u8,
    octet_error: impl Fn(ReadArrayError<F::Error>) -> E,
    integer_error: impl Fn(integer::ReadError) -> E,
) -> Result<PrefixedField, E> {
    let mut state = match integer::Continuation::start::<N>(first) {
        ControlFlow::Break(value) => {
            return Ok(PrefixedField::shortest(integer::PrefixedInt::from(value)));
        }
        ControlFlow::Continue(state) => state,
    };
    loop {
        let byte = octet(io).await.map_err(&octet_error)?;
        if let Some(value) = state.push(byte).map_err(&integer_error)? {
            return Ok(state.field::<N>(value));
        }
    }
}

/// A field section prefix could not be read from a source whose failures are
/// `E`.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum DecodeSectionPrefixError<E> {
    /// An octet of the Encoded Insert Count could not be read: the source
    /// failed, or it ended ([`ReadArrayError::Incomplete`]), before the
    /// prefix or inside the integer.
    #[snafu(display("could not read an octet of the encoded insert count"))]
    InsertCountOctet {
        /// The failure of reading the octet.
        source: ReadArrayError<E>,
    },
    /// The Encoded Insert Count is an integer that cannot be read: its value
    /// does not fit 64 bits, or its encoding has more than ten continuation
    /// octets.
    #[snafu(display("invalid encoded insert count"))]
    InsertCount {
        /// The integer decoding failure.
        source: integer::ReadError,
    },
    /// An octet of the sign bit and Delta Base could not be read: the source
    /// failed, or it ended, before the octet or inside the integer.
    #[snafu(display("could not read an octet of the delta base"))]
    DeltaBaseOctet {
        /// The failure of reading the octet.
        source: ReadArrayError<E>,
    },
    /// Delta Base is an integer that cannot be read, as for the Encoded
    /// Insert Count.
    #[snafu(display("invalid delta base"))]
    DeltaBase {
        /// The integer decoding failure.
        source: integer::ReadError,
    },
}

impl<E> DecodeSectionPrefixError<E> {
    /// The error of the source itself, if the failure came from the source.
    pub fn host_error(&self) -> Option<&E> {
        match self {
            Self::InsertCountOctet { source } | Self::DeltaBaseOctet { source } => {
                source.host_error()
            }
            Self::InsertCount { .. } | Self::DeltaBase { .. } => None,
        }
    }
}

/// A field section prefix that does not stand for a Required Insert Count
/// and a Base against the dynamic table.
#[derive(Debug, Snafu)]
pub enum PrefixError {
    /// The Encoded Insert Count is a value that a conformant encoder could
    /// not have produced for the table: it is larger than twice the number
    /// of entries that the maximum capacity holds (so every nonzero value is
    /// when the maximum capacity is below 64), it stands for no count that
    /// the table has reached or can reach next, it stands for zero, or the
    /// count it stands for is larger than a `u64` (RFC 9204 §4.5.1.1).
    #[snafu(display(
        "encoded insert count {encoded_insert_count} is not one an encoder can produce"
    ))]
    ImpossibleInsertCount {
        /// The Encoded Insert Count as read.
        encoded_insert_count: u64,
    },
    /// The sign bit is set and Delta Base is not below the Required Insert
    /// Count, which would make Base negative (RFC 9204 §4.5.1.2).
    #[snafu(display(
        "negative base: delta base {delta_base} with required insert count {required_insert_count}"
    ))]
    NegativeBase {
        /// The Required Insert Count that the Encoded Insert Count stands for.
        required_insert_count: u64,
        /// The Delta Base as read.
        delta_base: u64,
    },
    /// The sign bit is clear and the sum of the Required Insert Count and
    /// Delta Base is larger than a `u64`.
    #[snafu(display(
        "base overflows: delta base {delta_base} with required insert count {required_insert_count}"
    ))]
    BaseOverflow {
        /// The Required Insert Count that the Encoded Insert Count stands for.
        required_insert_count: u64,
        /// The Delta Base as read.
        delta_base: u64,
    },
}

/// A prefix as it is on the wire, with the Required Insert Count and Base
/// that it stands for.
pub(super) struct Resolved {
    pub(super) prefix: SectionPrefix,
    pub(super) required_insert_count: u64,
    pub(super) base: u64,
}

/// The Required Insert Count and Base that `prefix` stands for against
/// `table`.
pub(super) fn resolve(
    prefix: SectionPrefix,
    table: &impl DynamicTable,
) -> Result<Resolved, PrefixError> {
    let SectionPrefix {
        encoded_insert_count,
        negative,
        delta_base,
    } = prefix;
    let encoded = encoded_insert_count.value().get();
    let required_insert_count =
        required_insert_count(encoded, table.max_capacity(), table.total_inserts()).ok_or(
            PrefixError::ImpossibleInsertCount {
                encoded_insert_count: encoded,
            },
        )?;
    let delta = delta_base.value().get();
    let base = if negative {
        // The Base is the Required Insert Count less Delta Base less one.
        required_insert_count
            .checked_sub(delta)
            .and_then(|above_zero| above_zero.checked_sub(1))
            .ok_or(PrefixError::NegativeBase {
                required_insert_count,
                delta_base: delta,
            })?
    } else {
        required_insert_count
            .checked_add(delta)
            .ok_or(PrefixError::BaseOverflow {
                required_insert_count,
                delta_base: delta,
            })?
    };
    Ok(Resolved {
        prefix,
        required_insert_count,
        base,
    })
}

/// The Required Insert Count that `encoded` stands for, by the algorithm of
/// RFC 9204 §4.5.1.1, or `None` where that algorithm reports an error. The
/// arithmetic is in 128 bits: a table of `u64` capacity and insertions
/// cannot overflow it.
fn required_insert_count(encoded: u64, max_capacity: u64, total_inserts: u64) -> Option<u64> {
    if encoded == 0 {
        return Some(0);
    }
    let max_entries = u128::from(max_capacity / 32);
    let full_range = 2 * max_entries;
    let encoded = u128::from(encoded);
    if encoded > full_range {
        return None;
    }
    let max_value = u128::from(total_inserts) + max_entries;
    // The largest value that is 0 modulo the full range and at most max_value.
    // The full range is not zero: the encoded value is at least 1.
    let max_wrapped = max_value / full_range * full_range;
    let mut required = max_wrapped + encoded - 1;
    // Past max_value, the encoder's value wrapped one time fewer.
    if required > max_value {
        if required <= full_range {
            return None;
        }
        required -= full_range;
    }
    if required == 0 {
        return None;
    }
    u64::try_from(required).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integer::PrefixedInt;
    use crate::section::{DynamicEntry, EmptyTable};
    use alloc::vec::Vec;
    use bytes::Bytes;
    use nitori_codec::host::DecodeHostExt as _;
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
        max_capacity: u64,
        total_inserts: u64,
    }

    impl DynamicTable for Counts {
        type Bytes = Bytes;

        fn max_capacity(&self) -> u64 {
            self.max_capacity
        }

        fn total_inserts(&self) -> u64 {
            self.total_inserts
        }

        fn entry(&self, _absolute_index: u64) -> Option<DynamicEntry<Bytes>> {
            None
        }
    }

    fn wire(encoded: u64, negative: bool, delta: u64) -> Vec<u8> {
        let mut wire = Vec::new();
        let shortest = |value: u64| PrefixedField::shortest(PrefixedInt::from(value));
        integer::write::<8, _>(&mut wire, 0, shortest(encoded)).unwrap();
        integer::write::<7, _>(&mut wire, if negative { 0x80 } else { 0 }, shortest(delta))
            .unwrap();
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
            assert_eq!((resolved.required_insert_count, resolved.base), (0, delta));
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
        for (wire, expected) in [(&[1, 0][..], 1), (&[0xff, 0, 0][..], 255)] {
            assert!(matches!(
                read_prefix(&mut &*wire, &EmptyTable),
                Err(Failure::Prefix(PrefixError::ImpossibleInsertCount { encoded_insert_count })) if encoded_insert_count == expected
            ));
        }
        for (wire, delta) in [(&[0, 0x80][..], 0), (&[0, 0xff, 0][..], 127)] {
            assert!(matches!(
                read_prefix(&mut &*wire, &EmptyTable),
                Err(Failure::Prefix(PrefixError::NegativeBase { required_insert_count: 0, delta_base })) if delta_base == delta
            ));
        }
    }

    #[test]
    fn identifies_truncation_and_integer_limits_at_the_correct_prefix_field() {
        let read = |mut wire: &[u8]| read_prefix(&mut wire, &EmptyTable).map(|_| ());
        let ended =
            |source: &ReadArrayError<!>| matches!(source, ReadArrayError::Incomplete { .. });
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
            max_capacity: 64,
            total_inserts: 2,
        };
        let resolve = |encoded, negative, delta| {
            let wire = wire(encoded, negative, delta);
            read_prefix(&mut wire.as_slice(), &table)
                .map(|resolved| (resolved.required_insert_count, resolved.base))
        };
        assert_eq!(resolve(3, false, 0).unwrap(), (2, 2));
        assert_eq!(resolve(3, false, 5).unwrap(), (2, 7));
        assert_eq!(resolve(3, true, 0).unwrap(), (2, 1));
        assert_eq!(resolve(3, true, 1).unwrap(), (2, 0));
        assert!(matches!(
            resolve(3, true, 2),
            Err(Failure::Prefix(PrefixError::NegativeBase {
                required_insert_count: 2,
                delta_base: 2
            }))
        ));
        assert_eq!(resolve(3, false, u64::MAX - 2).unwrap(), (2, u64::MAX));
        assert!(matches!(
            resolve(3, false, u64::MAX - 1),
            Err(Failure::Prefix(PrefixError::BaseOverflow {
                required_insert_count: 2,
                ..
            }))
        ));
        assert!(matches!(
            resolve(5, false, 0),
            Err(Failure::Prefix(PrefixError::ImpossibleInsertCount {
                encoded_insert_count: 5
            }))
        ));
    }
}
