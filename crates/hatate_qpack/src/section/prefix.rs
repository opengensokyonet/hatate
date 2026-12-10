//! Encoded field section prefix (RFC 9204 §4.5.1): the Encoded Insert Count
//! and the sign bit with Delta Base, and the Required Insert Count and Base
//! that they stand for.

use super::{DynamicTable, InsertCount};
use crate::integer::{self, PaddingError, PrefixedField, PrefixedInt};
use core::ops::ControlFlow;
use nitori_call::ReceiverAccess;
use nitori_codec::{DecodeOn, EncodeOn, EncodedLen, KnownLen};
use nitori_io::{
    Combine, Read, Write,
    calls::{ReadArrayError, WriteAllError, WriteAllExt as _},
    prelude::*,
};
use sakuya_var_int::VarInt;
use snafu::{IntoError, ResultExt, Snafu};

/// A field section prefix with the details of its encoding: Encoded Insert
/// Count, the sign bit and Delta Base, each integer with its padding.
///
/// The default is the zero prefix `00 00`.
///
/// [`SectionPrefix::encode`] constructs a prefix from a Required Insert Count,
/// Base, and dynamic table maximum capacity. The prefix reports its wire length
/// via [`KnownLen`] and [`EncodedLen`], and is written via [`EncodeOn`].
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

    /// Encodes `required_insert_count` and `base` as a field section prefix
    /// for a dynamic table with maximum capacity `max_capacity` (RFC 9204
    /// §4.5.1.1, §4.5.1.2).
    ///
    /// # Errors
    ///
    /// [`EncodeSectionPrefixError`] if `required_insert_count` is nonzero and
    /// `max_capacity` is below 32 octets (allowing no dynamic table entries).
    pub fn encode(
        required_insert_count: InsertCount,
        base: InsertCount,
        max_capacity: VarInt,
    ) -> Result<Self, EncodeSectionPrefixError> {
        let encoded_insert_count = if required_insert_count.is_zero() {
            0
        } else {
            let max_entries = max_capacity.get() / 32;
            if max_entries == 0 {
                return Err(EncodeSectionPrefixError {
                    required_insert_count,
                    max_capacity,
                });
            }
            // `VarInt::MAX < 2^62`, so `max_entries < 2^57` and `2 * max_entries < 2^58`.
            (required_insert_count.get() % (2 * max_entries)) + 1
        };
        let (negative, delta_base) = if base >= required_insert_count {
            (false, base.get() - required_insert_count.get())
        } else {
            (true, required_insert_count.get() - base.get() - 1)
        };
        Ok(Self {
            encoded_insert_count: PrefixedField::shortest(PrefixedInt::from(encoded_insert_count)),
            negative,
            delta_base: PrefixedField::shortest(PrefixedInt::from(delta_base)),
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

/// A field section prefix cannot be encoded for the given Required Insert
/// Count and table capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "required insert count {required_insert_count} cannot be encoded when max capacity {} allows no dynamic table entries",
    max_capacity.get()
))]
pub struct EncodeSectionPrefixError {
    required_insert_count: InsertCount,
    max_capacity: VarInt,
}

impl EncodeSectionPrefixError {
    /// The Required Insert Count that could not be encoded.
    pub const fn required_insert_count(&self) -> InsertCount {
        self.required_insert_count
    }

    /// The dynamic table maximum capacity, which is below 32 octets.
    pub const fn max_capacity(&self) -> VarInt {
        self.max_capacity
    }
}

impl KnownLen for SectionPrefix {
    fn known_len(&self) -> u64 {
        (self.encoded_insert_count.encoded_len::<8>() + self.delta_base.encoded_len::<7>()) as u64
    }
}

impl EncodedLen for SectionPrefix {
    type Length = u64;
    type LengthError = !;

    async fn encoded_len(&mut self) -> Result<u64, !> {
        Ok(self.known_len())
    }
}

impl<W> EncodeOn<W> for SectionPrefix
where
    W: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = <W::Family as Write<()>>::Report;
    type Error = WriteAllError<<W::Family as Write<()>>::Error>;

    async fn encode_on(self, sink: &mut W) -> Result<Self::Output, Self::Error> {
        // invariant: `SectionPrefix` checks `encoded_insert_count` at 8 bits
        // and `delta_base` at 7 bits when constructed or decoded.
        let ric = integer::encode::<8, _>(0, self.encoded_insert_count)
            .expect("the prefix checked its encoded insert count");
        let sign = if self.negative { 0x80 } else { 0 };
        let delta = integer::encode::<7, _>(sign, self.delta_base)
            .expect("the prefix checked its delta base");
        let mut bytes = [0u8; 2 * integer::MAX_ENCODED_LEN];
        let ric_slice = ric.as_slice();
        let delta_slice = delta.as_slice();
        let ric_len = ric_slice.len();
        let total_len = ric_len + delta_slice.len();
        bytes[..ric_len].copy_from_slice(ric_slice);
        bytes[ric_len..total_len].copy_from_slice(delta_slice);
        sink.write_all(&bytes[..total_len], ()).await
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
    /// when the maximum capacity is below 32), it stands for no count that
    /// the table has reached or can reach next, it stands for zero, or the
    /// count it stands for is larger than a `u64` (RFC 9204 §4.5.1.1).
    #[snafu(display(
        "encoded insert count {encoded_insert_count} is not one an encoder can produce"
    ))]
    ImpossibleInsertCount {
        /// The Encoded Insert Count as read.
        encoded_insert_count: PrefixedInt,
    },
    /// The sign bit is set and Delta Base is not below the Required Insert
    /// Count, which would make Base negative (RFC 9204 §4.5.1.2).
    #[snafu(display(
        "negative base: delta base {delta_base} with required insert count {required_insert_count}"
    ))]
    NegativeBase {
        /// The Required Insert Count that the Encoded Insert Count stands for.
        required_insert_count: InsertCount,
        /// The Delta Base as read.
        delta_base: PrefixedInt,
    },
    /// The sign bit is clear and the sum of the Required Insert Count and
    /// Delta Base is larger than a `u64`.
    #[snafu(display(
        "base overflows: delta base {delta_base} with required insert count {required_insert_count}"
    ))]
    BaseOverflow {
        /// The Required Insert Count that the Encoded Insert Count stands for.
        required_insert_count: InsertCount,
        /// The Delta Base as read.
        delta_base: PrefixedInt,
    },
}

/// A prefix as it is on the wire, with the Required Insert Count and Base
/// that it stands for.
pub(super) struct Resolved {
    pub(super) prefix: SectionPrefix,
    pub(super) required_insert_count: InsertCount,
    pub(super) base: InsertCount,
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
    let encoded = encoded_insert_count.value();
    let required_insert_count = required_insert_count(
        encoded.get(),
        table.max_capacity().get(),
        table.total_inserts().get(),
    )
    .map(InsertCount::new)
    .ok_or(PrefixError::ImpossibleInsertCount {
        encoded_insert_count: encoded,
    })?;
    let delta = delta_base.value();
    let base = if negative {
        // The Base is the Required Insert Count less Delta Base less one.
        required_insert_count
            .checked_sub(delta.get())
            .and_then(|above_zero| above_zero.checked_sub(1))
            .ok_or(PrefixError::NegativeBase {
                required_insert_count,
                delta_base: delta,
            })?
    } else {
        required_insert_count
            .checked_add(delta.get())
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
mod tests;
