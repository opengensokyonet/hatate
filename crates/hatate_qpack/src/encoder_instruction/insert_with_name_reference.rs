//! Insertion with a name reference.
use super::{
    DecodeEncoderInstructionError, EncodeEncoderInstructionError, EncoderInstruction,
    EncoderInstructionOutput,
    literal::{self, LiteralSink, VALUE_LENGTH_BITS},
    stream::{WriteResult, decode_encoder_instruction_error, encode_encoder_instruction_error},
};
use crate::{
    instruction::{self, WireBudget},
    integer::{self, PrefixedField},
    static_table,
    string_literal::StringLiteral,
};
use bytes::{Buf, Bytes};
use nitori_call::ReceiverAccess;
use nitori_codec::EncodeInto;
use nitori_io::{Combine, ReadChunk, Value, Write, adapters::MergedMetadata};
use snafu::ResultExt;

const INDEX_BITS: u8 = 6;

/// An encoder-stream name reference. Relative index zero refers to the most
/// recent insertion when the instruction is applied (RFC 9204 §3.2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameReference<M = ()> {
    /// A known static table entry.
    Static {
        /// The entry, with the padding of its encoding.
        index: Value<PrefixedField<static_table::Index>, M>,
    },
    /// A dynamic entry in encoder-stream coordinates.
    Relative {
        /// The relative index of the entry, with the padding of its encoding.
        index: Value<PrefixedField, M>,
    },
}

/// Inserts a table entry with a referenced name (RFC 9204 §4.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsertWithNameReference<S = Bytes, H = Bytes, M = ()> {
    /// The entry supplying the name.
    pub name: NameReference<M>,
    /// The value of the new entry.
    pub value: Value<StringLiteral<S, H>, M>,
}

impl<S, H, M> From<InsertWithNameReference<S, H, M>> for EncoderInstruction<S, H, M> {
    fn from(instruction: InsertWithNameReference<S, H, M>) -> Self {
        Self::InsertWithNameReference(instruction)
    }
}

impl<S, H, M> InsertWithNameReference<S, H, M> {
    /// The octets on the wire, including the index and the literal prefix.
    /// Saturates at `u64::MAX`.
    pub fn wire_len(&self) -> u64 {
        u64::try_from(self.wire_len_exact()).unwrap_or(u64::MAX)
    }

    pub(super) fn wire_len_exact(&self) -> u128 {
        let index = match &self.name {
            NameReference::Static { index } => index.value.encoded_len::<INDEX_BITS>(),
            NameReference::Relative { index } => index.value.encoded_len::<INDEX_BITS>(),
        };
        index as u128 + self.value.value.wire_len_exact::<VALUE_LENGTH_BITS>()
    }

    /// The decoded octets of the value literal.
    pub fn decoded_len(&self) -> u64 {
        self.value.value.decoded_len()
    }

    pub(super) async fn read<F: ReadChunk<Metadata = M>>(
        io: &mut impl ReceiverAccess<Family = F>,
        wire: &mut WireBudget,
        decoded_max: usize,
        first: Value<u8, M>,
    ) -> Result<Self, DecodeEncoderInstructionError<F::Error>>
    where
        S: Default + Extend<F::Chunk>,
        H: Default + Extend<u8>,
        M: Combine,
    {
        use decode_encoder_instruction_error::*;
        let Value {
            value: first,
            mut metadata,
        } = first;
        let mut source = MergedMetadata::borrowing(&mut *io, &mut metadata);
        // An unfinished index needs its next digit and the value prefix.
        let index = instruction::checked_number::<INDEX_BITS, _, _>(
            &mut source,
            wire,
            first,
            |wire, _| Ok(wire.check(2)?),
            |source| DecodeEncoderInstructionError::NameIndex { source },
        )
        .await?;
        // Even an empty value needs its length prefix.
        wire.check(1)?;
        let name = if first & 0x40 != 0 {
            NameReference::Static {
                index: Value {
                    value: index
                        .try_map(static_table::Index::try_from)
                        .context(StaticNameSnafu)?,
                    metadata,
                },
            }
        } else {
            NameReference::Relative {
                index: Value {
                    value: index,
                    metadata,
                },
            }
        };
        let value = literal::read_value(io, wire, decoded_max).await?;
        Ok(Self { name, value })
    }

    pub(super) fn check<W, P>(&self) -> Result<(), EncodeEncoderInstructionError<W, P>>
    where
        H: Buf,
    {
        use encode_encoder_instruction_error::*;
        match &self.name {
            NameReference::Static { index } => index.value.check::<INDEX_BITS>(),
            NameReference::Relative { index } => index.value.check::<INDEX_BITS>(),
        }
        .context(IntegerSnafu)?;
        self.value
            .value
            .check_stream::<VALUE_LENGTH_BITS>()
            .context(ValueSnafu)
    }

    pub(super) async fn write<A, O, P>(
        self,
        io: &mut A,
        unwritten: &mut usize,
        progress: &mut instruction::InstructionProgress,
    ) -> WriteResult<A::Family, M, O, P>
    where
        A: ReceiverAccess<Family: Write<M, Report: Combine>>,
        S: for<'a> EncodeInto<LiteralSink<'a, A, M>, Output = O, Error = P>,
        H: Buf,
    {
        use encode_encoder_instruction_error::*;
        let (encoded, options) = match self.name {
            NameReference::Static { index } => (
                integer::encode::<INDEX_BITS, _>(0xc0, index.value),
                index.metadata,
            ),
            NameReference::Relative { index } => (
                integer::encode::<INDEX_BITS, _>(0x80, index.value),
                index.metadata,
            ),
        };
        let encoded = encoded.context(IntegerSnafu)?;
        let report = instruction::put(io, unwritten, progress, encoded.as_slice(), options)
            .await
            .context(SendSnafu)?;
        let (value_head, value) = literal::write_literal::<VALUE_LENGTH_BITS, _, _, _, _, _, _>(
            io,
            unwritten,
            progress,
            0,
            self.value,
            |source| EncodeEncoderInstructionError::ShortValue { source },
        )
        .await?;
        Ok(EncoderInstructionOutput {
            head: report.combine(value_head),
            name: None,
            value,
        })
    }
}
