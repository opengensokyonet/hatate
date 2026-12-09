//! Insertion with a literal name.
use super::{
    DecodeEncoderInstructionError, EncodeEncoderInstructionError, EncoderInstruction,
    EncoderInstructionOutput,
    literal::{self, LiteralSink, VALUE_LENGTH_BITS},
    stream::{WriteResult, decode_encoder_instruction_error, encode_encoder_instruction_error},
};
use crate::{
    instruction::{InstructionProgress, WireBudget},
    string_literal::StringLiteral,
};
use bytes::{Buf, Bytes};
use nitori_call::ReceiverAccess;
use nitori_codec::EncodeInto;
use nitori_io::{Combine, ReadChunk, Value, Write, adapters::MergedMetadata};
use snafu::ResultExt;

const NAME_BITS: u8 = 5;

/// Inserts a table entry with a literal name (RFC 9204 §4.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsertWithLiteralName<S = Bytes, H = Bytes, M = ()> {
    /// The name of the new entry.
    pub name: Value<StringLiteral<S, H>, M>,
    /// The value of the new entry.
    pub value: Value<StringLiteral<S, H>, M>,
}

impl<S, H, M> From<InsertWithLiteralName<S, H, M>> for EncoderInstruction<S, H, M> {
    fn from(instruction: InsertWithLiteralName<S, H, M>) -> Self {
        Self::InsertWithLiteralName(instruction)
    }
}

impl<S, H, M> InsertWithLiteralName<S, H, M> {
    /// The octets on the wire, including both literal prefixes.
    /// Saturates at `u64::MAX`.
    pub fn wire_len(&self) -> u64 {
        u64::try_from(self.wire_len_exact()).unwrap_or(u64::MAX)
    }

    pub(super) fn wire_len_exact(&self) -> u128 {
        self.name.value.wire_len_exact::<NAME_BITS>()
            + self.value.value.wire_len_exact::<VALUE_LENGTH_BITS>()
    }

    /// The decoded octets of the two literals. Saturates at `u64::MAX`.
    pub fn decoded_len(&self) -> u64 {
        self.name
            .value
            .decoded_len()
            .saturating_add(self.value.value.decoded_len())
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
        let Value {
            value: first,
            mut metadata,
        } = first;
        let mut source = MergedMetadata::borrowing(&mut *io, &mut metadata);
        let name =
            literal::read_literal::<NAME_BITS, _, S, H>(&mut source, wire, first, decoded_max, 1)
                .await
                .context(decode_encoder_instruction_error::NameSnafu)?;
        // The name is within the limit, so it leaves the rest of it.
        let decoded_left = decoded_max - name.decoded_len() as usize;
        let name = Value {
            value: name,
            metadata,
        };
        let value = literal::read_value(io, wire, decoded_left).await?;
        Ok(Self { name, value })
    }

    pub(super) fn check<W, P>(&self) -> Result<(), EncodeEncoderInstructionError<W, P>>
    where
        H: Buf,
    {
        use encode_encoder_instruction_error::*;
        self.name
            .value
            .check_stream::<NAME_BITS>()
            .context(NameSnafu)?;
        self.value
            .value
            .check_stream::<VALUE_LENGTH_BITS>()
            .context(ValueSnafu)
    }

    pub(super) async fn write<A, O, P>(
        self,
        io: &mut A,
        unwritten: &mut usize,
        progress: &mut InstructionProgress,
    ) -> WriteResult<A::Family, M, O, P>
    where
        A: ReceiverAccess<Family: Write<M, Report: Combine>>,
        S: for<'a> EncodeInto<LiteralSink<'a, A, M>, Output = O, Error = P>,
        H: Buf,
    {
        let (name_head, name) = literal::write_literal::<NAME_BITS, _, _, _, _, _, _>(
            io,
            unwritten,
            progress,
            0x40,
            self.name,
            |source| EncodeEncoderInstructionError::ShortName { source },
        )
        .await?;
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
            head: name_head.combine(value_head),
            name,
            value,
        })
    }
}
