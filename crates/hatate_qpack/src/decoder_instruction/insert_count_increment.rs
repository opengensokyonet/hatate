//! The InsertCountIncrement decoder instruction.
use super::{
    DecodeDecoderInstructionError, DecoderInstruction, Increment,
    stream::decode_decoder_instruction_error::IncrementNumberSnafu,
};
use crate::{
    instruction::{self, WireBudget},
    integer::{self, Encoded, PaddingError, PrefixedField},
};
use nitori_call::ReceiverAccess;
use nitori_io::{Combine, Read, Value, adapters::MergedMetadata};
use snafu::ResultExt;

const PREFIX_BITS: u8 = 6;

/// The decoder received additional dynamic table insertions (RFC 9204 §4.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InsertCountIncrement<M = ()> {
    /// The number of insertions.
    pub increment: Value<PrefixedField<Increment>, M>,
}

impl<M> From<InsertCountIncrement<M>> for DecoderInstruction<M> {
    fn from(instruction: InsertCountIncrement<M>) -> Self {
        Self::InsertCountIncrement(instruction)
    }
}

impl<M> InsertCountIncrement<M> {
    /// The number of octets on the wire.
    pub fn wire_len(&self) -> u64 {
        self.increment.value.encoded_len::<PREFIX_BITS>() as u64
    }

    pub(super) async fn read<F: Read<Metadata = M>>(
        io: &mut impl ReceiverAccess<Family = F>,
        budget: &mut WireBudget,
        first: Value<u8, M>,
    ) -> Result<Self, DecodeDecoderInstructionError<F::Error>>
    where
        M: Combine,
    {
        let Value {
            value: first,
            mut metadata,
        } = first;
        let mut source = MergedMetadata::borrowing(io, &mut metadata);
        let value = instruction::number::<PREFIX_BITS, _>(&mut source, budget, first)
            .await
            .context(IncrementNumberSnafu)?
            .try_map(Increment::try_from)
            .map_err(|_| DecodeDecoderInstructionError::ZeroIncrement)?;
        Ok(Self {
            increment: Value { value, metadata },
        })
    }

    pub(super) fn encode(self) -> Result<Value<Encoded, M>, PaddingError> {
        Ok(Value {
            value: integer::encode::<PREFIX_BITS, _>(0, self.increment.value)?,
            metadata: self.increment.metadata,
        })
    }
}
