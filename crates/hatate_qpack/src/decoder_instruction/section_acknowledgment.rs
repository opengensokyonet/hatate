//! The SectionAcknowledgment decoder instruction.
use super::{
    DecodeDecoderInstructionError, DecoderInstruction, StreamId,
    stream::decode_decoder_instruction_error::{
        AcknowledgmentNumberSnafu, AcknowledgmentStreamSnafu,
    },
};
use crate::{
    instruction::{self, WireBudget},
    integer::{self, Encoded, PaddingError, PrefixedField},
};
use nitori_call::ReceiverAccess;
use nitori_io::{Combine, Read, Value, adapters::MergedMetadata};
use snafu::ResultExt;

const PREFIX_BITS: u8 = 7;

/// The decoder processed a field section on this stream (RFC 9204 §4.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SectionAcknowledgment<M = ()> {
    /// The stream of the field section.
    pub stream_id: Value<PrefixedField<StreamId>, M>,
}

impl<M> From<SectionAcknowledgment<M>> for DecoderInstruction<M> {
    fn from(instruction: SectionAcknowledgment<M>) -> Self {
        Self::SectionAcknowledgment(instruction)
    }
}

impl<M> SectionAcknowledgment<M> {
    /// The number of octets on the wire.
    pub fn wire_len(&self) -> u64 {
        self.stream_id.value.encoded_len::<PREFIX_BITS>() as u64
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
            .context(AcknowledgmentNumberSnafu)?
            .try_map(StreamId::try_from)
            .context(AcknowledgmentStreamSnafu)?;
        Ok(Self {
            stream_id: Value { value, metadata },
        })
    }

    pub(super) fn encode(self) -> Result<Value<Encoded, M>, PaddingError> {
        Ok(Value {
            value: integer::encode::<PREFIX_BITS, _>(0x80, self.stream_id.value)?,
            metadata: self.stream_id.metadata,
        })
    }
}
