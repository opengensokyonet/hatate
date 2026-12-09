//! The SetDynamicTableCapacity encoder instruction.
use super::{
    DecodeEncoderInstructionError, EncoderInstruction, EncoderInstructionOutput,
    stream::{
        WriteResult, decode_encoder_instruction_error::CapacitySnafu,
        encode_encoder_instruction_error,
    },
};
use crate::{
    instruction::{self, WireBudget},
    integer::{self, PaddingError, PrefixedField},
};
use nitori_call::ReceiverAccess;
use nitori_io::{Combine, Read, Value, Write, adapters::MergedMetadata};
use snafu::ResultExt;

const PREFIX_BITS: u8 = 5;

/// Sets the dynamic table capacity. RFC 9204 §4.3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SetDynamicTableCapacity<M = ()> {
    /// The new capacity in octets.
    pub capacity: Value<PrefixedField, M>,
}

impl<S, H, M> From<SetDynamicTableCapacity<M>> for EncoderInstruction<S, H, M> {
    fn from(instruction: SetDynamicTableCapacity<M>) -> Self {
        Self::SetDynamicTableCapacity(instruction)
    }
}

impl<M> SetDynamicTableCapacity<M> {
    /// The octets on the wire, including the integer prefix.
    pub fn wire_len(&self) -> u64 {
        self.capacity.value.encoded_len::<PREFIX_BITS>() as u64
    }

    /// The number of decoded literal octets, which is zero.
    pub const fn decoded_len(&self) -> u64 {
        0
    }

    pub(super) async fn read<F: Read<Metadata = M>>(
        io: &mut impl ReceiverAccess<Family = F>,
        wire: &mut WireBudget,
        first: Value<u8, M>,
    ) -> Result<Self, DecodeEncoderInstructionError<F::Error>>
    where
        M: Combine,
    {
        let Value {
            value: first,
            mut metadata,
        } = first;
        let mut source = MergedMetadata::borrowing(io, &mut metadata);
        let value = instruction::number::<PREFIX_BITS, _>(&mut source, wire, first)
            .await
            .context(CapacitySnafu)?;
        Ok(Self {
            capacity: Value { value, metadata },
        })
    }

    pub(super) fn check(&self) -> Result<(), PaddingError> {
        self.capacity.value.check::<PREFIX_BITS>()
    }

    pub(super) async fn write<A, O, P>(
        self,
        io: &mut A,
        unwritten: &mut usize,
        progress: &mut instruction::InstructionProgress,
    ) -> WriteResult<A::Family, M, O, P>
    where
        A: ReceiverAccess<Family: Write<M, Report: Combine>>,
    {
        let encoded = integer::encode::<PREFIX_BITS, _>(0x20, self.capacity.value)
            .context(encode_encoder_instruction_error::IntegerSnafu)?;
        let head = instruction::put(
            io,
            unwritten,
            progress,
            encoded.as_slice(),
            self.capacity.metadata,
        )
        .await
        .context(encode_encoder_instruction_error::SendSnafu)?;
        Ok(EncoderInstructionOutput {
            head,
            name: None,
            value: None,
        })
    }
}
