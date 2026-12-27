//! Shared limits and stream operations for QPACK instructions.
use bytes::Buf;
use core::ops::ControlFlow;
use nitori_call::ReceiverAccess;
use nitori_io::{
    Combine, Read, Value, Write,
    adapters::{MergedMetadata, WriteLimit},
    calls::{ReadArrayError, WriteAllError},
    prelude::*,
};
use snafu::{ResultExt, Snafu};

use crate::{
    integer::{self, PrefixedField},
    progress::{Progress, TrackProgress},
};

/// An instruction would cross the wire-size limit of its stream.
#[derive(Debug, PartialEq, Eq, Snafu)]
#[snafu(display("instruction needs at least {required} wire bytes, limit is {limit}"))]
pub struct WireLimitError {
    required: u128,
    limit: usize,
}

impl WireLimitError {
    /// Minimum number of bytes required by the operation that failed: the
    /// whole instruction when writing, a lower bound when reading.
    pub const fn required(&self) -> u128 {
        self.required
    }
    /// Caller-supplied wire-size limit for one instruction.
    pub const fn limit(&self) -> usize {
        self.limit
    }
}

pub(crate) struct WireBudget {
    maximum: usize,
    consumed: usize,
}

impl WireBudget {
    pub(crate) fn new(maximum: usize) -> Self {
        Self {
            maximum,
            consumed: 0,
        }
    }

    pub(crate) fn check(&self, bytes: u128) -> Result<(), WireLimitError> {
        let required = self.consumed as u128 + bytes;
        if required > self.maximum as u128 {
            return Err(WireLimitError {
                required,
                limit: self.maximum,
            });
        }
        Ok(())
    }

    pub(crate) fn take(&mut self, bytes: u64) -> Result<(), WireLimitError> {
        self.check(u128::from(bytes))?;
        self.consumed += bytes as usize;
        Ok(())
    }
}

/// Reading one octet of an instruction failed.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum OctetError<E> {
    /// The next octet would exceed the instruction's wire budget.
    #[snafu(transparent)]
    WireLimit {
        /// Wire-size shortfall.
        source: WireLimitError,
    },
    /// EOF or a host error occurred while reading this octet.
    #[snafu(display("could not read an instruction octet"))]
    Read {
        /// Underlying read failure.
        source: ReadArrayError<E>,
    },
}

impl<E> OctetError<E> {
    /// Whether the stream ended cleanly before the first octet was read.
    pub(crate) fn ended_before_first_octet(&self) -> bool {
        matches!(self, Self::Read { source: ReadArrayError::Incomplete { source } } if source.completed() == 0)
    }
}

/// Reads a first octet and the metadata that belongs to its field.
pub(crate) async fn first_octet<F, M>(
    io: &mut impl ReceiverAccess<Family = F>,
    budget: &mut WireBudget,
) -> Result<Option<Value<u8, M>>, OctetError<F::Error>>
where
    F: Read<Metadata = M>,
    M: Combine,
{
    let mut metadata = M::default();
    let mut source = MergedMetadata::borrowing(io, &mut metadata);
    match octet(&mut source, budget).await {
        Ok(value) => Ok(Some(Value { value, metadata })),
        Err(error) if error.ended_before_first_octet() => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) async fn octet<F: Read<Metadata = ()>>(
    io: &mut impl ReceiverAccess<Family = F>,
    budget: &mut WireBudget,
) -> Result<u8, OctetError<F::Error>> {
    budget.take(1)?;
    let [byte] = io
        .read_array::<1>()
        .await
        .context(octet_error::ReadSnafu)?
        .value;
    Ok(byte)
}

/// Reading continuation octets or interpreting their value failed.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum NumberError<E> {
    /// A continuation octet could not be read.
    #[snafu(display("could not read an integer continuation"))]
    Continuation {
        /// Underlying read or limit failure.
        source: OctetError<E>,
    },
    /// The numeric value or its encoding exceeds its implementation limit.
    #[snafu(display("invalid prefixed integer in instruction"))]
    Integer {
        /// The integer decoding failure.
        source: integer::ReadError,
    },
}

/// Reads the rest of a prefixed integer of `N` prefix bits whose first octet
/// is `first`, keeping the padding of its encoding.
pub(crate) async fn number<const N: u8, F: Read<Metadata = ()>>(
    io: &mut impl ReceiverAccess<Family = F>,
    budget: &mut WireBudget,
    first: u8,
) -> Result<PrefixedField, NumberError<F::Error>> {
    checked_number::<N, F, _>(io, budget, first, |_, _| Ok(()), core::convert::identity).await
}

// The containing representation can already imply a minimum size while the
// integer still needs another digit. Run its check before requesting that digit.
pub(crate) async fn checked_number<const N: u8, F: Read<Metadata = ()>, E>(
    io: &mut impl ReceiverAccess<Family = F>,
    budget: &mut WireBudget,
    first: u8,
    before_digit: impl Fn(&WireBudget, u64) -> Result<(), E>,
    number_error: impl Fn(NumberError<F::Error>) -> E,
) -> Result<PrefixedField, E> {
    let mut state = match integer::Continuation::start::<N>(first) {
        ControlFlow::Break(value) => {
            return Ok(PrefixedField::shortest(integer::PrefixedInt::from(value)));
        }
        ControlFlow::Continue(state) => state,
    };
    loop {
        before_digit(budget, state.minimum())?;
        let byte = octet(io, budget)
            .await
            .context(number_error::ContinuationSnafu)
            .map_err(&number_error)?;
        if let Some(value) = state
            .push(byte)
            .context(number_error::IntegerSnafu)
            .map_err(&number_error)?
        {
            return Ok(state.field::<N>(value));
        }
    }
}

impl<E> OctetError<E> {
    /// The error of the stream itself, if the failure came from the stream.
    pub fn host_error(&self) -> Option<&E> {
        match self {
            Self::Read { source } => source.host_error(),
            Self::WireLimit { .. } => None,
        }
    }
}

impl<E> NumberError<E> {
    /// The error of the stream itself, if the failure came from the stream.
    pub fn host_error(&self) -> Option<&E> {
        match self {
            Self::Continuation { source } => source.host_error(),
            Self::Integer { .. } => None,
        }
    }
}

/// Where an instruction stream is, for its reads and its writes.
///
/// A read is inside an instruction from its first octet on. A write is
/// inside one once the stream has accepted an octet of it.
#[derive(Debug)]
pub(crate) enum InstructionProgress {
    /// At an instruction boundary.
    Boundary,
    /// At least one octet has moved and the instruction is unfinished.
    Inside,
}

impl TrackProgress for InstructionProgress {
    fn progressed(&mut self) {
        *self = Self::Inside;
    }
}

/// The sink an instruction is written into: the stream's access, held to the
/// octets of the instruction not written yet.
pub(crate) type Sink<'a, A> = WriteLimit<&'a mut A, usize, &'a mut usize>;

/// Writes `bytes` whole into the stream's access, counting them off
/// `unwritten`.
pub(crate) async fn put<A, O>(
    io: &mut A,
    unwritten: &mut usize,
    progress: &mut InstructionProgress,
    bytes: impl Buf,
    options: O,
) -> Result<<A::Family as Write<O>>::Report, WriteAllError<<A::Family as Write<O>>::Error>>
where
    A: ReceiverAccess<Family: Write<O, Report: Combine>>,
{
    WriteLimit::borrowing(Progress::borrowing(io, progress), unwritten)
        .write_all(bytes, options)
        .await
}

#[cfg(test)]
mod tests {
    use super::OctetError;
    use crate::{
        decoder_instruction::{DecodeDecoderInstructionError, DecoderStream, DecoderStreamLimits},
        encoder_instruction::{DecodeEncoderInstructionError, EncoderStream, EncoderStreamLimits},
        string_literal::CopiedBytes,
    };
    use alloc::vec::Vec;
    use nitori_call::__private::run_sync;

    #[test]
    fn zero_wire_budget_is_checked_before_eof() {
        let input: &[u8] = &[];
        let mut encoder = EncoderStream::new(
            input,
            EncoderStreamLimits {
                max_wire_len: 0,
                max_decoded_len: 0,
            },
        );
        assert!(matches!(
            run_sync(encoder.next_instruction::<CopiedBytes, Vec<u8>, (), _>()),
            Err(DecodeEncoderInstructionError::Prefix {
                source: OctetError::WireLimit { .. },
            })
        ));
        encoder.set_limits(EncoderStreamLimits::default());
        assert!(
            run_sync(encoder.next_instruction::<CopiedBytes, Vec<u8>, (), _>())
                .unwrap()
                .is_none()
        );

        let mut decoder = DecoderStream::new(input, DecoderStreamLimits { max_wire_len: 0 });
        assert!(matches!(
            run_sync(decoder.next_instruction()),
            Err(DecodeDecoderInstructionError::Prefix {
                source: OctetError::WireLimit { .. },
            })
        ));
        decoder.set_limits(DecoderStreamLimits::default());
        assert!(run_sync(decoder.next_instruction()).unwrap().is_none());
    }

    #[test]
    fn an_interrupted_instruction_takes_precedence_over_eof() {
        let mut encoder = EncoderStream::new(
            &b"\xc0\x02x"[..],
            EncoderStreamLimits::for_table_capacity(sakuya_var_int::VarInt::from_u32(64)),
        );
        assert!(matches!(
            run_sync(encoder.next_instruction::<CopiedBytes, Vec<u8>, (), _>()),
            Err(DecodeEncoderInstructionError::Value { .. })
        ));
        assert!(matches!(
            run_sync(encoder.next_instruction::<CopiedBytes, Vec<u8>, (), _>()),
            Err(DecodeEncoderInstructionError::Interrupted)
        ));
        assert!(encoder.into_io().is_empty());

        let mut decoder = DecoderStream::new(&b"\xff"[..], DecoderStreamLimits::default());
        assert!(matches!(
            run_sync(decoder.next_instruction()),
            Err(DecodeDecoderInstructionError::AcknowledgmentNumber { .. })
        ));
        assert!(matches!(
            run_sync(decoder.next_instruction()),
            Err(DecodeDecoderInstructionError::Interrupted)
        ));
        assert!(decoder.into_io().is_empty());
    }
}
