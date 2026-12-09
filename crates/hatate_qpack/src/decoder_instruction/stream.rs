//! Operations on a decoder instruction stream.
use super::{
    DecoderInstruction, DecoderStream, DecoderStreamLimits, InsertCountIncrement,
    SectionAcknowledgment, StreamCancellation, StreamIdError,
};
use crate::{
    instruction::{self, InstructionProgress, NumberError, OctetError, WireBudget, WireLimitError},
    integer::PaddingError,
    progress::Progress,
};
use core::{future::Future, marker::PhantomData};
use nitori_call::{AccessMode, AccessOperation, ReceiverAccess};
use nitori_io::{Combine, Read, Value, Write, calls::WriteAllError};
use snafu::{ResultExt, Snafu};

/// Reads the next instruction. The stream's
/// [`DecoderStreamLimits`](super::DecoderStreamLimits) count the first octet
/// and all continuations.
///
/// The metadata is the merged metadata of the octets of
/// the instruction. A failure does not return the metadata of the octets read
/// before it.
///
/// # Errors
///
/// [`DecodeDecoderInstructionError`]. A failure before the first octet,
/// such as of the stream or of a wire limit of zero, has read nothing and
/// leaves the stream at the boundary; after any other the stream is
/// interrupted. EOF inside a number is attributed to that instruction's
/// field.
pub struct NextDecoderInstruction<'s, M> {
    progress: &'s mut InstructionProgress,
    limits: &'s DecoderStreamLimits,
    value: PhantomData<fn() -> M>,
}

impl<A> DecoderStream<A> {
    /// Read the next instruction with the merged metadata of its field.
    /// Returns `None` at the end of the stream on an instruction boundary.
    ///
    /// The stream may hold a receiver or an access within a call.
    /// See [`NextDecoderInstruction`] for the limits and errors.
    pub fn next_instruction<'s, M, How: AccessMode>(
        &'s mut self,
    ) -> impl Future<Output = <NextDecoderInstruction<'s, M> as AccessOperation<A, How>>::Output>
    where
        NextDecoderInstruction<'s, M>: AccessOperation<A, How>,
    {
        NextDecoderInstruction {
            progress: &mut self.progress,
            limits: &self.limits,
            value: PhantomData,
        }
        .run_on(&mut self.io)
    }
}

impl<A, M> AccessOperation<A> for NextDecoderInstruction<'_, M>
where
    A: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine + Unpin,
{
    type Output = Result<
        Option<DecoderInstruction<M>>,
        DecodeDecoderInstructionError<<A::Family as Read>::Error>,
    >;

    async fn run_on(self, io: &mut A) -> Self::Output {
        if matches!(self.progress, InstructionProgress::Inside) {
            return Err(DecodeDecoderInstructionError::Interrupted);
        }
        // A call dropped before the first octet, or failing before it, has
        // read nothing: the stream stays at the boundary.
        let mut budget = WireBudget::new(self.limits.max_wire_len);
        let mut io = Progress::borrowing(io, self.progress);
        let Some(first) = instruction::first_octet(&mut io, &mut budget)
            .await
            .context(decode_decoder_instruction_error::PrefixSnafu)?
        else {
            return Ok(None);
        };
        let instruction = match first.value {
            0x80..=0xff => SectionAcknowledgment::read(&mut io, &mut budget, first)
                .await?
                .into(),
            0x40..=0x7f => StreamCancellation::read(&mut io, &mut budget, first)
                .await?
                .into(),
            0x00..=0x3f => InsertCountIncrement::read(&mut io, &mut budget, first)
                .await?
                .into(),
        };
        *self.progress = InstructionProgress::Boundary;
        Ok(Some(instruction))
    }
}

trait InstructionValue {
    type Options;
    fn into_instruction(self) -> DecoderInstruction<Self::Options>;
}

impl<M> InstructionValue for DecoderInstruction<M> {
    type Options = M;
    fn into_instruction(self) -> DecoderInstruction<M> {
        self
    }
}

impl<M> InstructionValue for SectionAcknowledgment<M> {
    type Options = M;
    fn into_instruction(self) -> DecoderInstruction<M> {
        self.into()
    }
}

impl<M> InstructionValue for StreamCancellation<M> {
    type Options = M;
    fn into_instruction(self) -> DecoderInstruction<M> {
        self.into()
    }
}

impl<M> InstructionValue for InsertCountIncrement<M> {
    type Options = M;
    fn into_instruction(self) -> DecoderInstruction<M> {
        self.into()
    }
}

/// Writes one decoder instruction, a struct or a
/// [`DecoderInstruction`](super::DecoderInstruction), with the options of
/// its field: the operation of
/// [`DecoderStream::write_instruction`](super::DecoderStream::write_instruction).
pub struct WriteDecoderInstruction<'s, I> {
    progress: &'s mut InstructionProgress,
    limits: &'s DecoderStreamLimits,
    instruction: I,
}

impl<A> DecoderStream<A> {
    /// Writes one instruction, either an instruction struct or the enum.
    ///
    /// Merges the report of the bytes written. Checks the integer encoding
    /// and wire budget before writing. A failure after the sink has accepted
    /// any bytes leaves the stream interrupted.
    pub fn write_instruction<'s, I, How: AccessMode>(
        &'s mut self,
        instruction: I,
    ) -> impl Future<Output = <WriteDecoderInstruction<'s, I> as AccessOperation<A, How>>::Output>
    where
        WriteDecoderInstruction<'s, I>: AccessOperation<A, How>,
    {
        WriteDecoderInstruction {
            progress: &mut self.progress,
            limits: &self.limits,
            instruction,
        }
        .run_on(&mut self.io)
    }
}

impl<A, I, M> AccessOperation<A> for WriteDecoderInstruction<'_, I>
where
    A: ReceiverAccess<Family: Write<M, Report: Combine>>,
    I: InstructionValue<Options = M>,
{
    type Output = Result<
        <A::Family as Write<M>>::Report,
        EncodeDecoderInstructionError<<A::Family as Write<M>>::Error>,
    >;

    async fn run_on(self, io: &mut A) -> Self::Output {
        use encode_decoder_instruction_error::*;
        if matches!(self.progress, InstructionProgress::Inside) {
            return Err(EncodeDecoderInstructionError::Interrupted);
        }
        let Value { value, metadata } = match self.instruction.into_instruction() {
            DecoderInstruction::SectionAcknowledgment(instruction) => instruction.encode(),
            DecoderInstruction::StreamCancellation(instruction) => instruction.encode(),
            DecoderInstruction::InsertCountIncrement(instruction) => instruction.encode(),
        }
        .context(IntegerSnafu)?;
        let bytes = value.as_slice();
        WireBudget::new(self.limits.max_wire_len).check(bytes.len() as u128)?;
        let mut unwritten = bytes.len();
        let report = instruction::put(io, &mut unwritten, self.progress, bytes, metadata)
            .await
            .context(SendSnafu)?;
        *self.progress = InstructionProgress::Boundary;
        Ok(report)
    }
}

/// A decoder instruction could not be read.
#[derive(Debug, Snafu)]
#[snafu(module, visibility(pub(in crate::decoder_instruction)))]
pub enum DecodeDecoderInstructionError<E> {
    /// The first octet could not be read.
    #[snafu(display("could not read decoder instruction prefix"))]
    Prefix {
        /// The octet's failure.
        source: OctetError<E>,
    },
    /// The stream ID of Section Acknowledgment could not be read.
    #[snafu(display("invalid section acknowledgment stream number"))]
    AcknowledgmentNumber {
        /// The integer's failure.
        source: NumberError<E>,
    },
    /// The stream ID of Section Acknowledgment exceeds 62 bits.
    #[snafu(display("invalid section acknowledgment stream ID"))]
    AcknowledgmentStream {
        /// The value.
        source: StreamIdError,
    },
    /// The stream ID of Stream Cancellation could not be read.
    #[snafu(display("invalid stream cancellation number"))]
    CancellationNumber {
        /// The integer's failure.
        source: NumberError<E>,
    },
    /// The stream ID of Stream Cancellation exceeds 62 bits.
    #[snafu(display("invalid cancellation stream ID"))]
    CancellationStream {
        /// The value.
        source: StreamIdError,
    },
    /// The increment of Insert Count Increment could not be read.
    #[snafu(display("invalid insert count increment encoding"))]
    IncrementNumber {
        /// The integer's failure.
        source: NumberError<E>,
    },
    /// The increment of Insert Count Increment is zero.
    #[snafu(display("insert count increment is zero"))]
    ZeroIncrement,
    /// An earlier instruction failed, or its read or write was dropped: the
    /// stream is inside it and is abandoned.
    #[snafu(display("decoder stream is inside an unfinished or failed instruction"))]
    Interrupted,
}

impl<E> DecodeDecoderInstructionError<E> {
    /// The error of the stream itself, if the failure came from the stream.
    pub fn host_error(&self) -> Option<&E> {
        match self {
            Self::Prefix { source } => source.host_error(),
            Self::AcknowledgmentNumber { source }
            | Self::CancellationNumber { source }
            | Self::IncrementNumber { source } => source.host_error(),
            Self::AcknowledgmentStream { .. }
            | Self::CancellationStream { .. }
            | Self::ZeroIncrement
            | Self::Interrupted => None,
        }
    }
}

/// A decoder instruction could not be written to a stream whose failures are
/// `W`.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum EncodeDecoderInstructionError<W> {
    /// An earlier instruction was not finished, or failed after the stream
    /// accepted some of it: the stream is inside it and is abandoned.
    #[snafu(display("decoder stream is inside an unfinished or failed instruction"))]
    Interrupted,
    /// The instruction exceeds the wire limit. Nothing was written.
    #[snafu(transparent)]
    WireLimit {
        /// The instruction's wire length and the limit.
        source: WireLimitError,
    },
    /// The integer has no encoding in its prefix. Nothing was written.
    #[snafu(display("invalid instruction integer padding"))]
    Integer {
        /// The integer and the prefix width.
        source: PaddingError,
    },
    /// The stream did not accept the octets of the instruction.
    #[snafu(display("could not write decoder instruction"))]
    Send {
        /// Write failure and the octets accepted before it.
        source: WriteAllError<W>,
    },
}
