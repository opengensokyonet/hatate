//! Operations on an encoder instruction stream.
use super::{
    DecodeLiteralError, DecodedLengthError, Duplicate, EncoderInstruction, EncoderStream,
    EncoderStreamLimits, InsertWithLiteralName, InsertWithNameReference, SetDynamicTableCapacity,
    ShortPayloadError, literal::LiteralSink,
};
use crate::{
    instruction::{self, InstructionProgress, NumberError, OctetError, WireBudget, WireLimitError},
    integer::PaddingError,
    progress::Progress,
    static_table, string_literal,
};
use bytes::{Buf, Bytes};
use core::{future::Future, marker::PhantomData};
use nitori_call::{AccessMode, AccessOperation, ReceiverAccess};
use nitori_codec::EncodeInto;
use nitori_io::{Combine, Read, ReadChunk, Write, calls::WriteAllError};
use snafu::{ResultExt, Snafu};

type InstructionValueMarker<S, H, M> = PhantomData<fn() -> EncoderInstruction<S, H, M>>;

/// Reads the next instruction whole. The stream's [`EncoderStreamLimits`]
/// apply to all of its wire octets and to the sum of its decoded literal
/// octets, respectively; each is checked as early as the octets read tell
/// that it would be exceeded: a raw literal's length before its octets, a
/// Huffman literal's decoded octets before the one beyond the limit.
///
/// A raw literal collects the source's chunks in `S`, without copying them
/// if `S` keeps them, such as
/// [`JoinedBytes`](crate::string_literal::JoinedBytes) does with `Bytes`
/// chunks. A Huffman literal collects its decoded octets in `H`.
///
/// Each field carries the merged metadata of its octets.
///
/// # Errors
///
/// [`DecodeEncoderInstructionError`]. A failure before the first octet,
/// such as of the stream or of a wire limit of zero, has read nothing and
/// leaves the stream at the boundary; after any other, and after
/// [`DecodeEncoderInstructionError::Interrupted`] itself, the stream is
/// interrupted.
///
/// [`EncoderStreamLimits`]: super::EncoderStreamLimits
pub struct NextEncoderInstruction<'s, S, H, M> {
    progress: &'s mut InstructionProgress,
    limits: &'s EncoderStreamLimits,
    value: InstructionValueMarker<S, H, M>,
}

impl<A> EncoderStream<A> {
    /// Read the next instruction with the merged metadata of each field.
    /// Returns `None` at the end of the stream on an instruction boundary.
    ///
    /// The stream may hold a receiver or an access within a call.
    /// See [`NextEncoderInstruction`] for the limits and errors.
    pub fn next_instruction<'s, S, H, M, How: AccessMode>(
        &'s mut self,
    ) -> impl Future<Output = <NextEncoderInstruction<'s, S, H, M> as AccessOperation<A, How>>::Output>
    where
        NextEncoderInstruction<'s, S, H, M>: AccessOperation<A, How>,
    {
        NextEncoderInstruction {
            progress: &mut self.progress,
            limits: &self.limits,
            value: PhantomData,
        }
        .run_on(&mut self.io)
    }
}

impl<A, S, H, M> AccessOperation<A> for NextEncoderInstruction<'_, S, H, M>
where
    A: ReceiverAccess<Family: ReadChunk<Metadata = M>>,
    S: Default + Extend<<A::Family as ReadChunk>::Chunk>,
    H: Default + Extend<u8>,
    M: Combine + Unpin,
{
    type Output = Result<
        Option<EncoderInstruction<S, H, M>>,
        DecodeEncoderInstructionError<<A::Family as Read>::Error>,
    >;

    async fn run_on(self, io: &mut A) -> Self::Output {
        if matches!(self.progress, InstructionProgress::Inside) {
            return Err(DecodeEncoderInstructionError::Interrupted);
        }
        let limits = self.limits;
        // A call dropped before the first octet, or failing before it, has
        // read nothing: the stream stays at the boundary.
        let mut wire = WireBudget::new(limits.max_wire_len);
        let mut io = Progress::borrowing(io, self.progress);
        let Some(first) = instruction::first_octet(&mut io, &mut wire)
            .await
            .context(decode_encoder_instruction_error::PrefixSnafu)?
        else {
            return Ok(None);
        };
        let instruction = match first.value {
            0x80..=0xff => {
                InsertWithNameReference::read(&mut io, &mut wire, limits.max_decoded_len, first)
                    .await?
                    .into()
            }
            0x40..=0x7f => {
                InsertWithLiteralName::read(&mut io, &mut wire, limits.max_decoded_len, first)
                    .await?
                    .into()
            }
            0x20..=0x3f => SetDynamicTableCapacity::read(&mut io, &mut wire, first)
                .await?
                .into(),
            0..=0x1f => Duplicate::read(&mut io, &mut wire, first).await?.into(),
        };
        *self.progress = InstructionProgress::Boundary;
        Ok(Some(instruction))
    }
}

trait InstructionValue {
    type Raw;
    type Huffman;
    type Options;
    fn into_instruction(self) -> EncoderInstruction<Self::Raw, Self::Huffman, Self::Options>;
}

impl<S, H, M> InstructionValue for EncoderInstruction<S, H, M> {
    type Raw = S;
    type Huffman = H;
    type Options = M;

    fn into_instruction(self) -> EncoderInstruction<S, H, M> {
        self
    }
}

impl<S, H, M> InstructionValue for InsertWithNameReference<S, H, M> {
    type Raw = S;
    type Huffman = H;
    type Options = M;

    fn into_instruction(self) -> EncoderInstruction<S, H, M> {
        self.into()
    }
}

impl<S, H, M> InstructionValue for InsertWithLiteralName<S, H, M> {
    type Raw = S;
    type Huffman = H;
    type Options = M;

    fn into_instruction(self) -> EncoderInstruction<S, H, M> {
        self.into()
    }
}

impl<M> InstructionValue for SetDynamicTableCapacity<M> {
    type Raw = Bytes;
    type Huffman = Bytes;
    type Options = M;

    fn into_instruction(self) -> EncoderInstruction<Bytes, Bytes, M> {
        self.into()
    }
}

impl<M> InstructionValue for Duplicate<M> {
    type Raw = Bytes;
    type Huffman = Bytes;
    type Options = M;

    fn into_instruction(self) -> EncoderInstruction<Bytes, Bytes, M> {
        self.into()
    }
}

/// Writes one encoder instruction, a struct or an [`EncoderInstruction`],
/// with the options of each field: the operation of
/// [`EncoderStream::write_instruction`], which documents its checks and
/// errors.
pub struct WriteEncoderInstruction<'s, I> {
    progress: &'s mut InstructionProgress,
    limits: &'s EncoderStreamLimits,
    instruction: I,
}

impl<A> EncoderStream<A> {
    /// Writes an instruction struct or enum whole, each field with the
    /// options in its [`Value`](nitori_io::Value), and returns what writing it
    /// produced ([`EncoderInstructionOutput`]): the merged report of the
    /// octets it wrote itself and the output of each raw literal.
    ///
    /// Before it writes the first octet, it checks that every integer and
    /// literal length has an encoding in its position, that each Huffman
    /// literal holds the decoded octets it was constructed with, and that the
    /// instruction is within the stream's [`EncoderStreamLimits`]: its wire
    /// length within `max_wire_len` and its decoded length within
    /// `max_decoded_len`. A failed check writes nothing and leaves the stream
    /// at the boundary.
    ///
    /// A raw literal writes itself into the stream's IO, held to its own
    /// length, so a source wrapped in `nitori_codec::payload::Chunks`, `Fill`
    /// or `Buffered` can be one. It must write as many octets as its length
    /// prefix says: one that writes more is stopped at the end of its length,
    /// where its write fails ([`Payload`](EncodeEncoderInstructionError::Payload)),
    /// and one that writes fewer fails the instruction
    /// ([`ShortName`](EncodeEncoderInstructionError::ShortName),
    /// [`ShortValue`](EncodeEncoderInstructionError::ShortValue)). Either way
    /// the stream holds no octet beyond the literal's length. A Huffman
    /// literal is encoded as it is written.
    ///
    /// # Errors
    ///
    /// [`EncodeEncoderInstructionError`]. A failure after the stream accepted
    /// an octet of the instruction leaves the stream interrupted.
    pub fn write_instruction<'s, I, How: AccessMode>(
        &'s mut self,
        instruction: I,
    ) -> impl Future<Output = <WriteEncoderInstruction<'s, I> as AccessOperation<A, How>>::Output>
    where
        WriteEncoderInstruction<'s, I>: AccessOperation<A, How>,
    {
        WriteEncoderInstruction {
            progress: &mut self.progress,
            limits: &self.limits,
            instruction,
        }
        .run_on(&mut self.io)
    }
}

pub(super) type WriteResult<F, M, O, P> = Result<
    EncoderInstructionOutput<<F as Write<M>>::Report, O>,
    EncodeEncoderInstructionError<<F as Write<M>>::Error, P>,
>;

impl<A, I, M, O, P> AccessOperation<A> for WriteEncoderInstruction<'_, I>
where
    A: ReceiverAccess<Family: Write<M, Report: Combine>>,
    I: InstructionValue<Options = M, Huffman: Buf>,
    I::Raw: for<'a> EncodeInto<LiteralSink<'a, A, M>, Output = O, Error = P>,
{
    type Output = WriteResult<A::Family, M, O, P>;

    async fn run_on(self, io: &mut A) -> Self::Output {
        use EncoderInstruction::*;
        use encode_encoder_instruction_error::*;
        if matches!(self.progress, InstructionProgress::Inside) {
            return Err(EncodeEncoderInstructionError::Interrupted);
        }
        let instruction = self.instruction.into_instruction();
        let length = match &instruction {
            SetDynamicTableCapacity(value) => {
                value.check().context(IntegerSnafu)?;
                u128::from(value.wire_len())
            }
            Duplicate(value) => {
                value.check().context(IntegerSnafu)?;
                u128::from(value.wire_len())
            }
            InsertWithNameReference(value) => {
                value.check()?;
                value.wire_len_exact()
            }
            InsertWithLiteralName(value) => {
                value.check()?;
                value.wire_len_exact()
            }
        };
        WireBudget::new(self.limits.max_wire_len).check(length)?;
        DecodedLengthError::check(instruction.decoded_len(), self.limits.max_decoded_len)?;
        // Invariant: checking the wire limit bounds the length by a usize.
        let mut unwritten = length as usize;
        let output = match instruction {
            SetDynamicTableCapacity(value) => value.write(io, &mut unwritten, self.progress).await,
            Duplicate(value) => value.write(io, &mut unwritten, self.progress).await,
            InsertWithNameReference(value) => value.write(io, &mut unwritten, self.progress).await,
            InsertWithLiteralName(value) => value.write(io, &mut unwritten, self.progress).await,
        }?;
        *self.progress = InstructionProgress::Boundary;
        Ok(output)
    }
}

/// An encoder instruction could not be read.
#[derive(Debug, Snafu)]
#[snafu(module, visibility(pub(in crate::encoder_instruction)))]
pub enum DecodeEncoderInstructionError<E> {
    /// An earlier instruction was not finished, or failed: the stream is
    /// inside it and is abandoned.
    #[snafu(display("encoder stream is inside an unfinished or failed instruction"))]
    Interrupted,
    /// The shortest insertion that the octets read so far allow already
    /// exceeds the wire limit.
    #[snafu(transparent)]
    WireLimit {
        /// The lower bound and the limit.
        source: WireLimitError,
    },
    /// The first octet could not be read.
    #[snafu(display("could not read encoder instruction prefix"))]
    Prefix {
        /// The octet's failure.
        source: OctetError<E>,
    },
    /// The capacity of Set Dynamic Table Capacity could not be read.
    #[snafu(display("invalid dynamic table capacity encoding"))]
    Capacity {
        /// The integer's failure.
        source: NumberError<E>,
    },
    /// The index of Duplicate could not be read.
    #[snafu(display("invalid duplicate index encoding"))]
    Duplicate {
        /// The integer's failure.
        source: NumberError<E>,
    },
    /// The index of a name reference could not be read.
    #[snafu(display("invalid insert name index encoding"))]
    NameIndex {
        /// The integer's failure.
        source: NumberError<E>,
    },
    /// A static name reference is beyond the static table.
    #[snafu(display("invalid static name reference"))]
    StaticName {
        /// The index.
        source: static_table::IndexError,
    },
    /// The literal name could not be read.
    #[snafu(display("invalid literal name"))]
    Name {
        /// The literal's failure.
        source: DecodeLiteralError<E>,
    },
    /// The first octet of the value could not be read.
    #[snafu(display("missing value header"))]
    ValuePrefix {
        /// The octet's failure.
        source: OctetError<E>,
    },
    /// The value could not be read.
    #[snafu(display("invalid literal value"))]
    Value {
        /// The literal's failure.
        source: DecodeLiteralError<E>,
    },
}

impl<E> DecodeEncoderInstructionError<E> {
    /// The error of the stream itself, if the failure came from the stream.
    pub fn host_error(&self) -> Option<&E> {
        match self {
            Self::Prefix { source } | Self::ValuePrefix { source } => source.host_error(),
            Self::Capacity { source } | Self::Duplicate { source } | Self::NameIndex { source } => {
                source.host_error()
            }
            Self::Name { source } | Self::Value { source } => source.host_error(),
            Self::WireLimit { .. } | Self::Interrupted | Self::StaticName { .. } => None,
        }
    }
}

/// What writing an [`EncoderInstruction`] produced: the merged report `R`
/// of the octets the instruction wrote itself, and the output `O` of each
/// raw literal, which wrote its own octets.
///
/// The octets the instruction writes itself are its integers, the length
/// prefixes of its literals and the payloads of its Huffman literals. A raw
/// literal's output is what its encoding gave, such as the stream's report
/// for `Bytes`, or a `CopyTotal` for a source wrapped in `Chunks`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncoderInstructionOutput<R, O> {
    /// The merged report of the octets the instruction wrote itself.
    pub head: R,
    /// The output of the name, if it is a raw literal.
    pub name: Option<O>,
    /// The output of the value, if it is a raw literal.
    pub value: Option<O>,
}

/// An encoder instruction could not be written to a stream whose failures
/// are `W`, with raw literals whose failures are `P`.
#[derive(Debug, Snafu)]
#[snafu(module, visibility(pub(in crate::encoder_instruction)))]
pub enum EncodeEncoderInstructionError<W, P> {
    /// An earlier instruction was not finished, or failed after the stream
    /// accepted some of it: the stream is inside it and is abandoned.
    #[snafu(display("encoder stream is inside an unfinished or failed instruction"))]
    Interrupted,
    /// The instruction exceeds the wire limit. Nothing was written.
    #[snafu(transparent)]
    WireLimit {
        /// The instruction's wire length and the limit.
        source: WireLimitError,
    },
    /// The decoded octets of the instruction's literals exceed the decoded
    /// limit. Nothing was written.
    #[snafu(transparent)]
    DecodedLength {
        /// The decoded length and the limit.
        source: DecodedLengthError,
    },
    /// The capacity or index of the instruction has no encoding in its
    /// prefix. Nothing was written.
    #[snafu(display("invalid instruction integer padding"))]
    Integer {
        /// The integer and the prefix width.
        source: PaddingError,
    },
    /// The literal name cannot be written: its length has no encoding in its
    /// prefix, or a Huffman payload does not hold its decoded length.
    /// Nothing was written.
    #[snafu(display("invalid literal name"))]
    Name {
        /// The literal's failure.
        source: string_literal::WriteError,
    },
    /// The value cannot be written, as for [`Self::Name`].
    #[snafu(display("invalid literal value"))]
    Value {
        /// The literal's failure.
        source: string_literal::WriteError,
    },
    /// The stream did not accept the octets of the instruction.
    #[snafu(display("could not write encoder instruction"))]
    Send {
        /// Write failure and progress within this write.
        source: WriteAllError<W>,
    },
    /// A raw literal failed to write itself.
    #[snafu(display("could not write raw literal"))]
    Payload {
        /// The literal's failure.
        source: P,
    },
    /// The raw literal name wrote fewer octets than its length prefix says.
    #[snafu(display("raw literal name ended short of its length"))]
    ShortName {
        /// Its length and the octets missing.
        source: ShortPayloadError,
    },
    /// The raw value wrote fewer octets than its length prefix says.
    #[snafu(display("raw literal value ended short of its length"))]
    ShortValue {
        /// Its length and the octets missing.
        source: ShortPayloadError,
    },
}
