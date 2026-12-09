//! Shared encoder-instruction literal fields.
use super::{
    DecodeEncoderInstructionError, EncodeEncoderInstructionError,
    stream::{decode_encoder_instruction_error, encode_encoder_instruction_error},
};
use crate::{
    huffman::{self, BatchingDecoder, Decoded, EncodedBuf},
    instruction::{self, InstructionProgress, NumberError, Sink, WireBudget, WireLimitError},
    integer,
    progress::Progress,
    string_literal::{LiteralBytes, StringLiteral},
};
use bytes::Buf;
use core::num::NonZeroUsize;
use nitori_call::ReceiverAccess;
use nitori_codec::EncodeInto;
use nitori_io::{
    Combine, Read, ReadChunk, Value, Write,
    adapters::{FixedOptions, MappedOptions, MergedMetadata, WriteLimit},
    prelude::*,
};
use snafu::{ResultExt, Snafu};

pub(super) const VALUE_LENGTH_BITS: u8 = 7;

pub(super) type LiteralSink<'a, A, M> = MappedOptions<Sink<'a, A>, FixedOptions<M>>;

/// Reads the value of an insertion, from its first octet on.
pub(super) async fn read_value<F, S, H, M>(
    io: &mut impl ReceiverAccess<Family = F>,
    wire: &mut WireBudget,
    decoded_left: usize,
) -> Result<Value<StringLiteral<S, H>, M>, DecodeEncoderInstructionError<F::Error>>
where
    F: ReadChunk<Metadata = M>,
    M: Combine,
    S: Default + Extend<F::Chunk>,
    H: Default + Extend<u8>,
{
    use decode_encoder_instruction_error::*;
    let mut metadata = M::default();
    let mut source = MergedMetadata::borrowing(io, &mut metadata);
    let first = instruction::octet(&mut source, wire)
        .await
        .context(ValuePrefixSnafu)?;
    let value =
        read_literal::<VALUE_LENGTH_BITS, _, S, H>(&mut source, wire, first, decoded_left, 0)
            .await
            .context(ValueSnafu)?;
    Ok(Value { value, metadata })
}

/// Reads a literal whose length prefix of `N` bits begins in `first`, with
/// `decoded_left` decoded octets allowed. A name is followed by at least
/// `tail` octets, the value's length prefix, which its wire checks count.
pub(super) async fn read_literal<const N: u8, F, S, H>(
    io: &mut impl ReceiverAccess<Family = F>,
    wire: &mut WireBudget,
    first: u8,
    decoded_left: usize,
    tail: u64,
) -> Result<StringLiteral<S, H>, DecodeLiteralError<F::Error>>
where
    F: ReadChunk<Metadata = ()>,
    S: Default + Extend<F::Chunk>,
    H: Default + Extend<u8>,
{
    let raw = first & (1 << N) == 0;
    // The accumulated length is a lower bound even before its last digit.
    // Leave room for that digit and what follows, and a raw literal's
    // decoded octets are at least as many.
    let length = instruction::checked_number::<N, F, _>(
        io,
        wire,
        first,
        |wire, minimum| {
            wire.check(u128::from(minimum) + 1 + u128::from(tail))?;
            if raw {
                DecodedLengthError::check(minimum, decoded_left)?;
            }
            Ok(())
        },
        |source| DecodeLiteralError::Length { source },
    )
    .await?;
    let declared = length.value().get();
    wire.check(u128::from(declared) + u128::from(tail))?;
    wire.take(declared)?;
    // The complete payload fits the usize-sized wire budget.
    let count = declared as usize;
    if raw {
        DecodedLengthError::check(declared, decoded_left)?;
        let bytes = read_raw(io, count).await?;
        Ok(StringLiteral::read_raw(bytes, length))
    } else {
        let decoded: Decoded<H> = read_huffman(io, count, decoded_left).await?;
        Ok(StringLiteral::read_huffman(
            decoded.octets,
            decoded.len as u64,
            length,
        ))
    }
}

/// Collects `count` octets in the chunks the source hands out.
async fn read_raw<F: ReadChunk<Metadata = ()>, S: Default + Extend<F::Chunk>>(
    io: &mut impl ReceiverAccess<Family = F>,
    count: usize,
) -> Result<S, DecodeLiteralError<F::Error>> {
    let mut bytes = S::default();
    let mut remaining = count;
    while let Some(missing) = NonZeroUsize::new(remaining) {
        match io.read_chunk(missing).await {
            Ok(Some(segment)) => {
                let taken = segment.chunk.remaining();
                // invariant: `read_chunk` hands out a nonempty chunk of at
                // most the octets requested, by the contract of nitori_io;
                // only a host that breaks it, not the peer, reaches this, as
                // with the same assertion in nitori's own adapters.
                assert!(taken > 0 && taken <= remaining, "invalid chunk length");
                remaining -= taken;
                bytes.extend(core::iter::once(segment.chunk));
            }
            Ok(None) => return Err(DecodeLiteralError::Truncated { missing }),
            Err(source) => return Err(DecodeLiteralError::Read { source }),
        }
    }
    Ok(bytes)
}

/// Decodes `count` octets of Huffman code into at most `limit` octets.
async fn read_huffman<F: Read<Metadata = ()>, H: Default + Extend<u8>>(
    io: &mut impl ReceiverAccess<Family = F>,
    count: usize,
    limit: usize,
) -> Result<Decoded<H>, DecodeLiteralError<F::Error>> {
    use decode_literal_error::HuffmanSnafu;
    let mut decoder = BatchingDecoder::new(limit);
    let mut encoded = [0; 64];
    let mut remaining = count;
    while let Some(missing) = NonZeroUsize::new(remaining) {
        let request = remaining.min(encoded.len());
        let read = match io.read(&mut &mut encoded[..request]).await {
            Ok(Some(segment)) => segment.count.get(),
            Ok(None) => return Err(DecodeLiteralError::Truncated { missing }),
            Err(source) => return Err(DecodeLiteralError::Read { source }),
        };
        remaining -= read;
        for &octet in &encoded[..read] {
            decoder.octet(octet).context(HuffmanSnafu)?;
        }
    }
    decoder.finish().context(HuffmanSnafu)
}

/// The decoded octets of a literal, or of the literals of an instruction,
/// exceed the decoded limit, or what is left of it.
#[derive(Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "decoded literal length {length} exceeds the remaining decoded limit {remaining}"
))]
pub struct DecodedLengthError {
    length: u64,
    remaining: usize,
}

impl DecodedLengthError {
    pub(super) fn check(length: u64, remaining: usize) -> Result<(), Self> {
        if u128::from(length) > remaining as u128 {
            Err(Self { length, remaining })
        } else {
            Ok(())
        }
    }

    /// The decoded length: a raw literal's length when reading, or a lower
    /// bound of it from the digits of its length read so far; the
    /// instruction's [`decoded_len`](super::EncoderInstruction::decoded_len) when
    /// writing.
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// The decoded octets still permitted: at the start of the literal when
    /// reading, the whole limit when writing.
    pub const fn remaining(&self) -> usize {
        self.remaining
    }
}

/// A literal of an encoder instruction could not be read.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum DecodeLiteralError<E> {
    /// The length prefix could not be read.
    #[snafu(display("invalid instruction literal length"))]
    Length {
        /// The integer's failure.
        source: NumberError<E>,
    },
    /// The literal, or what must follow it, would exceed the wire limit.
    #[snafu(transparent)]
    WireLimit {
        /// Wire-size shortfall.
        source: WireLimitError,
    },
    /// A raw literal's length exceeds the decoded limit.
    #[snafu(transparent)]
    DecodedLength {
        /// The length and the decoded octets left.
        source: DecodedLengthError,
    },
    /// The stream ended inside the literal.
    #[snafu(display("literal ended with {missing} octets missing"))]
    Truncated {
        /// Declared octets that have not arrived.
        missing: NonZeroUsize,
    },
    /// The stream failed inside the literal.
    #[snafu(display("could not read literal"))]
    Read {
        /// The stream's error.
        source: E,
    },
    /// The Huffman code is invalid, or decodes to more than the decoded
    /// limit allows.
    #[snafu(display("invalid Huffman literal"))]
    Huffman {
        /// Decoder failure.
        source: huffman::DecodeError,
    },
}

impl<E> DecodeLiteralError<E> {
    /// The error of the stream itself, if the failure came from the stream.
    pub fn host_error(&self) -> Option<&E> {
        match self {
            Self::Length { source } => source.host_error(),
            Self::Read { source } => Some(source),
            Self::WireLimit { .. }
            | Self::DecodedLength { .. }
            | Self::Truncated { .. }
            | Self::Huffman { .. } => None,
        }
    }
}

/// Writes a literal whose length prefix of `N` bits begins in an octet with
/// the high bits `flags`; `short` tells which literal a raw payload that
/// wrote too few octets is.
/// Gives the report of the octets written here, the length prefix and a
/// Huffman payload, and the output of a raw payload.
pub(super) async fn write_literal<const N: u8, A, S, H, M, O, P>(
    io: &mut A,
    unwritten: &mut usize,
    progress: &mut InstructionProgress,
    flags: u8,
    literal: Value<StringLiteral<S, H>, M>,
    short: impl FnOnce(
        ShortPayloadError,
    ) -> EncodeEncoderInstructionError<<A::Family as Write<M>>::Error, P>,
) -> Result<
    (<A::Family as Write<M>>::Report, Option<O>),
    EncodeEncoderInstructionError<<A::Family as Write<M>>::Error, P>,
>
where
    A: ReceiverAccess<Family: Write<M, Report: Combine>>,
    S: for<'a> EncodeInto<LiteralSink<'a, A, M>, Output = O, Error = P>,
    H: Buf,
{
    use encode_encoder_instruction_error::*;
    let Value {
        value: literal,
        metadata,
    } = literal;
    let length = literal.length();
    let coded = if literal.is_huffman() { 1 << N } else { 0 };
    // invariant: the instruction's check, run before its first octet, found
    // an encoding of this length in its prefix.
    let head = integer::encode::<N, _>(flags | coded, length).expect("checked before writing");
    match literal.into_bytes() {
        LiteralBytes::Raw(bytes) => {
            let mut sink = MappedOptions::new(
                WriteLimit::borrowing(Progress::borrowing(&mut *io, progress), &mut *unwritten),
                FixedOptions(metadata),
            );
            let report = sink
                .write_all(head.as_slice(), ())
                .await
                .context(SendSnafu)?;
            let map = sink.into_parts().map;
            let expected = length.value().get();
            // invariant: `check` bounds the instruction by the usize limit,
            // and the octets of the instruction left after the length prefix
            // hold this payload.
            let after = *unwritten - expected as usize;
            // Hold the payload to its own length, so that one writing more
            // stops at its end. The sink has already accepted at least one
            // byte of the length prefix, so the stream is Inside before
            // the raw payload writes through its original limited sink.
            *unwritten = expected as usize;
            let output = bytes
                .encode_into(MappedOptions::new(
                    WriteLimit::borrowing(io, &mut *unwritten),
                    map,
                ))
                .await
                .context(PayloadSnafu)?;
            let missing = *unwritten;
            *unwritten += after;
            ShortPayloadError::check(expected, missing).map_err(short)?;
            Ok((report, Some(output)))
        }
        LiteralBytes::Huffman(decoded) => {
            let payload = EncodedBuf::new(decoded, length.value().get());
            let report = instruction::put(
                io,
                unwritten,
                progress,
                head.as_slice().chain(payload),
                metadata,
            )
            .await
            .context(SendSnafu)?;
            Ok((report, None))
        }
    }
}

/// A raw literal written to a stream wrote fewer octets than its length
/// prefix says. Its measurements can only be obtained from a write that
/// ended short.
#[derive(Debug, PartialEq, Eq, Snafu)]
#[snafu(display("raw literal of {length} octets wrote {missing} too few"))]
pub struct ShortPayloadError {
    length: u64,
    missing: usize,
}

impl ShortPayloadError {
    fn check(length: u64, missing: usize) -> Result<(), Self> {
        if missing == 0 {
            Ok(())
        } else {
            Err(Self { length, missing })
        }
    }

    /// The length the literal's prefix says.
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// The octets of that length it did not write, at least one.
    pub const fn missing(&self) -> usize {
        self.missing
    }
}
