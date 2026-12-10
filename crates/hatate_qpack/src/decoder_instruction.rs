//! Instructions on the QPACK decoder stream (RFC 9204 §4.4).
//!
//! A [`DecoderInstruction`] is the same type whether it was read or is to be
//! written; its integers keep the padding of their encoding, so an
//! instruction read and written back yields the octets it was read from.
//! A [`DecoderStream`] reads them or writes them, one at a time.
mod insert_count_increment;
mod section_acknowledgment;
mod stream;
mod stream_cancellation;

pub use insert_count_increment::InsertCountIncrement;
pub use section_acknowledgment::SectionAcknowledgment;
pub use stream::{
    DecodeDecoderInstructionError, EncodeDecoderInstructionError, NextDecoderInstruction,
    WriteDecoderInstruction,
};
pub use stream_cancellation::StreamCancellation;

use crate::{
    instruction::InstructionProgress,
    integer::{self, PrefixedInt},
};
use core::num::NonZeroU64;
use sakuya_var_int::VarInt;
use snafu::Snafu;

/// A QUIC stream ID (RFC 9000 §2.1), carried as a QPACK prefixed integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamId(VarInt);

impl StreamId {
    /// A stream identifier from its variable-length integer value.
    pub const fn new(value: VarInt) -> Self {
        Self(value)
    }

    /// Stream identifier as a [`VarInt`], at most 2<sup>62</sup> − 1.
    pub const fn get(self) -> VarInt {
        self.0
    }
}

impl From<VarInt> for StreamId {
    fn from(value: VarInt) -> Self {
        Self(value)
    }
}

impl From<StreamId> for VarInt {
    fn from(id: StreamId) -> Self {
        id.0
    }
}

impl TryFrom<u64> for StreamId {
    type Error = StreamIdError;
    fn try_from(value: u64) -> Result<Self, Self::Error> {
        VarInt::try_from(value)
            .map(Self)
            .map_err(|_| StreamIdError { value })
    }
}

impl TryFrom<PrefixedInt> for StreamId {
    type Error = StreamIdError;
    fn try_from(value: PrefixedInt) -> Result<Self, Self::Error> {
        VarInt::try_from(value.get())
            .map(Self)
            .map_err(|_| StreamIdError { value: value.get() })
    }
}

impl From<StreamId> for PrefixedInt {
    fn from(id: StreamId) -> Self {
        Self::from(id.0.get())
    }
}

/// A QPACK integer that exceeds the QUIC stream ID range.
#[derive(Debug, PartialEq, Eq, Snafu)]
#[snafu(display("stream ID {value} exceeds 62 bits"))]
pub struct StreamIdError {
    value: u64,
}

impl StreamIdError {
    /// The value received on the wire or passed to the constructor.
    pub const fn value(&self) -> u64 {
        self.value
    }
}

/// The increment of Insert Count Increment (RFC 9204 §4.4.3): the number of
/// insertions the decoder received since its last increment, never zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Increment(NonZeroU64);

impl Increment {
    /// The increment `value`.
    pub const fn new(value: NonZeroU64) -> Self {
        Self(value)
    }

    /// The number of insertions.
    pub const fn get(self) -> NonZeroU64 {
        self.0
    }
}

impl TryFrom<PrefixedInt> for Increment {
    type Error = ZeroIncrementError;
    fn try_from(value: PrefixedInt) -> Result<Self, Self::Error> {
        NonZeroU64::new(value.get())
            .map(Self)
            .ok_or(ZeroIncrementError)
    }
}

impl From<Increment> for PrefixedInt {
    fn from(increment: Increment) -> Self {
        Self::from(increment.0.get())
    }
}

/// An increment of zero, which Insert Count Increment may not carry (RFC
/// 9204 §4.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("insert count increment is zero"))]
pub struct ZeroIncrementError;

/// One decoder-stream instruction. Connection state determines whether a
/// stream reference or the resulting known insert count is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecoderInstruction<M = ()> {
    /// The decoder processed a field section on this stream (RFC 9204 §4.4.1).
    SectionAcknowledgment(SectionAcknowledgment<M>),
    /// The decoder abandoned processing of this stream (RFC 9204 §4.4.2).
    StreamCancellation(StreamCancellation<M>),
    /// The decoder received additional dynamic table insertions (RFC 9204 §4.4.3).
    InsertCountIncrement(InsertCountIncrement<M>),
}

impl<M> DecoderInstruction<M> {
    /// The octets on the wire, including the integer prefix.
    pub fn wire_len(&self) -> u64 {
        match self {
            Self::SectionAcknowledgment(instruction) => instruction.wire_len(),
            Self::StreamCancellation(instruction) => instruction.wire_len(),
            Self::InsertCountIncrement(instruction) => instruction.wire_len(),
        }
    }
}

/// The limit on the instructions of one decoder stream.
///
/// A stream that reads checks it as each instruction is read; a stream that
/// writes checks it before it writes an instruction. It applies to the
/// instructions after it is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecoderStreamLimits {
    /// The most wire octets one instruction may take: its first octet and all
    /// continuations.
    pub max_wire_len: usize,
}

/// The longest an instruction can be: one prefixed integer, of at most 11
/// octets, the longest encoding a stream reads.
impl Default for DecoderStreamLimits {
    fn default() -> Self {
        Self {
            max_wire_len: integer::MAX_ENCODED_LEN,
        }
    }
}

/// One decoder stream, read or written instruction by instruction.
///
/// It is made at an instruction boundary and does nothing until asked for
/// the next instruction. [`next_instruction`](Self::next_instruction) returns
/// an `Option<DecoderInstruction<M>>`, with the metadata of each field. Each instruction is read whole and handed over by value,
/// or written whole.
///
/// A read dropped or failing before the first octet of an instruction has
/// read nothing, and a write dropped before the stream accepted an octet, or
/// failing before it, has written nothing: the stream stays at the
/// boundary. An instruction that fails, or whose read or write is dropped
/// after it began, leaves the stream interrupted: it reports an error on
/// every later instruction and is abandoned; [`into_io`](Self::into_io)
/// gives the access back.
#[derive(Debug)]
pub struct DecoderStream<A> {
    io: A,
    progress: InstructionProgress,
    limits: DecoderStreamLimits,
}

impl<A> DecoderStream<A> {
    /// The stream on `io`, a receiver or an access, at an instruction
    /// boundary, with the instructions within `limits`. Nothing
    /// is read or written.
    pub fn new(io: A, limits: DecoderStreamLimits) -> Self {
        Self {
            io,
            progress: InstructionProgress::Boundary,
            limits,
        }
    }

    /// The limit of the next instruction.
    pub const fn limits(&self) -> DecoderStreamLimits {
        self.limits
    }

    /// Reads or writes the instructions after this call within `limits`.
    pub fn set_limits(&mut self, limits: DecoderStreamLimits) {
        self.limits = limits;
    }

    /// The receiver or access, giving up the stream.
    pub fn into_io(self) -> A {
        self.io
    }
}

impl<A> nitori_codec::staged::MapIo for DecoderStream<A> {
    type Io = A;
    type With<U> = DecoderStream<U>;

    fn map_io<U>(self, f: impl FnOnce(A) -> U) -> Self::With<U> {
        DecoderStream {
            io: f(self.io),
            progress: self.progress,
            limits: self.limits,
        }
    }
}
