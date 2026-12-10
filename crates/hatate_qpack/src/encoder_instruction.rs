//! Instructions sent on the QPACK encoder stream (RFC 9204 §4.3).
//!
//! An [`EncoderInstruction`] is the same type whether it was read or is to be
//! written. An [`EncoderStream`] holds a receiver or the current access
//! within a call, starting at an instruction boundary with its
//! [`EncoderStreamLimits`]. [`EncoderStream::next_instruction`] reads an
//! `Option<EncoderInstruction<S, H, M>>` with the merged metadata of each
//! field. [`EncoderStream::write_instruction`] writes an instruction with
//! each field's options, after checking it against the stream's limits.
//!
//! Every integer and literal keeps the details of its encoding: an
//! instruction read and written back yields the octets it was read from.
//! A raw literal collects the source's chunks in `S` (`Default + Extend` of
//! the chunk type), so with [`JoinedBytes`](crate::string_literal::JoinedBytes)
//! and a source of `Bytes` chunks, a literal that arrives in one chunk shares
//! its storage. A Huffman literal collects its decoded octets in `H`
//! (`Default + Extend<u8>`). To write an instruction back, `S` must also
//! encode itself into the stream and `H` must be a `Buf`. A raw literal to
//! write can also be a source wrapped in `nitori_codec::payload::Chunks`,
//! `Fill` or `Buffered`; the [`EncoderInstructionOutput`] of a write holds
//! the report of the octets the instruction wrote itself and the output of
//! each raw literal.
//!
//! ```
//! # #![feature(impl_trait_in_assoc_type)]
//! use bytes::{Bytes, BytesMut};
//! use core::fmt::Debug;
//! use hatate_qpack::encoder_instruction::{EncoderStream, EncoderStreamLimits};
//! use hatate_qpack::string_literal::JoinedBytes;
//! use nitori_call::{ReceiverAccess, call};
//! use nitori_io::{Read, ReadChunk, Write};
//! use sakuya_var_int::VarInt;
//!
//! #[call(sync)]
//! async fn relay<F, G>(
//!     input: &mut impl ReceiverAccess<Family = F>,
//!     output: &mut impl ReceiverAccess<Family = G>,
//! ) where
//!     F: ReadChunk<Chunk = Bytes, Metadata = ()>,
//!     G: Write<(), Report = ()>,
//!     <F as Read>::Error: Debug,
//!     <G as Write<()>>::Error: Debug,
//! {
//!     let limits = EncoderStreamLimits::for_table_capacity(VarInt::from_u32(220));
//!     let mut reader = EncoderStream::new(input, limits);
//!     let mut writer = EncoderStream::new(output, limits);
//!     while let Some(instruction) = reader
//!         .next_instruction::<JoinedBytes, BytesMut, _, _>()
//!         .await
//!         .unwrap()
//!     {
//!         writer.write_instruction(instruction).await.unwrap();
//!     }
//! }
//!
//! // Set Dynamic Table Capacity 220 with one octet more than it needs, and
//! // an insertion of the value "www" with the static name :authority.
//! let wire = Bytes::from_static(b"\x3f\xbd\x81\x00\xc0\x03www");
//! let mut hosts = (wire.clone(), Vec::new());
//! hosts.sync_relay_unpin();
//! assert_eq!(hosts.1, wire);
//! ```
mod duplicate;
mod insert_with_literal_name;
mod insert_with_name_reference;
mod literal;
mod set_dynamic_table_capacity;
mod stream;

pub use duplicate::Duplicate;
pub use insert_with_literal_name::InsertWithLiteralName;
pub use insert_with_name_reference::{InsertWithNameReference, NameReference};
pub use literal::{DecodeLiteralError, DecodedLengthError, ShortPayloadError};
pub use set_dynamic_table_capacity::SetDynamicTableCapacity;
pub use stream::{
    DecodeEncoderInstructionError, EncodeEncoderInstructionError, EncoderInstructionOutput,
    NextEncoderInstruction, WriteEncoderInstruction,
};

use crate::{instruction::InstructionProgress, integer};
use bytes::Bytes;
use sakuya_var_int::VarInt;

/// One encoder instruction (RFC 9204 §4.3). Its fields carry metadata
/// when read and provide write options when written.
///
/// A raw literal holds its octets in `S`, a Huffman literal its decoded
/// octets in `H` ([`StringLiteral`](crate::string_literal::StringLiteral)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncoderInstruction<S = Bytes, H = Bytes, M = ()> {
    /// Set Dynamic Table Capacity (RFC 9204 §4.3.1).
    SetDynamicTableCapacity(SetDynamicTableCapacity<M>),
    /// Insert with Name Reference (RFC 9204 §4.3.2).
    InsertWithNameReference(InsertWithNameReference<S, H, M>),
    /// Insert with Literal Name (RFC 9204 §4.3.3).
    InsertWithLiteralName(InsertWithLiteralName<S, H, M>),
    /// Duplicate (RFC 9204 §4.3.4).
    Duplicate(Duplicate<M>),
}

impl<S, H, M> EncoderInstruction<S, H, M> {
    /// The octets of the whole instruction on the wire, including every
    /// prefix. Saturates at `u64::MAX`.
    pub fn wire_len(&self) -> u64 {
        match self {
            Self::SetDynamicTableCapacity(value) => value.wire_len(),
            Self::InsertWithNameReference(value) => value.wire_len(),
            Self::InsertWithLiteralName(value) => value.wire_len(),
            Self::Duplicate(value) => value.wire_len(),
        }
    }

    /// The decoded octets of the instruction's literals together, including
    /// its name if it is literal. Saturates at `u64::MAX`.
    pub fn decoded_len(&self) -> u64 {
        match self {
            Self::SetDynamicTableCapacity(value) => value.decoded_len(),
            Self::InsertWithNameReference(value) => value.decoded_len(),
            Self::InsertWithLiteralName(value) => value.decoded_len(),
            Self::Duplicate(value) => value.decoded_len(),
        }
    }
}

/// The limits on the instructions of one encoder stream.
///
/// A stream that reads checks them as each instruction is read; they are
/// this endpoint's, following from the dynamic table capacity it allows. A
/// stream that writes checks them before it writes an instruction; they are
/// the peer's. They apply to the instructions after they are set. The
/// defaults are those of a peer that has not been given a dynamic table:
/// see [`for_table_capacity`](Self::for_table_capacity).
///
/// They bound the size of an instruction, not what the dynamic table
/// holds: the name of an insertion that references an entry does not count
/// toward `max_decoded_len`, nor do the 32 octets an entry adds to its name
/// and value (RFC 9204 §3.2.1). Whether an inserted entry fits the table's
/// current capacity (RFC 9204 §3.2.2) is for the decoder that keeps the
/// table to check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncoderStreamLimits {
    /// The most wire octets one instruction may take, counting every prefix,
    /// integer and literal payload of it.
    pub max_wire_len: usize,
    /// The most octets the literals of an insertion, its name if it has one
    /// and its value, may have together once decoded; the Huffman literals
    /// count their decoded octets. A name taken from a table entry does not
    /// count.
    pub max_decoded_len: usize,
}

impl EncoderStreamLimits {
    /// The size that RFC 9204 §3.2.1 adds to the lengths of the name and the
    /// value of an entry.
    const ENTRY_OVERHEAD: u64 = 32;
    /// The most bits of a Huffman code of RFC 7541 Appendix B.
    const HUFFMAN_CODE_BITS: usize = 30;

    /// The limits that suit a dynamic table of at most `capacity` octets
    /// (SETTINGS_QPACK_MAX_TABLE_CAPACITY, RFC 9204 §5).
    ///
    /// An entry takes the lengths of its name and value and 32 octets (RFC
    /// 9204 §3.2.1), so the name and the value of an entry that fits together
    /// have at most `capacity` less 32 octets (none if the capacity is less
    /// than 32), saturating at `usize::MAX`: that is `max_decoded_len`. It
    /// bounds the literals only; an insertion within these limits can still
    /// make an entry larger than `capacity`, such as an empty name and value,
    /// or a long name referenced from a table.
    ///
    /// `max_wire_len` is what an insertion of that size can take on the wire
    /// at most: two prefixed integers, each of at most 11 octets (the
    /// longest encoding a stream reads), and the name and the value as
    /// Huffman literals, where each decoded octet takes at most 30 bits (RFC
    /// 7541 Appendix B) and each literal fills its last octet. It saturates
    /// at `usize::MAX`. The other instructions take one integer.
    pub const fn for_table_capacity(capacity: VarInt) -> Self {
        let room = capacity.get().saturating_sub(Self::ENTRY_OVERHEAD);
        let max_decoded_len = if room > usize::MAX as u64 {
            usize::MAX
        } else {
            room as usize
        };
        let literals = if max_decoded_len == 0 {
            0
        } else {
            // ceil(max_decoded_len * 30 / 8), saturating, without the overflow
            // of the product, and one octet more: the name and the value
            // each round up to whole octets, so together they can take one
            // more than their decoded octets would as one literal.
            (max_decoded_len / 8)
                .saturating_mul(Self::HUFFMAN_CODE_BITS)
                .saturating_add((max_decoded_len % 8 * Self::HUFFMAN_CODE_BITS).div_ceil(8))
                .saturating_add(1)
        };
        Self {
            max_wire_len: (2 * integer::MAX_ENCODED_LEN).saturating_add(literals),
            max_decoded_len,
        }
    }
}

/// The limits of a peer that has not been given a dynamic table: those of a
/// capacity of 0, the value of SETTINGS_QPACK_MAX_TABLE_CAPACITY until a
/// SETTINGS frame states another (RFC 9204 §5). No literal octet is within
/// them; an insertion whose name is referenced and whose value is empty, or
/// whose name and value are both empty, is.
impl Default for EncoderStreamLimits {
    fn default() -> Self {
        Self::for_table_capacity(VarInt::ZERO)
    }
}

/// One encoder stream, read or written instruction by instruction.
///
/// The same type serves both directions: decode instructions from the
/// stream of the peer's encoder, within this endpoint's limits, or encode
/// them into this endpoint's encoder stream, within the peer's.
///
/// It is made at an instruction boundary and does nothing until asked for
/// the next instruction: a peer that does not use the dynamic table may never
/// send one. [`next_instruction`](Self::next_instruction) returns an
/// `Option<EncoderInstruction<S, H, M>>` with the metadata of each field; it is `None` where the stream ends at an
/// instruction boundary.
///
/// An instruction that was begun and not finished, because it failed or
/// because the call reading or writing it was dropped, leaves the stream
/// interrupted: what is left of the instruction is never skipped or written
/// later, since the dynamic table would no longer match the peer's. A read
/// has begun once it has read the first octet; a write once the stream has
/// accepted one. A read or write dropped or failing before that leaves the
/// stream at the boundary. An
/// interrupted stream reports an error on every later instruction and is
/// abandoned; [`into_io`](Self::into_io) gives the access back.
#[derive(Debug)]
pub struct EncoderStream<A> {
    io: A,
    progress: InstructionProgress,
    limits: EncoderStreamLimits,
}

impl<A> EncoderStream<A> {
    /// The stream on `io`, a receiver or an access, at an instruction
    /// boundary, with the instructions within `limits`. Nothing
    /// is read or written.
    pub fn new(io: A, limits: EncoderStreamLimits) -> Self {
        Self {
            io,
            progress: InstructionProgress::Boundary,
            limits,
        }
    }

    /// The limits of the next instruction.
    pub const fn limits(&self) -> EncoderStreamLimits {
        self.limits
    }

    /// Reads or writes the instructions after this call within `limits`.
    /// An instruction begun before keeps the limits it began with.
    pub fn set_limits(&mut self, limits: EncoderStreamLimits) {
        self.limits = limits;
    }

    /// The receiver or access, giving up the stream.
    pub fn into_io(self) -> A {
        self.io
    }
}

impl<A> nitori_codec::staged::MapIo for EncoderStream<A> {
    type Io = A;
    type With<U> = EncoderStream<U>;

    fn map_io<U>(self, f: impl FnOnce(A) -> U) -> Self::With<U> {
        EncoderStream {
            io: f(self.io),
            progress: self.progress,
            limits: self.limits,
        }
    }
}
