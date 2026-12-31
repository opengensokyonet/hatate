//! QPACK field line representations (RFC 9204 §4.5.2–§4.5.6).
//!
//! [`integer`] and [`huffman`] also expose their codecs independently.
//! Decode fields from a complete field section payload after its prefix. Each call
//! consumes one representation and leaves dynamic references relative to its
//! Base. Literal names and values retain their exact decoded octets, and every
//! integer and literal keeps the details of its encoding: a line written back
//! yields the octets it was read from.
//!
//! ```
//! use bytes::BytesMut;
//! use hatate_qpack::field_line::{read_field_line, write_field_line, FieldLine, TableIndex};
//!
//! let mut input = &[0xd1, 0x10][..];
//! let line: FieldLine<&[u8], BytesMut> = read_field_line(&mut input, 4096)?;
//! assert_eq!(input, &[0x10]);
//! if let FieldLine::Indexed { index: TableIndex::Static { index } } = &line {
//!     assert_eq!(index.value().entry().name, b":method");
//!     assert_eq!(index.value().entry().value, b"GET");
//! }
//! let mut output = Vec::new();
//! write_field_line(&mut output, line)?;
//! assert_eq!(output, [0xd1]);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The package supports the RFC 9204 static table ([`static_table`]) and the
//! RFC 7541 Huffman code, and works with `no_std` and an allocator. A raw
//! literal of a field line borrows or shares its input storage, a Huffman
//! literal gives decoded bytes, and the caller supplies the maximum decoded
//! size of each literal in octets.
//!
//! # Field sections
//!
//! [`section`] reads complete field section payloads against the decoder's
//! dynamic table, which the caller keeps and [`section::DynamicTable`] reads;
//! [`section::EmptyTable`] is the table of a connection with zero maximum
//! capacity, and reads only static references. A section that needs insertions
//! the table has not received is reported as blocked before any line is read.
//! The iterator resolves static and dynamic references and checks both
//! per-literal and aggregate decoded size limits;
//! [`section::Fields::next_with_source`] also gives the octets the
//! representation occupied and the absolute dynamic index it referenced, if
//! any. [`section::SectionPrefix::encode`] encodes a Required Insert Count and
//! Base for a dynamic table capacity, and [`section::FieldSectionPayload`]
//! validates and measures a complete section upfront and streams it through
//! `nitori_codec`.
//!
//! # Instruction streams
//!
//! [`encoder_instruction::EncoderStream`] and
//! [`decoder_instruction::DecoderStream`] read and write whole instructions of
//! the encoder and decoder streams within their limits. An
//! [`encoder_instruction::EncoderInstruction`] is the same type whether it was
//! read or is to be written, and every integer and literal keeps the details of
//! its encoding, so an instruction read and written back gives its original
//! bytes. An instruction to write is constructed first, which fixes its length,
//! and then encoded into the stream. A raw literal to write can be in-memory
//! bytes or a source wrapped in `nitori_codec::payload::Chunks`, `Fill` or
//! `Buffered`. A raw literal that is read collects the source's chunks in a
//! `Default + Extend` container of the chunk type, and a Huffman literal its
//! decoded bytes in a `Default + Extend<u8>` container.
//! [`encoder_instruction::EncoderStreamLimits`] are this endpoint's when
//! reading and the peer's when writing, default to those of capacity 0, and are
//! derived from a table capacity by `for_table_capacity`. An instruction that is
//! begun and not finished leaves the stream interrupted and abandoned.
#![no_std]
#![forbid(unsafe_code)]
#![feature(impl_trait_in_assoc_type)]
#![warn(missing_docs)]

extern crate alloc;

pub mod decoder_instruction;
pub mod encoder_instruction;
pub mod field_line;
pub mod instruction;
#[doc(hidden)]
pub mod progress;
pub mod section;
pub mod static_table;
pub mod string_literal;
#[cfg(test)]
mod test_support;

pub use iku_field_coding::{InsufficientCapacityError, huffman, integer};
