//! Complete QPACK field sections (RFC 9204 §4.5), read against the decoder's
//! dynamic table. HTTP field syntax is checked by the caller.
//!
//! The prefix of a section is read first, from the start of the section's
//! bytes ([`SectionPrefix`] is [`DecodeOn`](nitori_codec::DecodeOn) a byte
//! source, octet by octet); [`read_section`] takes it with the rest of the
//! section. Reading a section yields its prefix, the Required Insert Count
//! and Base that the prefix stands for, and each line's representation along
//! with the resolved name and value; writing the prefix and the lines back
//! yields the octets that were read. The table is anything that implements
//! [`DynamicTable`]; [`EmptyTable`] is the table of a connection whose
//! maximum capacity is zero, which has only static references.
//!
//! A section whose Required Insert Count is more than the table's insertions
//! is blocked (RFC 9204 §2.1.2): [`read_section`] reports it without
//! reading any line, and the caller reads the section again, with the same
//! prefix and the same bytes after it, once the table has received enough
//! insertions.
//!
//! ```
//! use bytes::BytesMut;
//! use hatate_qpack::{
//!     field_line::FieldLine,
//!     section::{
//!         EmptyTable, FieldSectionPayload, InsertCount, SectionPrefix, SectionStatus, read_section,
//!     },
//! };
//! use nitori_codec::host::{DecodeHostExt as _, EncodeHostExt as _};
//!
//! let payload = &[0, 0, 0xd1, 0xd7][..];
//! // The prefix is read from the start of the bytes, which are left after it.
//! let mut rest = payload;
//! let prefix = rest.sync_decode_unpin::<SectionPrefix>()?;
//! let SectionStatus::Ready(section) =
//!     read_section::<_, BytesMut, _>(prefix, rest, &EmptyTable, 0, 86)?
//! else {
//!     unreachable!("a section of an empty table is never blocked");
//! };
//! assert_eq!(
//!     (section.required_insert_count, section.base),
//!     (InsertCount::ZERO, InsertCount::ZERO)
//! );
//! let fields = section.fields.collect::<Result<Vec<_>, _>>()?;
//! assert_eq!(fields[0].value.as_ref(), b"GET");
//! assert_eq!(fields[1].value.as_ref(), b"https");
//! let mut output = Vec::new();
//! let lines = fields.iter().map(|field| FieldLine::from(&field.line));
//! let encoded = FieldSectionPayload::new(section.prefix, lines)?;
//! output.sync_encode_unpin(encoded)?;
//! assert_eq!(output, payload);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod budget;
mod count;
mod prefix;
mod reference;
mod table;
mod write;

use crate::field_line::{self, FieldLine, Head, TableIndex};
use crate::string_literal::{LiteralBytes, StringLiteral};
use budget::Budget;
use bytes::Buf;
use core::iter::FusedIterator;
use core::marker::PhantomData;
use nitori_bytes::SplitTo;
use reference::{ReferencedEntry, References};
use snafu::{ResultExt, Snafu};

pub use count::{AbsoluteIndex, InsertCount};
pub use prefix::{DecodeSectionPrefixError, EncodeSectionPrefixError, PrefixError, SectionPrefix};
pub use reference::ReferenceError;
pub use table::{DynamicEntry, DynamicTable, EmptyTable};
pub use write::{EncodeFieldSectionError, FieldSectionPayload, FieldSectionPayloadError};

/// Decoded name or value octets and their backing storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldBytes<S, H, D> {
    /// Bytes from a static table entry.
    Static(&'static [u8]),
    /// A literal split directly from the original input.
    Input(S),
    /// Bytes produced by the Huffman decoder.
    Huffman(H),
    /// Bytes of a dynamic table entry, as the table gave them
    /// ([`DynamicTable::Bytes`]).
    Dynamic(D),
}

impl<S: AsRef<[u8]>, H: AsRef<[u8]>, D: AsRef<[u8]>> AsRef<[u8]> for FieldBytes<S, H, D> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Static(bytes) => bytes,
            Self::Input(bytes) => bytes.as_ref(),
            Self::Huffman(bytes) => bytes.as_ref(),
            Self::Dynamic(bytes) => bytes.as_ref(),
        }
    }
}

impl<S: Clone, H: Clone, D> From<&StringLiteral<S, H>> for FieldBytes<S, H, D> {
    fn from(literal: &StringLiteral<S, H>) -> Self {
        match literal.bytes() {
            LiteralBytes::Raw(bytes) => Self::Input(bytes.clone()),
            LiteralBytes::Huffman(decoded) => Self::Huffman(decoded.clone()),
        }
    }
}

/// One field: its representation on the wire and its resolved name and
/// value. Duplicate names and wire order are preserved. The N bit is in
/// `line`; an indexed field has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field<S, H, D> {
    /// The representation as read, which writes back to the same octets.
    pub line: FieldLine<S, H>,
    /// Decoded field name, including any leading colon.
    pub name: FieldBytes<S, H, D>,
    /// Decoded field value.
    pub value: FieldBytes<S, H, D>,
}

/// A field and the source of its representation, as read by
/// [`Fields::next_with_source`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldWithSource<S, H, D> {
    /// The same field that [`Iterator::next`] would give.
    pub field: Field<S, H, D>,
    /// Octets occupied by this field line on the wire, including any
    /// padding of its integers. The section prefix is excluded.
    pub encoded_len: usize,
    /// The dynamic entry referenced by the whole field or just its name,
    /// resolved against the section's Base. Static references and fields
    /// with literal names have no dynamic index.
    pub absolute_index: Option<AbsoluteIndex>,
}

/// Failure while iterating over a section with a valid prefix.
#[derive(Debug, Snafu)]
pub enum ReadError {
    /// Invalid encoding or a literal exceeding its own decoded size limit.
    #[snafu(display("could not decode field line"))]
    Line {
        /// Error while reading the field representation.
        source: field_line::ReadError,
    },
    /// The resolved section would exceed the decoded section size limit.
    #[snafu(display("decoded field section exceeds its size limit"))]
    SectionTooLarge,
    /// A line refers to a dynamic table entry that the section cannot use.
    #[snafu(display("invalid dynamic table reference"))]
    Reference {
        /// Which rule the reference breaks.
        source: ReferenceError,
    },
}

/// Work out what the prefix of a field section, `prefix`, stands for against
/// `table`, then, unless the section is blocked, decode one field per
/// iteration of the lines that follow it in `src`. A literal's decoded size
/// is bounded by `max_literal_len`; `max_section_size` includes the resolved
/// names, values and 32 bytes per field (RFC 9114 §4.2.2). When the two
/// bounds tie, a literal overrun is reported as a literal error. Accept the
/// section only after successful exhaustion: dropping the iterator skips
/// validation of the unread suffix.
///
/// The Required Insert Count comes from the Encoded Insert Count and the
/// table's maximum capacity and insertions (RFC 9204 §4.5.1.1). If it is
/// more than the table's insertions, the result is
/// [`SectionStatus::Blocked`] and no line has been read; call this again,
/// with the same prefix and the lines from their start, when the table has
/// the insertions. The numbers of the second reading come from the table at
/// that time, and the section is read, and acknowledged, by what the second
/// reading gives. An encoder that stays within its promises gives the same
/// Required Insert Count both times.
///
/// Raw literals are split from `src`, Huffman literals decoded into `H`. A
/// [`Field`] holds each literal both in its line and as its name or value,
/// so the iterator clones them: cheaply for `Bytes` or a slice, by copying
/// for a `Vec<u8>` or `BytesMut`. The bytes of a dynamic entry are cloned from
/// the table.
pub fn read_section<'t, S: Buf + SplitTo, H, T: DynamicTable>(
    prefix: SectionPrefix,
    src: S,
    table: &'t T,
    max_literal_len: usize,
    max_section_size: usize,
) -> Result<SectionStatus<'t, S, H, T>, PrefixError> {
    let resolved = prefix::resolve(prefix, table)?;
    if resolved.required_insert_count > table.total_inserts() {
        return Ok(SectionStatus::Blocked {
            required_insert_count: resolved.required_insert_count,
        });
    }
    Ok(SectionStatus::Ready(Section {
        prefix: resolved.prefix,
        required_insert_count: resolved.required_insert_count,
        base: resolved.base,
        fields: Fields {
            src: Some(src),
            budget: Budget::new(max_literal_len, max_section_size),
            references: References {
                table,
                required_insert_count: resolved.required_insert_count,
                base: resolved.base,
            },
            huffman: PhantomData,
        },
    }))
}

/// A field section whose prefix is read, as [`read_section`] gives it: the
/// table has every entry that the section requires, or does not yet.
pub enum SectionStatus<'t, S, H, T: DynamicTable> {
    /// The table has received the entries that the section requires.
    Ready(Section<'t, S, H, T>),
    /// The table has not received them (RFC 9204 §2.1.2, §2.2.1). No line
    /// of the section has been read.
    Blocked {
        /// The Required Insert Count of the section, which the table's
        /// insertions must reach.
        required_insert_count: InsertCount,
    },
}

/// A field section being read: its prefix, read whole, and its fields, read
/// one per iteration ([`read_section`]).
pub struct Section<'t, S, H, T: DynamicTable> {
    /// The section's prefix as it is on the wire.
    pub prefix: SectionPrefix,
    /// The Required Insert Count that the prefix stands for: one more than
    /// the largest absolute index of the dynamic entries that the section
    /// refers to, or zero if it refers to none (RFC 9204 §2.1.2, §4.5.1.1).
    /// A decoder acknowledges the section if it is not zero.
    pub required_insert_count: InsertCount,
    /// The Base that the prefix stands for, from which relative and post-Base
    /// indices count (RFC 9204 §4.5.1.2).
    pub base: InsertCount,
    /// The fields after the prefix.
    pub fields: Fields<'t, S, H, T>,
}

/// An ordered sequence of decoded fields. [`Iterator::next`] and
/// [`Fields::next_with_source`] advance the same sequence and share its
/// decoded size limit. The first error ends iteration through either method.
pub struct Fields<'t, S, H, T: DynamicTable> {
    src: Option<S>,
    budget: Budget,
    references: References<'t, T>,
    huffman: PhantomData<fn() -> H>,
}

type SourcedField<S, H, D> = Result<FieldWithSource<S, H, D>, ReadError>;

impl<S, H, T> Fields<'_, S, H, T>
where
    S: Buf + SplitTo + Clone,
    H: Default + Extend<u8> + Clone,
    T: DynamicTable,
{
    /// Reads the next field, keeping its actual encoded length and the
    /// absolute index of any dynamic entry it references. Counting the
    /// octets consumed includes the encoded form of Huffman literals.
    ///
    /// # Errors
    ///
    /// The same [`ReadError`] as [`Iterator::next`]. After an error or the
    /// end of the section, both methods return `None`.
    pub fn next_with_source(&mut self) -> Option<SourcedField<S, H, T::Bytes>> {
        self.next_read(|src, budget, references| {
            let before = src.remaining();
            let mut absolute_index = None;
            let field = read_one(src, budget, references, |index| {
                absolute_index = Some(index)
            })?;
            Ok(FieldWithSource {
                field,
                encoded_len: before - src.remaining(),
                absolute_index,
            })
        })
    }

    fn next_read<R>(
        &mut self,
        read: impl FnOnce(&mut S, &mut Budget, &References<'_, T>) -> Result<R, ReadError>,
    ) -> Option<Result<R, ReadError>> {
        let src = self.src.as_mut()?;
        if !src.has_remaining() {
            self.src = None;
            return None;
        }
        let field = read(src, &mut self.budget, &self.references);
        if field.is_err() {
            self.src = None;
        }
        Some(field)
    }
}

impl<S, H, T> Iterator for Fields<'_, S, H, T>
where
    S: Buf + SplitTo + Clone,
    H: Default + Extend<u8> + Clone,
    T: DynamicTable,
{
    type Item = Result<Field<S, H, T::Bytes>, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_read(|src, budget, references| read_one(src, budget, references, |_| {}))
    }
}

impl<S, H, T> FusedIterator for Fields<'_, S, H, T>
where
    S: Buf + SplitTo + Clone,
    H: Default + Extend<u8> + Clone,
    T: DynamicTable,
{
}

/// The name and the value of a table entry, with their lengths.
struct Entry<S, H, D> {
    name: FieldBytes<S, H, D>,
    name_len: usize,
    value: FieldBytes<S, H, D>,
    value_len: usize,
}

/// The entry of the static or the dynamic table that `index` refers to.
fn lookup<S, H, T: DynamicTable>(
    references: &References<'_, T>,
    index: TableIndex,
    on_dynamic: impl FnOnce(AbsoluteIndex),
) -> Result<Entry<S, H, T::Bytes>, ReferenceError> {
    let ReferencedEntry { index, entry } = match index {
        TableIndex::Static { index } => {
            let crate::static_table::StaticEntry { name, value } = index.value().entry();
            return Ok(Entry {
                name: FieldBytes::Static(name),
                name_len: name.len(),
                value: FieldBytes::Static(value),
                value_len: value.len(),
            });
        }
        TableIndex::Relative { index } => references.relative(index.value())?,
        TableIndex::PostBase { index } => references.post_base(index.value())?,
    };
    on_dynamic(index);
    Ok(Entry {
        name_len: entry.name.as_ref().len(),
        value_len: entry.value.as_ref().len(),
        name: FieldBytes::Dynamic(entry.name),
        value: FieldBytes::Dynamic(entry.value),
    })
}

fn read_one<S, H, T>(
    src: &mut S,
    budget: &mut Budget,
    references: &References<'_, T>,
    on_dynamic: impl FnOnce(AbsoluteIndex),
) -> Result<Field<S, H, T::Bytes>, ReadError>
where
    S: Buf + SplitTo + Clone,
    H: Default + Extend<u8> + Clone,
    T: DynamicTable,
{
    budget.start_line()?;
    let head = field_line::read_head(src).context(LineSnafu)?;
    match head {
        Head::Indexed(index) => {
            let entry = lookup(references, index, on_dynamic).context(ReferenceSnafu)?;
            budget.charge(entry.name_len)?;
            budget.charge(entry.value_len)?;
            Ok(Field {
                line: FieldLine::Indexed { index },
                name: entry.name,
                value: entry.value,
            })
        }
        Head::NameReference { name, never_index } => {
            let entry = lookup(references, name, on_dynamic).context(ReferenceSnafu)?;
            budget.charge(entry.name_len)?;
            let value = budget.literal(|limit| field_line::read_value(src, limit))?;
            Ok(Field {
                name: entry.name,
                value: FieldBytes::from(&value),
                line: FieldLine::LiteralWithNameReference {
                    never_index,
                    name,
                    value,
                },
            })
        }
        Head::LiteralName { first, never_index } => {
            let name = budget.literal(|limit| field_line::read_name(first, src, limit))?;
            let value = budget.literal(|limit| field_line::read_value(src, limit))?;
            Ok(Field {
                name: FieldBytes::from(&name),
                value: FieldBytes::from(&value),
                line: FieldLine::LiteralWithLiteralName {
                    never_index,
                    name,
                    value,
                },
            })
        }
    }
}
