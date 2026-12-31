//! The dynamic table of this endpoint's decoder, which the peer's encoder
//! fills through its instructions ([RFC 9204 §3.2], [RFC 9204 §4.3]).
//!
//! The entries are owned by the table and counted by it, by the size
//! [RFC 9204 §3.2.1] gives them. Their names and values are [`Bytes`] the
//! table allocated for them, apart from the buffers the instructions were
//! read in, so that a field read from a section shares an entry's storage by
//! reference count and keeps it after the entry is evicted.
//!
//! [RFC 9204 §3.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2
//! [RFC 9204 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.1
//! [RFC 9204 §4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3
use alloc::{collections::VecDeque, vec::Vec};

use bytes::{Buf, Bytes};
use hatate_qpack::{
    encoder_instruction::{EncoderInstruction, NameReference},
    section::{AbsoluteIndex, DynamicEntry, DynamicTable, InsertCount},
    string_literal::{LiteralBytes, StringLiteral},
};
use sakuya_var_int::VarInt;
use snafu::Snafu;

use crate::origins::{DecoderOrigins, Insertion, Mode, ReferencedEntry, Span};

#[cfg(test)]
mod origins;

/// The size of an entry that is not its name and value ([RFC 9204 §3.2.1]).
///
/// [RFC 9204 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.1
const ENTRY_OVERHEAD: u64 = 32;

/// The octets of a literal an instruction carries, copied from the chunks
/// it was read in: owned by the one who keeps them, whatever the stream's
/// chunks are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EntryBytes(Vec<u8>);

impl<C: Buf> Extend<C> for EntryBytes {
    fn extend<I: IntoIterator<Item = C>>(&mut self, chunks: I) {
        for mut chunk in chunks {
            while chunk.has_remaining() {
                let count = chunk.chunk().len();
                self.0.extend_from_slice(chunk.chunk());
                chunk.advance(count);
            }
        }
    }
}

impl AsRef<[u8]> for EntryBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// An entry of the dynamic table, in storage of its own.
#[derive(Debug)]
pub(crate) struct TableEntry<E = ()> {
    origin: E,
    name: Bytes,
    value: Bytes,
}

#[cfg(test)]
impl TableEntry {
    pub(super) const fn new(name: Bytes, value: Bytes) -> Self {
        Self {
            name,
            value,
            origin: (),
        }
    }
}

impl<E> TableEntry<E> {
    /// The size of the entry for the capacity of the table.
    pub(crate) fn size(&self) -> u64 {
        (self.name.len() + self.value.len()) as u64 + ENTRY_OVERHEAD
    }
}

/// An instruction of the peer's encoder cannot be applied to the dynamic
/// table this endpoint's decoder keeps ([RFC 9204 §3.2], [RFC 9204 §4.3]).
///
/// [RFC 9204 §3.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2
/// [RFC 9204 §4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum EncoderInstructionError {
    /// The capacity is above the maximum this endpoint allows
    /// (SETTINGS_QPACK_MAX_TABLE_CAPACITY).
    #[snafu(display("the capacity {capacity} is above the maximum {maximum}"))]
    CapacityAboveMaximum {
        /// The capacity the instruction sets.
        capacity: u64,
        /// The maximum.
        maximum: u64,
    },
    /// The new entry is larger than the capacity of the table.
    #[snafu(display("an entry of size {size} does not fit a capacity of {capacity}"))]
    EntryAboveCapacity {
        /// The size of the entry.
        size: u64,
        /// The capacity of the table.
        capacity: u64,
    },
    /// The instruction refers to an entry the table does not have.
    #[snafu(display("the instruction refers to an entry the table does not have"))]
    MissingEntry,
}

/// The dynamic table of this endpoint's decoder, which the peer's encoder
/// fills through its instructions.
#[derive(Debug)]
pub(crate) struct DecoderTable<E = ()> {
    maximum_capacity: VarInt,
    capacity: u64,
    size: u64,
    /// The entries not evicted, the oldest first: the first of them has the
    /// absolute index `inserted - entries.len()`.
    entries: VecDeque<TableEntry<E>>,
    inserted: u64,
}

/// The bytes an insertion takes from an existing entry. Only the dynamic
/// variants have a prior origin to lend to the decoder.
enum Source<'a, E> {
    Literals,
    StaticName(&'static [u8]),
    DynamicName(AbsoluteIndex, &'a TableEntry<E>),
    Duplicate(AbsoluteIndex, &'a TableEntry<E>),
}

impl<E> Source<'_, E> {
    fn referenced_size(&self) -> u64 {
        match self {
            Self::Literals => 0,
            Self::StaticName(name) => name.len() as u64,
            Self::DynamicName(_, entry) => entry.name.len() as u64,
            Self::Duplicate(_, entry) => (entry.name.len() + entry.value.len()) as u64,
        }
    }

    fn reference(&self) -> Option<ReferencedEntry<'_, E>> {
        match self {
            Self::Literals | Self::StaticName(_) => None,
            Self::DynamicName(index, entry) | Self::Duplicate(index, entry) => {
                Some(ReferencedEntry {
                    index: *index,
                    entry: &entry.origin,
                })
            }
        }
    }
}

#[cfg(test)]
impl DecoderTable {
    pub(crate) const fn new(maximum_capacity: VarInt) -> Self {
        Self::empty(maximum_capacity)
    }

    pub(crate) fn apply<M>(
        &mut self,
        instruction: EncoderInstruction<EntryBytes, Vec<u8>, M>,
    ) -> Result<(), EncoderInstructionError> {
        self.apply_with_origins(&mut (), None, instruction)
    }

    pub(super) fn insert(&mut self, entry: TableEntry) -> Result<(), EncoderInstructionError> {
        let size = entry.size();
        self.check_size(size)?;
        self.insert_checked(entry, size);
        Ok(())
    }
}

impl<E> DecoderTable<E> {
    /// A table whose capacity is 0 and may not be set above
    /// `maximum_capacity`, which is what SETTINGS_QPACK_MAX_TABLE_CAPACITY
    /// told the peer.
    pub(crate) const fn empty(maximum_capacity: VarInt) -> Self {
        Self {
            maximum_capacity,
            capacity: 0,
            size: 0,
            entries: VecDeque::new(),
            inserted: 0,
        }
    }

    /// The largest capacity the peer's encoder may set: what this endpoint's
    /// SETTINGS_QPACK_MAX_TABLE_CAPACITY says.
    pub(crate) const fn maximum_capacity(&self) -> VarInt {
        self.maximum_capacity
    }

    /// Sets the capacity, evicting the oldest entries that no longer fit
    /// ([RFC 9204 §3.2.2]).
    ///
    /// # Errors
    ///
    /// [`EncoderInstructionError::CapacityAboveMaximum`], for a capacity above
    /// the maximum ([RFC 9204 §4.3.1]).
    ///
    /// [RFC 9204 §3.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.2
    /// [RFC 9204 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3.1
    pub(crate) fn set_capacity(&mut self, capacity: u64) -> Result<(), EncoderInstructionError> {
        if capacity > self.maximum_capacity.get() {
            return Err(EncoderInstructionError::CapacityAboveMaximum {
                capacity,
                maximum: self.maximum_capacity.get(),
            });
        }
        self.capacity = capacity;
        self.evict_to(capacity);
        Ok(())
    }

    fn check_size(&self, size: u64) -> Result<(), EncoderInstructionError> {
        if size > self.capacity {
            return Err(EncoderInstructionError::EntryAboveCapacity {
                size,
                capacity: self.capacity,
            });
        }
        Ok(())
    }

    /// Evict only once the new entry is complete: the oldest entry can
    /// itself be the source of the insertion ([RFC 9204 §3.2.2]).
    ///
    /// [RFC 9204 §3.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.2
    fn insert_checked(&mut self, entry: TableEntry<E>, size: u64) {
        debug_assert_eq!(size, entry.size());
        self.evict_to(self.capacity - size);
        self.size += size;
        self.entries.push_back(entry);
        self.inserted += 1;
    }

    fn evict_to(&mut self, limit: u64) {
        while self.size > limit {
            let Some(entry) = self.entries.pop_front() else {
                break;
            };
            self.size -= entry.size();
        }
    }

    /// The entry at a relative index of an encoder instruction: 0 is the
    /// newest ([RFC 9204 §3.2.5]).
    ///
    /// [RFC 9204 §3.2.5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.5
    fn relative(&self, index: u64) -> Option<(AbsoluteIndex, &TableEntry<E>)> {
        let absolute = AbsoluteIndex::new(self.inserted.checked_sub(index)?.checked_sub(1)?);
        Some((absolute, self.absolute(absolute)?))
    }

    fn absolute(&self, index: AbsoluteIndex) -> Option<&TableEntry<E>> {
        let oldest = self.inserted - self.entries.len() as u64;
        let offset = usize::try_from(index.get().checked_sub(oldest)?).ok()?;
        self.entries.get(offset)
    }

    /// The origin of an entry that is still in the decoder's table.
    pub(crate) fn origin(&self, index: AbsoluteIndex) -> Option<&E> {
        self.absolute(index).map(|entry| &entry.origin)
    }

    /// Resolve the instruction and check its size before the recorder sees
    /// it. A change of capacity never creates an entry.
    pub(super) fn apply_with_origins<M, D: DecoderOrigins<M, Entry = E>>(
        &mut self,
        origins: &mut D,
        span: Option<Span>,
        instruction: EncoderInstruction<EntryBytes, Vec<u8>, M>,
    ) -> Result<(), EncoderInstructionError> {
        use EncoderInstruction::{
            Duplicate, InsertWithLiteralName, InsertWithNameReference, SetDynamicTableCapacity,
        };
        let source = match &instruction {
            SetDynamicTableCapacity(set) => {
                return self.set_capacity(set.capacity.value.value().get());
            }
            InsertWithLiteralName(_) => Source::Literals,
            InsertWithNameReference(insert) => match &insert.name {
                NameReference::Static { index } => {
                    Source::StaticName(index.value.value().entry().name)
                }
                NameReference::Relative { index } => {
                    let (index, entry) = self
                        .relative(index.value.value().get())
                        .ok_or(EncoderInstructionError::MissingEntry)?;
                    Source::DynamicName(index, entry)
                }
            },
            Duplicate(duplicate) => {
                let (index, entry) = self
                    .relative(duplicate.index.value.value().get())
                    .ok_or(EncoderInstructionError::MissingEntry)?;
                Source::Duplicate(index, entry)
            }
        };
        let size = ENTRY_OVERHEAD + instruction.decoded_len() + source.referenced_size();
        self.check_size(size)?;
        let origin = <D::Capture as Mode<E, D::Line>>::insertion(|| {
            // invariant: both modes that invoke this closure use an
            // EncoderCursor, which supplies a span for every instruction.
            let span = span.expect("recording insertions tracks the encoder stream");
            origins.insert(Insertion {
                stream: span.stream,
                range: span.range,
                index: AbsoluteIndex::new(self.inserted),
                instruction: &instruction,
                reference: source.reference(),
            })
        });
        // Move the literal storage out of the instruction and share only
        // those bytes the instruction takes from the referenced entry.
        let (name, value) = match (source, instruction) {
            (Source::Literals, InsertWithLiteralName(insert)) => (
                literal_bytes(insert.name.value),
                literal_bytes(insert.value.value),
            ),
            (Source::StaticName(name), InsertWithNameReference(insert)) => {
                (Bytes::from_static(name), literal_bytes(insert.value.value))
            }
            (Source::DynamicName(_, entry), InsertWithNameReference(insert)) => {
                (entry.name.clone(), literal_bytes(insert.value.value))
            }
            (Source::Duplicate(_, entry), Duplicate(_)) => {
                (entry.name.clone(), entry.value.clone())
            }
            // invariant: the match above chose the source from this same
            // instruction and returned early for a change of capacity.
            _ => unreachable!("the source was resolved from this instruction"),
        };
        self.insert_checked(
            TableEntry {
                name,
                value,
                origin,
            },
            size,
        );
        Ok(())
    }
}

/// The octets of a literal of an instruction, which the literal owned, as the
/// storage of an entry.
fn literal_bytes(literal: StringLiteral<EntryBytes, Vec<u8>>) -> Bytes {
    match literal.into_bytes() {
        LiteralBytes::Raw(EntryBytes(octets)) | LiteralBytes::Huffman(octets) => {
            Bytes::from(octets)
        }
    }
}

impl<E> DynamicTable for DecoderTable<E> {
    type Bytes = Bytes;

    fn max_capacity(&self) -> VarInt {
        self.maximum_capacity
    }

    fn total_inserts(&self) -> InsertCount {
        InsertCount::new(self.inserted)
    }

    fn entry(&self, absolute_index: AbsoluteIndex) -> Option<DynamicEntry<Bytes>> {
        let entry = self.absolute(absolute_index)?;
        Some(DynamicEntry {
            name: entry.name.clone(),
            value: entry.value.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, value: &str) -> TableEntry {
        TableEntry::new(
            Bytes::copy_from_slice(name.as_bytes()),
            Bytes::copy_from_slice(value.as_bytes()),
        )
    }

    fn name_at(table: &DecoderTable, absolute_index: u64) -> Option<Bytes> {
        table
            .entry(AbsoluteIndex::new(absolute_index))
            .map(|entry| entry.name)
    }

    #[test]
    fn an_entry_is_counted_by_its_name_value_and_32() {
        assert_eq!(entry("ab", "cde").size(), 37);
    }

    #[test]
    fn a_table_of_no_capacity_takes_no_entry() {
        let mut table = DecoderTable::new(VarInt::ZERO);
        assert_eq!(
            table.insert(entry("", "")),
            Err(EncoderInstructionError::EntryAboveCapacity {
                size: 32,
                capacity: 0
            })
        );
        assert_eq!(
            table.set_capacity(1),
            Err(EncoderInstructionError::CapacityAboveMaximum {
                capacity: 1,
                maximum: 0
            })
        );
        assert_eq!(table.set_capacity(0), Ok(()));
        assert_eq!(table.total_inserts(), InsertCount::ZERO);
        assert_eq!(table.max_capacity(), VarInt::ZERO);
    }

    #[test]
    fn the_oldest_entries_are_evicted_to_make_room() {
        let mut table = DecoderTable::new(VarInt::from_u32(100));
        table.set_capacity(80).unwrap();
        table.insert(entry("a", "b")).unwrap();
        table.insert(entry("c", "d")).unwrap();
        assert_eq!(name_at(&table, 0).as_deref(), Some(&b"a"[..]));
        assert_eq!(name_at(&table, 1).as_deref(), Some(&b"c"[..]));
        // Three entries of 34 do not fit 80: the first goes.
        table.insert(entry("e", "f")).unwrap();
        assert_eq!(name_at(&table, 0), None, "evicted");
        assert_eq!(name_at(&table, 1).as_deref(), Some(&b"c"[..]));
        assert_eq!(name_at(&table, 2).as_deref(), Some(&b"e"[..]));
        assert_eq!(name_at(&table, 3), None, "not received");
        assert_eq!(table.total_inserts(), InsertCount::new(3));
        // Lowering the capacity evicts down to it.
        table.set_capacity(34).unwrap();
        assert_eq!(name_at(&table, 1), None);
        assert_eq!(name_at(&table, 2).as_deref(), Some(&b"e"[..]));
        assert_eq!(
            table.total_inserts(),
            InsertCount::new(3),
            "evicting does not undo insertions"
        );
    }

    #[test]
    fn an_entry_larger_than_the_capacity_is_refused() {
        let mut table = DecoderTable::new(VarInt::from_u32(100));
        table.set_capacity(40).unwrap();
        assert_eq!(
            table.insert(entry("abcdef", "ghi")),
            Err(EncoderInstructionError::EntryAboveCapacity {
                size: 41,
                capacity: 40
            })
        );
    }

    #[test]
    fn a_field_keeps_the_storage_of_an_entry_that_was_evicted() {
        let mut table = DecoderTable::new(VarInt::from_u32(100));
        table.set_capacity(40).unwrap();
        table.insert(entry("a", "b")).unwrap();
        let held = table.entry(AbsoluteIndex::ZERO).unwrap();
        table.insert(entry("c", "d")).unwrap();
        assert!(table.entry(AbsoluteIndex::ZERO).is_none());
        assert_eq!(held.name.as_ref(), b"a");
        assert_eq!(held.value.as_ref(), b"b");
    }

    #[test]
    fn a_relative_index_counts_from_the_newest_entry() {
        let mut table = DecoderTable::new(VarInt::from_u32(200));
        table.set_capacity(200).unwrap();
        for name in ["a", "b", "c"] {
            table.insert(entry(name, "")).unwrap();
        }
        assert_eq!(table.relative(0).unwrap().1.name.as_ref(), b"c");
        assert_eq!(table.relative(2).unwrap().1.name.as_ref(), b"a");
        assert!(table.relative(3).is_none());
    }
}
