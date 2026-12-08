//! The state QPACK keeps for a connection, which a connection with a
//! dynamic table of capacity 0 keeps empty.
//!
//! Both directions have the shape of a connection with a dynamic table
//! ([RFC 9204 §3.2]), so that a capacity above 0 changes what the limits
//! admit and not the types: the entries are owned by the table and counted
//! by it, by the size [RFC 9204 §3.2.1] gives them.
//!
//! [RFC 9204 §3.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2
//! [RFC 9204 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.1
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};

use bytes::Buf;
use hatate_qpack::{
    decoder_instruction::DecoderInstruction,
    encoder_instruction::{EncoderInstruction, NameReference},
};
use nitori_driver::id::Numbered;
use sakuya_var_int::VarInt;
use snafu::Snafu;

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TableEntry {
    name: Box<[u8]>,
    value: Box<[u8]>,
}

impl TableEntry {
    fn new(name: &[u8], value: &[u8]) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    /// The name.
    pub(crate) fn name(&self) -> &[u8] {
        &self.name
    }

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
pub(crate) struct DecoderTable {
    maximum_capacity: VarInt,
    capacity: u64,
    size: u64,
    entries: VecDeque<TableEntry>,
    inserted: u64,
}

impl DecoderTable {
    /// A table whose capacity is 0 and may not be set above
    /// `maximum_capacity`, which is what SETTINGS_QPACK_MAX_TABLE_CAPACITY
    /// told the peer.
    pub(crate) const fn new(maximum_capacity: VarInt) -> Self {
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

    /// The entries, the oldest first.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the decoding of field sections, which comes later"
        )
    )]
    pub(crate) fn entries(&self) -> impl ExactSizeIterator<Item = &TableEntry> {
        self.entries.iter()
    }

    /// The number of entries ever inserted, which the Insert Count
    /// ([RFC 9204 §3.2.4]) counts.
    ///
    /// [RFC 9204 §3.2.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.4
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the decoding of field sections, which comes later"
        )
    )]
    pub(crate) const fn inserted(&self) -> u64 {
        self.inserted
    }

    /// The capacity the table has now.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the decoding of field sections, which comes later"
        )
    )]
    pub(crate) const fn capacity(&self) -> u64 {
        self.capacity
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

    /// Adds `entry`, evicting the oldest entries to make room
    /// ([RFC 9204 §3.2.2]).
    ///
    /// # Errors
    ///
    /// [`EncoderInstructionError::EntryAboveCapacity`].
    ///
    /// [RFC 9204 §3.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.2
    pub(crate) fn insert(&mut self, entry: TableEntry) -> Result<(), EncoderInstructionError> {
        let size = entry.size();
        if size > self.capacity {
            return Err(EncoderInstructionError::EntryAboveCapacity {
                size,
                capacity: self.capacity,
            });
        }
        self.evict_to(self.capacity - size);
        self.size += size;
        self.entries.push_back(entry);
        self.inserted += 1;
        Ok(())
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
    fn relative(&self, index: u64) -> Option<&TableEntry> {
        let index = usize::try_from(index).ok()?;
        self.entries.iter().rev().nth(index)
    }

    /// Applies an instruction the peer's encoder sent.
    ///
    /// # Errors
    ///
    /// [`EncoderInstructionError`] when the instruction does not fit.
    pub(crate) fn apply<H: AsRef<[u8]>, M>(
        &mut self,
        instruction: &EncoderInstruction<EntryBytes, H, M>,
    ) -> Result<(), EncoderInstructionError> {
        match instruction {
            EncoderInstruction::SetDynamicTableCapacity(set) => {
                self.set_capacity(set.capacity.value.value().get())
            }
            EncoderInstruction::InsertWithLiteralName(insertion) => self.insert(TableEntry::new(
                insertion.name.value.as_ref(),
                insertion.value.value.as_ref(),
            )),
            EncoderInstruction::InsertWithNameReference(insertion) => {
                let entry = match &insertion.name {
                    NameReference::Static { index } => TableEntry::new(
                        index.value.value().entry().0,
                        insertion.value.value.as_ref(),
                    ),
                    NameReference::Relative { index } => {
                        let name = self
                            .relative(index.value.value().get())
                            .ok_or(EncoderInstructionError::MissingEntry)?
                            .name();
                        TableEntry::new(name, insertion.value.value.as_ref())
                    }
                };
                self.insert(entry)
            }
            EncoderInstruction::Duplicate(duplicate) => {
                let entry = self
                    .relative(duplicate.index.value.value().get())
                    .ok_or(EncoderInstructionError::MissingEntry)?
                    .clone();
                self.insert(entry)
            }
        }
    }
}

/// An instruction of the peer's decoder cannot be applied to what this
/// endpoint's encoder has sent ([RFC 9204 §4.4]).
///
/// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum DecoderInstructionError {
    /// A Section Acknowledgment for a stream with no field section
    /// outstanding that refers to the dynamic table ([RFC 9204 §4.4.1]).
    ///
    /// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
    #[snafu(display(
        "a section acknowledgment for no outstanding section that refers to the table"
    ))]
    NothingToAcknowledge,
    /// An Insert Count Increment that raises the Known Received Count above
    /// the number of entries this endpoint inserted ([RFC 9204 §4.4.3]).
    ///
    /// [RFC 9204 §4.4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.3
    #[snafu(display("an insert count increment beyond the {inserted} entries inserted"))]
    IncrementBeyondInserted {
        /// How many entries were inserted.
        inserted: u64,
    },
}

/// The state of this endpoint's encoder that the peer's decoder instructions
/// refer to: how many entries it inserted, and how many of them the peer's
/// decoder has acknowledged to hold.
#[derive(Debug, Default)]
pub(crate) struct EncoderTable {
    inserted: u64,
    known_received: u64,
}

impl EncoderTable {
    /// A table to which this endpoint has inserted nothing.
    pub(crate) const fn new() -> Self {
        Self {
            inserted: 0,
            known_received: 0,
        }
    }

    /// The number of entries this endpoint inserted.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the decoding of field sections, which comes later"
        )
    )]
    pub(crate) const fn inserted(&self) -> u64 {
        self.inserted
    }

    /// The Known Received Count ([RFC 9204 §2.1.4]).
    ///
    /// [RFC 9204 §2.1.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.4
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the decoding of field sections, which comes later"
        )
    )]
    pub(crate) const fn known_received(&self) -> u64 {
        self.known_received
    }

    /// Applies an instruction the peer's decoder sent.
    ///
    /// A field section of this endpoint never refers to the table, so no
    /// section is outstanding for an acknowledgment to name; a stream
    /// cancellation needs none ([RFC 9204 §4.4.2]).
    ///
    /// # Errors
    ///
    /// [`DecoderInstructionError`] when the instruction refers to more than
    /// was sent.
    ///
    /// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
    pub(crate) fn apply<M>(
        &mut self,
        instruction: &DecoderInstruction<M>,
    ) -> Result<(), DecoderInstructionError> {
        match instruction {
            DecoderInstruction::SectionAcknowledgment(_) => {
                Err(DecoderInstructionError::NothingToAcknowledge)
            }
            DecoderInstruction::StreamCancellation(_) => Ok(()),
            DecoderInstruction::InsertCountIncrement(increment) => {
                let increment = increment.increment.value.value().get().get();
                match self.known_received.checked_add(increment) {
                    Some(known) if known <= self.inserted => {
                        self.known_received = known;
                        Ok(())
                    }
                    _ => Err(DecoderInstructionError::IncrementBeyondInserted {
                        inserted: self.inserted,
                    }),
                }
            }
        }
    }
}
/// The state QPACK keeps for a connection: the dynamic table of this
/// endpoint's decoder and what its encoder has sent.
#[derive(Debug, Numbered)]
pub(crate) struct QpackTables {
    /// The decoder's dynamic table.
    pub(crate) decoder: DecoderTable,
    /// The encoder's record of what it sent.
    pub(crate) encoder: EncoderTable,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, value: &str) -> TableEntry {
        TableEntry::new(name.as_bytes(), value.as_bytes())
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
        assert_eq!(table.inserted(), 0);
    }

    #[test]
    fn the_oldest_entries_are_evicted_to_make_room() {
        let mut table = DecoderTable::new(VarInt::from_u32(100));
        table.set_capacity(80).unwrap();
        table.insert(entry("a", "b")).unwrap();
        table.insert(entry("c", "d")).unwrap();
        assert_eq!(table.entries().len(), 2);
        // Three entries of 34 do not fit 80: the first goes.
        table.insert(entry("e", "f")).unwrap();
        let kept: alloc::vec::Vec<_> = table.entries().map(TableEntry::name).collect();
        assert_eq!(kept, [&b"c"[..], &b"e"[..]]);
        assert_eq!(table.inserted(), 3);
        // Lowering the capacity evicts down to it.
        table.set_capacity(34).unwrap();
        assert_eq!(table.entries().len(), 1);
        assert_eq!(table.capacity(), 34);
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
    fn the_encoder_has_inserted_nothing_to_be_known_received() {
        assert_eq!(EncoderTable::new().inserted(), 0);
        assert_eq!(EncoderTable::new().known_received(), 0);
    }
}
