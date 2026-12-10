//! What this endpoint's encoder keeps of its dynamic table, which the
//! instructions of the peer's decoder refer to ([RFC 9204 §4.4]) and which
//! generates instructions for this endpoint's encoder stream ([RFC 9204 §4.3]).
//!
//! [RFC 9204 §4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3
//! [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
#[cfg(test)]
mod tests;

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use bytes::{Buf, Bytes};
use hatate_qpack::{
    decoder_instruction::DecoderInstruction,
    encoder_instruction::{
        EncoderInstruction, EncoderStreamLimits, InsertWithLiteralName, InsertWithNameReference,
        NameReference,
    },
    integer::{PrefixedField, PrefixedInt},
    section::{AbsoluteIndex, InsertCount},
    static_table,
    string_literal::StringLiteral,
};
use nitori_codec::{KnownLen, Widen};
use nitori_io::Value;
use sakuya_var_int::VarInt;
use snafu::Snafu;

use super::encoder_instructions::WriteEncoderInstructionHostExt as _;
use crate::{
    policy::{DynamicTablePolicy, InsertCandidate},
    quic::StreamId,
};

/// Dynamic table entry overhead in octets ([RFC 9204 §3.2.1]).
///
/// [RFC 9204 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.1
const ENTRY_OVERHEAD: u64 = 32;

/// Minimum dynamic table capacity capable of holding any entry (empty name and
/// empty value still takes 32 octets, [RFC 9204 §3.2.1]).
///
/// [RFC 9204 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.1
const MIN_USEFUL_CAPACITY: u64 = ENTRY_OVERHEAD;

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

/// An entry stored in this endpoint's encoder dynamic table.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EncoderEntry {
    absolute_index: AbsoluteIndex,
    name: Bytes,
    value: Bytes,
    size: u64,
    ref_count: usize,
}

/// Opaque monotonic token identifying an unacknowledged [`OutstandingSection`]
/// so a failed or cancelled write only rolls back the section it registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SectionToken(u64);

/// An unacknowledged field section sent on a stream that references dynamic
/// table entries ([RFC 9204 §2.1.1], [RFC 9204 §4.4.1]).
///
/// [RFC 9204 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.1
/// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
#[derive(Clone, Debug, PartialEq, Eq)]
struct OutstandingSection {
    token: SectionToken,
    required_insert_count: InsertCount,
    referenced: Vec<AbsoluteIndex>,
}

/// The state of this endpoint's encoder dynamic table, outstanding section
/// ledger, and insertion policy.
#[derive(Debug)]
pub(crate) struct EncoderTable<P> {
    configured_max_capacity: VarInt,
    peer_max_capacity: Option<VarInt>,
    capacity: VarInt,
    size: u64,
    entries: VecDeque<EncoderEntry>,
    inserted: InsertCount,
    known_received: InsertCount,
    next_section_token: u64,
    outstanding: BTreeMap<StreamId, VecDeque<OutstandingSection>>,
    policy: P,
}

impl<P> EncoderTable<P> {
    /// Creates an empty encoder table bounded by `configured_max_capacity` and
    /// governed by `policy`.
    pub(crate) const fn new(configured_max_capacity: VarInt, policy: P) -> Self {
        Self {
            configured_max_capacity,
            peer_max_capacity: None,
            capacity: VarInt::ZERO,
            size: 0,
            entries: VecDeque::new(),
            inserted: InsertCount::ZERO,
            known_received: InsertCount::ZERO,
            next_section_token: 0,
            outstanding: BTreeMap::new(),
            policy,
        }
    }

    /// Total number of entries inserted by this encoder.
    #[cfg(test)]
    pub(crate) const fn inserted(&self) -> InsertCount {
        self.inserted
    }

    /// The Known Received Count ([RFC 9204 §2.1.4]).
    ///
    /// [RFC 9204 §2.1.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.4
    #[cfg(test)]
    pub(crate) const fn known_received(&self) -> InsertCount {
        self.known_received
    }

    /// Active dynamic table capacity negotiated with the peer.
    #[cfg(test)]
    pub(crate) const fn capacity(&self) -> VarInt {
        self.capacity
    }

    /// Peer's `SETTINGS_QPACK_MAX_TABLE_CAPACITY`, once received.
    pub(crate) const fn peer_max_capacity(&self) -> Option<VarInt> {
        self.peer_max_capacity
    }

    /// Occupied bytes currently in the dynamic table.
    #[cfg_attr(not(test), expect(dead_code, reason = "read by tests and diagnostics"))]
    pub(crate) const fn size(&self) -> u64 {
        self.size
    }

    /// Applies the peer's `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.
    ///
    /// Returns `Some(target)` when the negotiated capacity is at least 32
    /// octets and a `SetDynamicTableCapacity` instruction should be sent;
    /// otherwise keeps capacity at zero and returns `None`.
    pub(crate) fn apply_peer_settings(
        &mut self,
        peer_max_table_capacity: VarInt,
    ) -> Option<VarInt> {
        debug_assert!(self.peer_max_capacity.is_none());
        self.peer_max_capacity = Some(peer_max_table_capacity);
        let target = peer_max_table_capacity.min(self.configured_max_capacity);
        if target.get() >= MIN_USEFUL_CAPACITY {
            self.capacity = target;
            Some(target)
        } else {
            self.capacity = VarInt::ZERO;
            None
        }
    }

    /// Applies an instruction the peer's decoder sent ([RFC 9204 §4.4]).
    ///
    /// # Errors
    ///
    /// [`DecoderInstructionError`] when the instruction refers to more than
    /// was sent or acknowledges a stream with no outstanding section.
    ///
    /// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
    pub(crate) fn apply<M>(
        &mut self,
        instruction: &DecoderInstruction<M>,
    ) -> Result<(), DecoderInstructionError> {
        match instruction {
            DecoderInstruction::SectionAcknowledgment(ack) => {
                let stream = StreamId::new(ack.stream_id.value.value().get());
                let Some(sections) = self.outstanding.get_mut(&stream) else {
                    return Err(DecoderInstructionError::NothingToAcknowledge);
                };
                let Some(section) = sections.pop_front() else {
                    return Err(DecoderInstructionError::NothingToAcknowledge);
                };
                if sections.is_empty() {
                    self.outstanding.remove(&stream);
                }
                for abs_idx in section.referenced {
                    self.release_entry(abs_idx);
                }
                self.known_received = self.known_received.max(section.required_insert_count);
                Ok(())
            }
            DecoderInstruction::StreamCancellation(cancel) => {
                let stream = StreamId::new(cancel.stream_id.value.value().get());
                if let Some(sections) = self.outstanding.remove(&stream) {
                    for section in sections {
                        for abs_idx in section.referenced {
                            self.release_entry(abs_idx);
                        }
                    }
                }
                Ok(())
            }
            DecoderInstruction::InsertCountIncrement(increment) => {
                let increment = increment.increment.value.value().get().get();
                match self.known_received.checked_add(increment) {
                    Some(known) if known <= self.inserted => {
                        self.known_received = known;
                        Ok(())
                    }
                    _ => Err(DecoderInstructionError::IncrementBeyondInserted {
                        inserted: self.inserted.get(),
                    }),
                }
            }
        }
    }

    /// Searches acknowledged entries (`abs_idx < known_received`) from newest
    /// to oldest for an exact `(name, value)` match.
    pub(crate) fn find_known_exact(&self, name: &[u8], value: &[u8]) -> Option<AbsoluteIndex> {
        self.entries
            .iter()
            .rev()
            .find(|entry| {
                entry.absolute_index.is_before(self.known_received)
                    && entry.name.as_ref() == name
                    && entry.value.as_ref() == value
            })
            .map(|entry| entry.absolute_index)
    }

    /// Searches acknowledged entries (`abs_idx < known_received`) from newest
    /// to oldest for a matching `name`.
    pub(crate) fn find_known_name(&self, name: &[u8]) -> Option<AbsoluteIndex> {
        self.entries
            .iter()
            .rev()
            .find(|entry| {
                entry.absolute_index.is_before(self.known_received) && entry.name.as_ref() == name
            })
            .map(|entry| entry.absolute_index)
    }

    /// Returns whether any entry currently in the dynamic table (including the
    /// unacknowledged range) matches `(name, value)`.
    pub(crate) fn has_exact(&self, name: &[u8], value: &[u8]) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.name.as_ref() == name && entry.value.as_ref() == value)
    }

    /// Searches all live entries (including unacknowledged ones) from newest to
    /// oldest for a matching `name`.
    pub(crate) fn find_any_name(&self, name: &[u8]) -> Option<AbsoluteIndex> {
        self.entries
            .iter()
            .rev()
            .find(|entry| entry.name.as_ref() == name)
            .map(|entry| entry.absolute_index)
    }

    /// Increments the reference count of `index` while encoding a field
    /// section, preventing subsequent insertions in the same section from
    /// evicting it before the section is finalized.
    pub(crate) fn retain_entry(&mut self, index: AbsoluteIndex) {
        let Some(entry) = self.entry_mut(index) else {
            debug_assert!(false, "retained entry {index} missing from encoder table");
            return;
        };
        entry.ref_count += 1;
    }

    /// Decrements the reference count of `index`.
    pub(crate) fn release_entry(&mut self, index: AbsoluteIndex) {
        let Some(entry) = self.entry_mut(index) else {
            debug_assert!(false, "referenced entry {index} missing from encoder table");
            return;
        };
        debug_assert!(
            entry.ref_count > 0,
            "referenced entry {index} had zero ref_count"
        );
        entry.ref_count = entry.ref_count.saturating_sub(1);
    }

    /// Records an unacknowledged field section on `stream` whose referenced
    /// entries have already been retained via [`retain_entry`](Self::retain_entry).
    ///
    /// Returns `Some(token)` when `required_insert_count` is nonzero so the
    /// caller can roll back the entry via
    /// [`rollback_outstanding`](Self::rollback_outstanding) if writing the
    /// section fails or is cancelled.
    pub(crate) fn record_outstanding(
        &mut self,
        stream: StreamId,
        required_insert_count: InsertCount,
        referenced: Vec<AbsoluteIndex>,
    ) -> Option<SectionToken> {
        if required_insert_count.is_zero() {
            debug_assert!(
                referenced.is_empty(),
                "zero Required Insert Count cannot reference dynamic entries"
            );
            return None;
        }
        let token = SectionToken(self.next_section_token);
        self.next_section_token += 1;
        self.outstanding
            .entry(stream)
            .or_default()
            .push_back(OutstandingSection {
                token,
                required_insert_count,
                referenced,
            });
        Some(token)
    }

    /// Rolls back the unacknowledged section identified by `token` on `stream`,
    /// releasing its retained dynamic table entries if it has not already been
    /// removed by a `StreamCancellation` instruction.
    pub(crate) fn rollback_outstanding(&mut self, stream: StreamId, token: SectionToken) {
        let Some(sections) = self.outstanding.get_mut(&stream) else {
            return;
        };
        if let Some(section) = sections.pop_back_if(|section| section.token == token) {
            if sections.is_empty() {
                self.outstanding.remove(&stream);
            }
            for abs_idx in section.referenced {
                self.release_entry(abs_idx);
            }
        }
    }

    fn entry_mut(&mut self, index: AbsoluteIndex) -> Option<&mut EncoderEntry> {
        let oldest = self.inserted.get() - self.entries.len() as u64;
        let offset = usize::try_from(index.get().checked_sub(oldest)?).ok()?;
        self.entries.get_mut(offset)
    }
}

impl<P: DynamicTablePolicy> EncoderTable<P> {
    /// Attempts to insert `(name, value)` into the dynamic table if
    /// `allow_insert` is `true`, space is available without evicting any
    /// referenced entry, the policy approves, and the resulting encoder
    /// instruction fits the peer's `EncoderStreamLimits`.
    ///
    /// Returns the encoded instruction octets on success; returns `None` and
    /// leaves the table completely unmodified otherwise.
    pub(crate) fn try_insert(
        &mut self,
        name: &[u8],
        value: &[u8],
        allow_insert: bool,
    ) -> Option<Vec<u8>> {
        if !allow_insert || self.capacity.get() < MIN_USEFUL_CAPACITY {
            return None;
        }
        let next_inserted = self.inserted.next()?;
        if self.has_exact(name, value) {
            return None;
        }
        let entry_size_u64 = (name.len() as u64)
            .checked_add(value.len() as u64)?
            .checked_add(ENTRY_OVERHEAD)?;
        let entry_size = VarInt::try_from(entry_size_u64).ok()?;
        if entry_size_u64 > self.capacity.get() {
            return None;
        }

        // Check FIFO eviction feasibility without mutating the table. An entry
        // with `ref_count > 0` blocks eviction of itself and all newer entries.
        let mut free = self.capacity.get() - self.size;
        let mut evict_count = 0usize;
        for entry in &self.entries {
            if free >= entry_size_u64 {
                break;
            }
            if entry.ref_count > 0 {
                return None;
            }
            free += entry.size;
            evict_count += 1;
        }
        if free < entry_size_u64 {
            return None;
        }

        let table_used = VarInt::try_from(self.size).ok()?;
        let candidate = InsertCandidate::new(name, value, entry_size, self.capacity, table_used);
        if !self.policy.should_insert(candidate) {
            return None;
        }

        let peer_max = self.peer_max_capacity?;
        let instruction = self.build_insert_instruction(name, value)?;
        let mut encoded = Vec::new();
        encoded
            .sync_write_encoder_instruction_unpin(
                instruction,
                EncoderStreamLimits::for_table_capacity(peer_max),
            )
            .ok()?;

        // Commit eviction and insertion only after encoding succeeded.
        for _ in 0..evict_count {
            let evicted = self
                .entries
                .pop_front()
                .expect("evict_count bounded by entries.len()");
            self.size -= evicted.size;
        }
        let absolute_index = AbsoluteIndex::new(self.inserted.get());
        self.entries.push_back(EncoderEntry {
            absolute_index,
            name: Bytes::copy_from_slice(name),
            value: Bytes::copy_from_slice(value),
            size: entry_size_u64,
            ref_count: 0,
        });
        self.size += entry_size_u64;
        self.inserted = next_inserted;
        Some(encoded)
    }

    fn build_insert_instruction<'a>(
        &self,
        name: &'a [u8],
        value: &'a [u8],
    ) -> Option<EncoderInstruction<&'a [u8], &'a [u8], ()>> {
        let encoded_value = plain(shortest_literal::<7, _>(value)?);
        if let Some(pos) = static_table::ENTRIES.iter().position(|(n, _)| *n == name) {
            let index = static_table::Index::try_from(pos as u64).ok()?;
            return Some(EncoderInstruction::InsertWithNameReference(
                InsertWithNameReference {
                    name: NameReference::Static {
                        index: plain(PrefixedField::shortest(index)),
                    },
                    value: encoded_value,
                },
            ));
        }
        if let Some(abs_idx) = self.find_any_name(name) {
            // RFC 9204 §3.2.2: the decoder resolves relative indices before
            // evicting entries for the new insertion, so counting from the
            // pre-eviction `inserted` is always valid even if `abs_idx` is
            // among the entries evicted by this insertion.
            let relative = self.inserted.get() - 1 - abs_idx.get();
            return Some(EncoderInstruction::InsertWithNameReference(
                InsertWithNameReference {
                    name: NameReference::Relative {
                        index: plain(PrefixedField::shortest(PrefixedInt::from(relative))),
                    },
                    value: encoded_value,
                },
            ));
        }
        Some(EncoderInstruction::InsertWithLiteralName(
            InsertWithLiteralName {
                name: plain(shortest_literal::<5, _>(name)?),
                value: encoded_value,
            },
        ))
    }
}

const fn plain<V>(value: V) -> Value<V, ()> {
    Value {
        value,
        metadata: (),
    }
}

/// Returns the shorter of raw vs Huffman string literal encoding for `octets`
/// at prefix width `N` (keeping raw on ties).
pub(super) fn shortest_literal<const N: u8, B>(octets: B) -> Option<StringLiteral<B, B>>
where
    B: Buf + KnownLen<Length: Widen<u128>> + Clone,
{
    let raw = StringLiteral::raw(octets.clone()).ok();
    let huffman = StringLiteral::huffman(octets).ok();
    match (raw, huffman) {
        (Some(raw), Some(huffman)) => {
            if huffman.wire_len::<N>() < raw.wire_len::<N>() {
                Some(huffman)
            } else {
                Some(raw)
            }
        }
        (Some(raw), None) => Some(raw),
        (None, Some(huffman)) => Some(huffman),
        (None, None) => None,
    }
}
