//! What this endpoint's encoder keeps of its dynamic table, which the
//! instructions of the peer's decoder refer to ([RFC 9204 §4.4]) and which
//! generates instructions for this endpoint's encoder stream ([RFC 9204 §4.3]).
//!
//! [RFC 9204 §4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3
//! [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
mod entries;
mod references;
#[cfg(test)]
mod tests;

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use bytes::Buf;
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
use nitori_buffer::record_queue::Record;
use nitori_bytes::AsBuf;
use nitori_codec::Widen;
use nitori_io::{KnownLen, Value};
use sakuya_var_int::VarInt;
use snafu::Snafu;

pub use entries::EncoderEntryMeta;
pub(crate) use entries::EncoderStore;
use entries::{entry_eq, name_eq};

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

/// The most field sections that refer to the dynamic table and are not yet
/// acknowledged, over all the streams of a connection.
///
/// A section stays recorded until the peer's decoder acknowledges it or
/// cancels its stream ([RFC 9204 §4.4]), so without a bound a peer that does
/// neither makes the record grow with every section this endpoint writes.
/// With this many outstanding, the sections encoded next refer to no entry of
/// the dynamic table, neither a whole entry nor a name: they use the static
/// table and literals, and are not recorded. The connection stays open and
/// entries are still inserted, as far as the references already recorded
/// allow. References resume once an acknowledgment, a cancellation or a
/// section that was not sent brings the count below the bound.
///
/// The policy cannot raise or bypass the bound. The number is not
/// based on a measurement of performance.
///
/// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
const MAX_OUTSTANDING_SECTIONS: usize = 1024;

/// The most streams cancelled by the peer's decoder that the encoder
/// remembers ([RFC 9204 §4.4.2]).
///
/// A Stream Cancellation can arrive before this endpoint encodes a section on
/// the stream, as STOP_SENDING travels apart from it. The peer then sends no
/// acknowledgment and no further cancellation for the stream, so a record of
/// that section would never be released and would hold the entries it refers
/// to. The sections of a remembered stream therefore refer to no entry.
///
/// The memory can be bounded because forgetting a stream only risks one such
/// record that lasts as long as the connection, which
/// [`MAX_OUTSTANDING_SECTIONS`] bounds. A peer that fills the memory affects
/// its own connection only. When it is full, the stream recorded first is
/// forgotten: the section that races with a cancellation is encoded soon after
/// it, if at all.
///
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
const MAX_CANCELLED_STREAMS: usize = 256;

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
    /// the number of insertions this endpoint sent ([RFC 9204 §4.4.3]). One
    /// counts as sent once the encoder stream took its instruction whole.
    ///
    /// [RFC 9204 §4.4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.3
    #[snafu(display("an insert count increment beyond the {inserted} insertions sent"))]
    IncrementBeyondInserted {
        /// How many insertions were sent.
        inserted: u64,
    },
}

/// Opaque monotonic token identifying an unacknowledged [`OutstandingSection`]
/// so a write that is rolled back only removes the section it registered.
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
/// ledger, and dynamic table policy.
///
/// The names and values of the entries are copied into `entries`, a record
/// queue of the host's choosing, so that an entry holds nothing of the
/// allocation its field arrived in. The queue holds the entries of the table,
/// oldest first, and the absolute index of the oldest is `inserted` less the
/// number of records. Before an insertion evicts anything, the queue is asked
/// whether it would take the new entry after the eviction
/// ([`fits_after_discard_front`]); if it would not, the insertion does not
/// happen and the table stays as it was, so the table of the peer's decoder,
/// which evicts the same entries ([RFC 9204 §3.2.2]), stays the same as this
/// one.
///
/// A queue that breaks its contract (it answers that the entry fits and then
/// does not take it, or does not give back a record it holds) can leave the
/// table with fewer entries in the queue than the peer's decoder holds. Then
/// `storage_failed` is set and no entry is inserted any more, because the two
/// tables could not be told apart by the entries' indices; the entries still
/// in the queue are found and referred to as before.
///
/// [`fits_after_discard_front`]: nitori_buffer::record_queue::RecordQueue::fits_after_discard_front
/// [RFC 9204 §3.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.2
#[derive(Debug)]
pub(crate) struct EncoderTable<P, S> {
    configured_max_capacity: VarInt,
    peer_max_capacity: Option<VarInt>,
    capacity: VarInt,
    size: u64,
    entries: S,
    storage_failed: bool,
    inserted: InsertCount,
    known_received: InsertCount,
    next_section_token: u64,
    outstanding: BTreeMap<StreamId, VecDeque<OutstandingSection>>,
    /// The sections in `outstanding`, over all its streams.
    outstanding_sections: usize,
    /// The streams the peer's decoder cancelled last, at most
    /// [`MAX_CANCELLED_STREAMS`], in the order they were recorded.
    cancelled: VecDeque<StreamId>,
    policy: P,
}

impl<P, S: EncoderStore> EncoderTable<P, S> {
    /// Creates an empty encoder table bounded by `configured_max_capacity` and
    /// governed by `policy`. Its storage holds nothing until the capacity is
    /// negotiated.
    pub(crate) fn new(configured_max_capacity: VarInt, policy: P) -> Self {
        Self {
            configured_max_capacity,
            peer_max_capacity: None,
            capacity: VarInt::ZERO,
            size: 0,
            entries: S::with_byte_capacity(0),
            storage_failed: false,
            inserted: InsertCount::ZERO,
            known_received: InsertCount::ZERO,
            next_section_token: 0,
            outstanding: BTreeMap::new(),
            outstanding_sections: 0,
            cancelled: VecDeque::new(),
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

    /// The size of the dynamic table as the peer's decoder counts it
    /// ([RFC 9204 §3.2.1]): the sizes of the entries inserted and not yet
    /// evicted. It equals the sum of the sizes of the entries in the storage
    /// unless the storage broke its contract (see [`EncoderTable`]), after which
    /// it can be larger.
    ///
    /// [RFC 9204 §3.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.1
    #[cfg_attr(not(test), expect(dead_code, reason = "read by tests and diagnostics"))]
    pub(crate) const fn size(&self) -> u64 {
        self.size
    }

    /// Applies the peer's `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.
    ///
    /// Returns `Some(target)` when the negotiated capacity is at least 32
    /// octets and a `SetDynamicTableCapacity` instruction should be sent;
    /// otherwise keeps capacity at zero and returns `None`. The storage is
    /// built for the negotiated capacity: the bytes of the entries are at
    /// most the size of the table.
    pub(crate) fn apply_peer_settings(
        &mut self,
        peer_max_table_capacity: VarInt,
    ) -> Option<VarInt> {
        debug_assert!(self.peer_max_capacity.is_none());
        self.peer_max_capacity = Some(peer_max_table_capacity);
        let target = peer_max_table_capacity.min(self.configured_max_capacity);
        if target.get() >= MIN_USEFUL_CAPACITY {
            self.capacity = target;
            // the table is empty: nothing was inserted at capacity zero
            self.entries =
                S::with_byte_capacity(usize::try_from(target.get()).unwrap_or(usize::MAX));
            Some(target)
        } else {
            self.capacity = VarInt::ZERO;
            None
        }
    }

    /// [`apply_with_unsent`](Self::apply_with_unsent) once every insertion
    /// is sent.
    #[cfg(test)]
    pub(crate) fn apply<M>(
        &mut self,
        instruction: &DecoderInstruction<M>,
    ) -> Result<(), DecoderInstructionError> {
        self.apply_with_unsent(instruction, 0)
    }

    /// Applies an instruction the peer's decoder sent ([RFC 9204 §4.4]) while
    /// the last `unsent` insertions are not sent whole.
    ///
    /// # Errors
    ///
    /// [`DecoderInstructionError`] when the instruction refers to more than
    /// was sent or acknowledges a stream with no outstanding section.
    ///
    /// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
    pub(super) fn apply_with_unsent<M>(
        &mut self,
        instruction: &DecoderInstruction<M>,
        unsent: usize,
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
                self.outstanding_sections -= 1;
                for abs_idx in section.referenced {
                    self.release_entry(abs_idx);
                }
                self.known_received = self.known_received.max(section.required_insert_count);
                Ok(())
            }
            DecoderInstruction::StreamCancellation(cancel) => {
                let stream = StreamId::new(cancel.stream_id.value.value().get());
                if let Some(sections) = self.outstanding.remove(&stream) {
                    self.outstanding_sections -= sections.len();
                    for section in sections {
                        for abs_idx in section.referenced {
                            self.release_entry(abs_idx);
                        }
                    }
                }
                // Once the peer's settings leave no table, there is nothing a
                // section could refer to. Before they arrive there may still
                // be one: the settings come on another stream.
                if (self.peer_max_capacity.is_none() || self.capacity != VarInt::ZERO)
                    && !self.cancelled.contains(&stream)
                {
                    if self.cancelled.len() == MAX_CANCELLED_STREAMS {
                        self.cancelled.pop_front();
                    }
                    self.cancelled.push_back(stream);
                }
                Ok(())
            }
            DecoderInstruction::InsertCountIncrement(increment) => {
                let increment = increment.increment.value.value().get().get();
                // invariant: only entries of this table wait to be sent.
                let sent = self.inserted.get() - unsent as u64;
                match self.known_received.checked_add(increment) {
                    Some(known) if known.get() <= sent => {
                        self.known_received = known;
                        Ok(())
                    }
                    _ => Err(DecoderInstructionError::IncrementBeyondInserted { inserted: sent }),
                }
            }
        }
    }

    /// The entries in the storage, from newest to oldest, with their absolute
    /// indices.
    fn newest_first(
        &self,
    ) -> impl Iterator<Item = (AbsoluteIndex, Record<&EncoderEntryMeta, S::RecordBytes<'_>>)> {
        let oldest = self.oldest_stored();
        (0..self.entries.len()).rev().filter_map(move |position| {
            let record = self.entries.get(position)?;
            Some((AbsoluteIndex::new(oldest + position as u64), record))
        })
    }

    /// The absolute index of the oldest entry in the storage.
    fn oldest_stored(&self) -> u64 {
        // Only a storage that holds more records than were inserted, which
        // breaks its contract, makes this saturate.
        self.inserted
            .get()
            .saturating_sub(self.entries.len() as u64)
    }

    /// Searches acknowledged entries (`abs_idx < known_received`) from newest
    /// to oldest for an exact `(name, value)` match.
    pub(crate) fn find_known_exact(
        &self,
        name: &(impl AsBuf + ?Sized),
        value: &(impl AsBuf + ?Sized),
    ) -> Option<AbsoluteIndex> {
        self.newest_first().find_map(|(index, record)| {
            (index.is_before(self.known_received)
                && entry_eq(name, value, record.meta, record.bytes))
            .then_some(index)
        })
    }

    /// Searches acknowledged entries (`abs_idx < known_received`) from newest
    /// to oldest for a matching `name`.
    pub(crate) fn find_known_name(&self, name: &(impl AsBuf + ?Sized)) -> Option<AbsoluteIndex> {
        self.newest_first().find_map(|(index, record)| {
            (index.is_before(self.known_received) && name_eq(name, record.meta, record.bytes))
                .then_some(index)
        })
    }

    /// Returns whether any entry currently in the dynamic table (including the
    /// unacknowledged range) matches `(name, value)`.
    pub(crate) fn has_exact(
        &self,
        name: &(impl AsBuf + ?Sized),
        value: &(impl AsBuf + ?Sized),
    ) -> bool {
        self.newest_first()
            .any(|(_, record)| entry_eq(name, value, record.meta, record.bytes))
    }

    /// Searches all live entries (including unacknowledged ones) from newest to
    /// oldest for a matching `name`.
    pub(crate) fn find_any_name(&self, name: &(impl AsBuf + ?Sized)) -> Option<AbsoluteIndex> {
        self.newest_first()
            .find_map(|(index, record)| name_eq(name, record.meta, record.bytes).then_some(index))
    }

    /// Increments the reference count of `index` while encoding a field
    /// section, preventing subsequent insertions in the same section from
    /// evicting it before the section is finalized.
    pub(crate) fn retain_entry(&mut self, index: AbsoluteIndex) {
        // An entry the storage does not give (it broke its contract) has
        // nothing to hold.
        let Some(entry) = self.entry_mut(index) else {
            return;
        };
        entry.ref_count += 1;
    }

    /// Decrements the reference count of `index`.
    pub(crate) fn release_entry(&mut self, index: AbsoluteIndex) {
        // An entry the storage does not give has nothing to release. A count
        // already at zero (the storage gave other metadata than was put in) stays
        // at zero.
        let Some(entry) = self.entry_mut(index) else {
            return;
        };
        entry.ref_count = entry.ref_count.saturating_sub(1);
    }

    /// Whether the next field section of `stream` may refer to entries of the
    /// dynamic table: not while [`MAX_OUTSTANDING_SECTIONS`] are outstanding,
    /// and not on a stream [remembered](MAX_CANCELLED_STREAMS) as cancelled.
    pub(crate) fn may_reference(&self, stream: StreamId) -> bool {
        self.outstanding_sections < MAX_OUTSTANDING_SECTIONS && !self.cancelled.contains(&stream)
    }

    /// Records an unacknowledged field section on `stream` whose referenced
    /// entries have already been retained via [`retain_entry`](Self::retain_entry).
    ///
    /// Returns `Some(token)` when `required_insert_count` is nonzero so the
    /// caller can roll back the entry via
    /// [`rollback_outstanding`](Self::rollback_outstanding) if the peer is
    /// not going to decode the section.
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
        self.outstanding_sections += 1;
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

    /// The sections that refer to the dynamic table and are not acknowledged.
    #[cfg(test)]
    pub(crate) const fn outstanding_sections(&self) -> usize {
        self.outstanding_sections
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
            self.outstanding_sections -= 1;
            for abs_idx in section.referenced {
                self.release_entry(abs_idx);
            }
        }
    }

    /// The metadata of the entry `index`, when it is in the storage.
    fn entry_mut(&mut self, index: AbsoluteIndex) -> Option<&mut EncoderEntryMeta> {
        let offset = usize::try_from(index.get().checked_sub(self.oldest_stored())?).ok()?;
        self.entries.meta_mut(offset)
    }
}

/// The instruction that inserts an entry. The newly inserted entry cannot be
/// referenced by this field section yet, so the field is written as a
/// literal, like any field the table does not give.
pub(super) struct Insertion {
    pub(super) instruction: Vec<u8>,
}

impl<P: DynamicTablePolicy, S: EncoderStore> EncoderTable<P, S> {
    /// Attempts to insert `(name, value)` into the dynamic table if
    /// `allow_insert` is `true`, any necessary evictions are permitted by
    /// [RFC 9204 §2.1.1], the storage would take the entry after those
    /// evictions, the policy approves, and the resulting encoder instruction
    /// fits the peer's `EncoderStreamLimits`.
    ///
    /// Returns the instruction on success. On failure, returns `None` without
    /// inserting an entry and without evicting one from the table of the peer's
    /// decoder: no instruction is sent, and the table stays as it was. The name
    /// and the value are copied into the storage of the table, and nothing of
    /// them is kept besides that.
    ///
    /// The storage is asked before anything is evicted, with
    /// [`fits_after_discard_front`], whether the entry fits once the entries to
    /// evict are discarded (the space its records leave unused can be more than
    /// the table's size suggests). If it does not, nothing is evicted.
    ///
    /// A storage that breaks that answer, or does not give back a record it
    /// holds, makes the insertion fail without sending an instruction. If it
    /// had already dropped entries of the table by then, the table could no
    /// longer follow the peer's decoder, and no entry is inserted afterwards;
    /// the entries still in the storage are found and referred to as before.
    ///
    /// [`fits_after_discard_front`]: nitori_buffer::record_queue::RecordQueue::fits_after_discard_front
    /// [RFC 9204 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.1
    pub(super) fn try_insert(
        &mut self,
        name: &(impl AsBuf + ?Sized),
        value: &(impl AsBuf + ?Sized),
        allow_insert: bool,
    ) -> Option<Insertion> {
        if !allow_insert || self.storage_failed || self.capacity.get() < MIN_USEFUL_CAPACITY {
            return None;
        }
        let next_inserted = self.inserted.next()?;
        if self.has_exact(name, value) {
            return None;
        }
        let mut name_bytes = name.as_buf();
        let mut value_bytes = value.as_buf();
        let name_len = name_bytes.remaining();
        let value_len = value_bytes.remaining();
        let entry_size_u64 = (name_len as u64)
            .checked_add(value_len as u64)?
            .checked_add(ENTRY_OVERHEAD)?;
        let entry_size = VarInt::try_from(entry_size_u64).ok()?;
        if entry_size_u64 > self.capacity.get() {
            return None;
        }

        // Check the whole FIFO eviction prefix before asking the storage and
        // the policy. Each insertion must be acknowledged, with no outstanding
        // references.
        let mut free = self.capacity.get() - self.size;
        let mut evict_count = 0usize;
        let mut evicted_size = 0u64;
        let oldest = self.oldest_stored();
        for position in 0..self.entries.len() {
            if free >= entry_size_u64 {
                break;
            }
            // Nothing was dropped yet, so a storage that does not give a
            // record it holds only keeps this entry out.
            let record = self.entries.get(position)?;
            if !AbsoluteIndex::new(oldest + position as u64).is_before(self.known_received)
                || record.meta.ref_count > 0
            {
                return None;
            }
            free = free.saturating_add(record.meta.size);
            evicted_size = evicted_size.saturating_add(record.meta.size);
            evict_count += 1;
        }
        if free < entry_size_u64 {
            return None;
        }
        // The storage may hold more than the table's size says, so ask it
        // before evicting anything: when it would not take the entry, the table
        // stays as the peer's decoder has it.
        if !self
            .entries
            .fits_after_discard_front(evict_count, name_len + value_len)
        {
            return None;
        }

        let table_used = VarInt::try_from(self.size).ok()?;
        let candidate = InsertCandidate::new(name, value, entry_size, self.capacity, table_used);
        if !self.policy.should_insert(candidate) {
            return None;
        }

        let peer_max = self.peer_max_capacity?;
        let name_contiguous = name_bytes.copy_to_bytes(name_len);
        let value_contiguous = value_bytes.copy_to_bytes(value_len);
        let instruction = self.build_insert_instruction(&name_contiguous, &value_contiguous)?;
        let mut encoded = Vec::new();
        encoded
            .sync_write_encoder_instruction_unpin(
                instruction,
                EncoderStreamLimits::for_table_capacity(peer_max),
            )
            .ok()?;

        // Commit eviction and insertion only after encoding succeeded. The
        // storage gives the space of the evicted entries back before it takes
        // the new one. The instruction is handed out only when both worked, so
        // when one fails the peer's decoder still holds every entry; `size` and
        // `inserted` stay as they are, and a storage that already dropped an
        // entry can no longer follow it.
        for discarded in 0..evict_count {
            if self.entries.discard_front().is_none() {
                // the storage holds a record it does not give back
                self.storage_failed |= discarded > 0;
                return None;
            }
        }
        let pushed = self.entries.push_with(
            EncoderEntryMeta::new(name_len, entry_size_u64),
            name_len + value_len,
            |writer| {
                // The writer has room for exactly the name and the value; one
                // that does not leaves the record incomplete, which `push_with`
                // reports.
                let _ = writer
                    .put_slice(&name_contiguous)
                    .and_then(|()| writer.put_slice(&value_contiguous));
            },
        );
        if pushed.is_err() {
            // The storage said the entry fits, or did not write it whole.
            self.storage_failed |= evict_count > 0;
            return None;
        }
        self.size = self.size.saturating_sub(evicted_size) + entry_size_u64;
        self.inserted = next_inserted;
        Some(Insertion {
            instruction: encoded,
        })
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
