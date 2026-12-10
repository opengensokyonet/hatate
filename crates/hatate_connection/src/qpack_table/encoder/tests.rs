use alloc::{vec, vec::Vec};
use core::num::NonZeroU64;

use hatate_qpack::{
    decoder_instruction::{
        Increment, InsertCountIncrement, SectionAcknowledgment, StreamCancellation,
        StreamId as InstructionStreamId,
    },
    encoder_instruction::{EncoderStream, EncoderStreamLimits},
    section::DynamicTable as _,
};
use nitori_call::ReceiverAccess;
use nitori_io::{Read, ReadChunk};

use super::*;
use crate::{
    policy::NameListPolicy,
    qpack_table::decoder::{DecoderTable, EntryBytes},
};

fn stream(id: u32) -> StreamId {
    StreamId::new(VarInt::from_u32(id))
}

fn ack(id: u32) -> DecoderInstruction<()> {
    DecoderInstruction::SectionAcknowledgment(SectionAcknowledgment {
        stream_id: plain(PrefixedField::shortest(InstructionStreamId::new(
            VarInt::from_u32(id),
        ))),
    })
}

fn cancel(id: u32) -> DecoderInstruction<()> {
    DecoderInstruction::StreamCancellation(StreamCancellation {
        stream_id: plain(PrefixedField::shortest(InstructionStreamId::new(
            VarInt::from_u32(id),
        ))),
    })
}

fn increment(count: u64) -> DecoderInstruction<()> {
    DecoderInstruction::InsertCountIncrement(InsertCountIncrement {
        increment: plain(PrefixedField::shortest(Increment::new(
            core::num::NonZeroU64::new(count).unwrap(),
        ))),
    })
}

fn allow_all_table(capacity: u32) -> EncoderTable<AllowAllPolicy> {
    let mut table = EncoderTable::new(VarInt::from_u32(capacity), AllowAllPolicy);
    table.apply_peer_settings(VarInt::from_u32(capacity));
    table
}

#[derive(Clone, Copy, Debug)]
struct AllowAllPolicy;

impl DynamicTablePolicy for AllowAllPolicy {
    fn should_insert(&mut self, _candidate: InsertCandidate<'_>) -> bool {
        true
    }
}

#[nitori_call::call(sync)]
async fn apply_to_decoder<F: ReadChunk<Metadata = ()>>(
    bytes: &mut impl ReceiverAccess<Family = F>,
    decoder: &mut DecoderTable,
    peer_max: VarInt,
) -> Result<(), crate::qpack_table::EncoderInstructionError>
where
    <F as Read>::Error: core::fmt::Debug,
{
    let mut stream = EncoderStream::new(bytes, EncoderStreamLimits::for_table_capacity(peer_max));
    while let Some(instr) = stream
        .next_instruction::<EntryBytes, Vec<u8>, (), _>()
        .await
        .unwrap()
    {
        decoder.apply(instr)?;
    }
    Ok(())
}

#[test]
fn the_encoder_has_inserted_nothing_to_be_known_received() {
    let table = EncoderTable::new(VarInt::from_u32(4096), NameListPolicy::default());
    assert_eq!(table.inserted(), InsertCount::ZERO);
    assert_eq!(table.known_received(), InsertCount::ZERO);
    assert_eq!(table.capacity(), VarInt::ZERO);
    assert_eq!(table.size(), 0);
}

#[test]
fn apply_peer_settings_negotiates_capacity_and_suppresses_below_32() {
    let mut low = EncoderTable::new(VarInt::from_u32(1024), NameListPolicy::default());
    assert_eq!(
        low.apply_peer_settings(VarInt::from_u32(31)),
        None,
        "capacity below 32 cannot hold any entry"
    );
    assert_eq!(low.capacity(), VarInt::ZERO);

    let mut negotiated = EncoderTable::new(VarInt::from_u32(1024), NameListPolicy::default());
    assert_eq!(
        negotiated.apply_peer_settings(VarInt::from_u32(4096)),
        Some(VarInt::from_u32(1024))
    );
    assert_eq!(negotiated.capacity(), VarInt::from_u32(1024));
}

#[test]
fn try_insert_encodes_static_relative_and_literal_names_and_syncs_with_decoder() {
    let mut encoder = allow_all_table(256);
    let mut decoder = DecoderTable::new(VarInt::from_u32(256));
    decoder.set_capacity(256).unwrap();

    // 1. Static name (:authority)
    let instr1 = encoder
        .try_insert(b":authority", b"example.com", true)
        .unwrap();
    // 2. Literal name (x-custom)
    let instr2 = encoder.try_insert(b"x-custom", b"first", true).unwrap();
    // 3. Relative dynamic name (x-custom, still unacknowledged!)
    let instr3 = encoder.try_insert(b"x-custom", b"second", true).unwrap();

    assert_eq!(encoder.inserted(), InsertCount::new(3));
    assert_eq!(encoder.known_received(), InsertCount::ZERO);
    assert!(encoder.has_exact(b"x-custom", b"first"));
    assert_eq!(
        encoder.find_any_name(b"x-custom"),
        Some(AbsoluteIndex::new(2))
    );
    // Unacknowledged entries are invisible to find_known_*
    assert_eq!(
        encoder.find_known_exact(b":authority", b"example.com"),
        None
    );
    assert_eq!(encoder.find_known_name(b"x-custom"), None);

    // Replay all instructions into DecoderTable and verify entries match.
    let mut all = Vec::new();
    all.extend(instr1);
    all.extend(instr2);
    all.extend(instr3);
    Bytes::from(all)
        .sync_apply_to_decoder_unpin(&mut decoder, VarInt::from_u32(256))
        .unwrap();
    assert_eq!(decoder.total_inserts(), InsertCount::new(3));
    assert_eq!(
        decoder.entry(AbsoluteIndex::new(0)).unwrap().value.as_ref(),
        b"example.com"
    );
    assert_eq!(
        decoder.entry(AbsoluteIndex::new(1)).unwrap().name.as_ref(),
        b"x-custom"
    );
    assert_eq!(
        decoder.entry(AbsoluteIndex::new(2)).unwrap().value.as_ref(),
        b"second"
    );
}

#[test]
fn deduplicates_unacknowledged_and_respects_allow_insert_and_policy() {
    let policy = NameListPolicy::new([Bytes::from_static(b"x-ok")])
        .with_max_entry_divisor(NonZeroU64::new(1).unwrap());
    let mut encoder = EncoderTable::new(VarInt::from_u32(256), policy);
    encoder.apply_peer_settings(VarInt::from_u32(256));

    assert!(encoder.try_insert(b"x-ok", b"val", false).is_none());
    assert!(encoder.try_insert(b"x-denied", b"val", true).is_none());
    assert!(encoder.try_insert(b"x-ok", b"val", true).is_some());
    // Duplicate in unacknowledged range is rejected.
    assert!(encoder.try_insert(b"x-ok", b"val", true).is_none());
    assert_eq!(encoder.inserted(), InsertCount::new(1));
}

#[test]
fn ref_count_blocks_eviction_and_acks_or_cancellations_release_and_advance_known() {
    // Each ("x", "1") has size 1 + 1 + 32 = 34. Capacity 70 fits 2 entries, not 3.
    let mut encoder = allow_all_table(70);
    assert!(encoder.try_insert(b"x", b"1", true).is_some()); // abs 0, size 34
    assert!(encoder.try_insert(b"x", b"2", true).is_some()); // abs 1, size 34 (total 68)

    // Acknowledge entry 0 via InsertCountIncrement(1).
    encoder.apply(&increment(1)).unwrap();
    assert_eq!(encoder.known_received(), InsertCount::new(1));
    assert_eq!(
        encoder.find_known_exact(b"x", b"1"),
        Some(AbsoluteIndex::new(0))
    );

    // Retain entry 0 for two sections on stream 4 and stream 8.
    encoder.retain_entry(AbsoluteIndex::new(0));
    encoder.record_outstanding(stream(4), InsertCount::new(1), vec![AbsoluteIndex::new(0)]);
    encoder.retain_entry(AbsoluteIndex::new(0));
    encoder.record_outstanding(stream(8), InsertCount::new(1), vec![AbsoluteIndex::new(0)]);

    // Inserting a 3rd entry would need to evict entry 0 (ref_count == 2) -> blocked!
    assert!(encoder.try_insert(b"x", b"3", true).is_none());
    assert_eq!(encoder.inserted(), InsertCount::new(2));

    // Cancel stream 4: ref_count drops to 1, still blocked.
    encoder.apply(&cancel(4)).unwrap();
    assert!(encoder.try_insert(b"x", b"3", true).is_none());

    // Acknowledge stream 8: ref_count drops to 0, now eviction succeeds!
    encoder.apply(&ack(8)).unwrap();
    assert!(encoder.try_insert(b"x", b"3", true).is_some());
    assert_eq!(encoder.inserted(), InsertCount::new(3));
    assert!(!encoder.has_exact(b"x", b"1"));
    assert!(encoder.has_exact(b"x", b"2"));
    assert!(encoder.has_exact(b"x", b"3"));
}

#[test]
fn ref_count_on_second_entry_does_not_get_skipped_and_partial_eviction_is_atomic() {
    // Entries of size 34; capacity 70 holds 2 entries.
    let mut encoder = allow_all_table(70);
    assert!(encoder.try_insert(b"a", b"1", true).is_some()); // abs 0, size 34
    assert!(encoder.try_insert(b"b", b"2", true).is_some()); // abs 1, size 34
    encoder.apply(&increment(2)).unwrap();

    // Retain abs 1 (not abs 0!).
    encoder.retain_entry(AbsoluteIndex::new(1));
    encoder.record_outstanding(stream(0), InsertCount::new(2), vec![AbsoluteIndex::new(1)]);

    // Small entry (size 34) only needs to evict abs 0 -> succeeds without touching abs 1!
    assert!(encoder.try_insert(b"c", b"3", true).is_some());
    assert!(!encoder.has_exact(b"a", b"1"));
    assert!(encoder.has_exact(b"b", b"2"));
    assert!(encoder.has_exact(b"c", b"3"));

    // Larger entry (size 50) needs to evict abs 1 (ref_count == 1) and abs 2 ->
    // blocked by abs 1, and nothing is evicted.
    let big_val = vec![b'z'; 18]; // 1 + 18 + 32 = 51
    assert!(encoder.try_insert(b"d", &big_val, true).is_none());
    assert!(encoder.has_exact(b"b", b"2"));
    assert!(encoder.has_exact(b"c", b"3"));
}

#[test]
fn cancellation_releases_refs_without_advancing_known_received() {
    let mut encoder = allow_all_table(128);
    assert!(encoder.try_insert(b"x", b"1", true).is_some()); // abs 0
    encoder.retain_entry(AbsoluteIndex::new(0));
    encoder.record_outstanding(stream(0), InsertCount::new(1), vec![AbsoluteIndex::new(0)]);

    assert_eq!(encoder.known_received(), InsertCount::ZERO);
    encoder.apply(&cancel(0)).unwrap();
    assert_eq!(
        encoder.known_received(),
        InsertCount::ZERO,
        "cancellation must not raise known_received"
    );
    // Repeated cancellation on stream with no outstanding section is a no-op.
    assert_eq!(encoder.apply(&cancel(0)), Ok(()));
    // Section acknowledgment after cancellation has nothing to acknowledge.
    assert_eq!(
        encoder.apply(&ack(0)),
        Err(DecoderInstructionError::NothingToAcknowledge)
    );
}

#[test]
fn insert_count_increment_rejects_overflow_and_beyond_inserted() {
    let mut encoder = allow_all_table(128);
    assert!(encoder.try_insert(b"x", b"1", true).is_some());
    assert_eq!(
        encoder.apply(&increment(2)),
        Err(DecoderInstructionError::IncrementBeyondInserted { inserted: 1 })
    );
    assert_eq!(encoder.apply(&increment(1)), Ok(()));
    assert_eq!(
        encoder.apply(&increment(u64::MAX)),
        Err(DecoderInstructionError::IncrementBeyondInserted { inserted: 1 })
    );
}

#[test]
fn multiple_outstanding_sections_on_same_stream_acknowledge_in_fifo_order() {
    let mut encoder = allow_all_table(256);
    assert!(encoder.try_insert(b"a", b"1", true).is_some()); // abs 0
    assert!(encoder.try_insert(b"b", b"2", true).is_some()); // abs 1

    encoder.retain_entry(AbsoluteIndex::new(0));
    encoder.record_outstanding(stream(0), InsertCount::new(1), vec![AbsoluteIndex::new(0)]);

    encoder.retain_entry(AbsoluteIndex::new(1));
    encoder.record_outstanding(stream(0), InsertCount::new(2), vec![AbsoluteIndex::new(1)]);

    encoder.apply(&ack(0)).unwrap();
    assert_eq!(encoder.known_received(), InsertCount::new(1));

    encoder.apply(&ack(0)).unwrap();
    assert_eq!(encoder.known_received(), InsertCount::new(2));

    assert_eq!(
        encoder.apply(&ack(0)),
        Err(DecoderInstructionError::NothingToAcknowledge)
    );
}

#[test]
fn relative_name_reference_to_entry_evicted_by_same_insert_decodes_cleanly() {
    // Capacity 82: two 40-byte entries take 80 bytes; inserting a 42-byte
    // entry evicts entry 0 (size 40 -> free 42) while referencing entry 0's name.
    let mut encoder = allow_all_table(82);
    let mut decoder = DecoderTable::new(VarInt::from_u32(82));
    decoder.set_capacity(82).unwrap();

    // Entry 0: "x-myhdr" (7) + "a" (1) + 32 = 40
    let i0 = encoder.try_insert(b"x-myhdr", b"a", true).unwrap();
    // Entry 1: "y-other" (7) + "b" (1) + 32 = 40
    let i1 = encoder.try_insert(b"y-other", b"b", true).unwrap();
    // Entry 2: "x-myhdr" (7) + "ccc" (3) + 32 = 42 (uses entry 0 via relative index 1)
    let i2 = encoder.try_insert(b"x-myhdr", b"ccc", true).unwrap();

    let all = [i0, i1, i2].concat();
    Bytes::from(all)
        .sync_apply_to_decoder_unpin(&mut decoder, VarInt::from_u32(82))
        .unwrap();
    assert_eq!(decoder.total_inserts(), InsertCount::new(3));
    assert_eq!(
        decoder.entry(AbsoluteIndex::new(2)).unwrap().name.as_ref(),
        b"x-myhdr"
    );
    assert_eq!(
        decoder.entry(AbsoluteIndex::new(2)).unwrap().value.as_ref(),
        b"ccc"
    );
}

#[test]
fn rollback_outstanding_releases_only_matching_tail_and_ignores_cancelled_stream() {
    // Capacity 70 holds two 34-byte entries ("a: 1" and "b: 2").
    let mut encoder = allow_all_table(70);
    assert!(encoder.try_insert(b"a", b"1", true).is_some()); // abs 0
    assert!(encoder.try_insert(b"b", b"2", true).is_some()); // abs 1
    encoder.apply(&increment(2)).unwrap();

    // Stream 4 sends an informational 1xx section referencing abs 0, then tries
    // a final section referencing abs 1 whose write fails and rolls back.
    encoder.retain_entry(AbsoluteIndex::new(0));
    let info_token = encoder
        .record_outstanding(stream(4), InsertCount::new(1), vec![AbsoluteIndex::new(0)])
        .unwrap();
    encoder.retain_entry(AbsoluteIndex::new(1));
    let failed_token = encoder
        .record_outstanding(stream(4), InsertCount::new(2), vec![AbsoluteIndex::new(1)])
        .unwrap();

    // Rolling back with the wrong token does nothing.
    encoder.rollback_outstanding(stream(4), info_token);
    // Rolling back the failed tail pops only that section, keeping abs 0 retained.
    encoder.rollback_outstanding(stream(4), failed_token);
    assert!(encoder.try_insert(b"c", b"3", true).is_none());

    // Acknowledging the surviving 1xx section releases abs 0 -> eviction succeeds.
    encoder.apply(&ack(4)).unwrap();
    assert!(encoder.try_insert(b"c", b"3", true).is_some());

    // Stream 8 records an outstanding section, receives StreamCancellation first,
    // and then runs rollback_outstanding: no double-release panic or underflow.
    encoder.apply(&increment(1)).unwrap();
    encoder.retain_entry(AbsoluteIndex::new(2));
    let cancelled_token = encoder
        .record_outstanding(stream(8), InsertCount::new(3), vec![AbsoluteIndex::new(2)])
        .unwrap();
    encoder.apply(&cancel(8)).unwrap();
    encoder.rollback_outstanding(stream(8), cancelled_token);
    assert_eq!(
        encoder.apply(&ack(8)),
        Err(DecoderInstructionError::NothingToAcknowledge)
    );
}
