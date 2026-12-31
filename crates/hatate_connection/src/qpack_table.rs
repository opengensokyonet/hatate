//! The state QPACK keeps for a connection: this endpoint's decoder, with the
//! dynamic table the peer's encoder fills ([RFC 9204 §3.2]) and the streams
//! that wait for it ([RFC 9204 §2.2.1]), the instructions it owes the peer's
//! encoder ([RFC 9204 §4.4]), and what this endpoint's encoder has sent.
//!
//! The decoder reads the field sections of the peer against its table
//! ([`QpackTables::poll_decode`]); this endpoint's encoder encodes outgoing
//! sections against its acknowledged dynamic table entries and emits encoder
//! instructions for future sections ([`QpackTables::encode_headers`]).
//!
//! - [`decoder`]: the dynamic table of the decoder and the instructions of
//!   the peer's encoder that change it.
//! - [`encoder`]: what the instructions of the peer's decoder refer to, and
//!   this endpoint's dynamic table entries.
//! - [`encode_section`]: encoding outgoing field sections against the
//!   encoder's dynamic table.
//! - [`blocked`]: the streams whose section waits for insertions.
//! - [`instructions`]: the instructions of the decoder that wait to be
//!   written.
//!
//! [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
//! [RFC 9204 §3.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2
//! [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
mod blocked;
mod decoder;
mod encode_section;
mod encoder;
mod encoder_instructions;
mod instructions;

use alloc::vec::Vec;
use core::task::{Context, Poll};

use bytes::{Buf, Bytes};
use hatate_qpack::{
    decoder_instruction::DecoderInstruction,
    encoder_instruction::EncoderInstruction,
    section::{DynamicTable as _, SectionPrefix, SectionStatus, read_section},
};
use nitori_bytes::AsBuf;
use nitori_driver::id::Numbered;
use sakuya_var_int::VarInt;

use blocked::{BlockedStreams, TooManyBlockedStreamsError};
pub use decoder::EncoderInstructionError;
pub(crate) use decoder::{DecoderTable, EntryBytes};
pub(crate) use encode_section::HeadersFrame;
pub use encoder::DecoderInstructionError;
pub use encoder::EncoderEntryMeta;
pub(crate) use encoder::{EncoderStore, EncoderTable, SectionToken};
use encoder_instructions::EncoderInstructions;
use instructions::DecoderInstructions;

use crate::{
    error::{ConnectionError, FieldSectionDecompressionError},
    head::{DecodeHeadError, Decoded, MalformedMessageError},
    origins::{DecoderOrigins, EntryOf, Span},
    quic::StreamId,
    state::Closing,
    wakes::Wakes,
};

// Compare exactly the bytes that will be written. Domain equality may
// ignore case or normalize a spelling that QPACK must distinguish.
// Each candidate borrows a fresh cursor, without joining its chunks.
pub(crate) fn wire_eq(data: &(impl AsBuf + ?Sized), mut entry: &[u8]) -> bool {
    let mut cursor = data.as_buf();
    if cursor.remaining() != entry.len() {
        return false;
    }
    loop {
        let chunk = cursor.chunk();
        if chunk.len() == entry.len() {
            return chunk == entry;
        }
        let Some(rest) = entry.strip_prefix(chunk) else {
            return false;
        };
        entry = rest;
        cursor.advance(chunk.len());
    }
}

/// Why a field section could not be decoded against the dynamic table.
#[derive(Debug)]
pub(crate) enum DecodeFailure {
    /// The connection fails: QPACK could not decompress the section, so the
    /// state that both sides keep for the connection cannot be trusted any
    /// more ([RFC 9204 §2.2.3]).
    ///
    /// [RFC 9204 §2.2.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3
    Decompression(FieldSectionDecompressionError),
    /// The connection fails: the stream blocks on the table, and more streams
    /// do than the peer's encoder may leave blocked ([RFC 9204 §2.1.2]).
    ///
    /// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
    TooManyBlockedStreams {
        /// The number of blocked streams the setting allows.
        maximum: usize,
    },
    /// The section was read, and it is a message that is not valid HTTP. The
    /// decoder has acknowledged it, if it required insertions.
    Malformed(MalformedMessageError),
    /// The section is larger than the reader allows.
    TooLarge,
}

impl From<DecodeHeadError> for DecodeFailure {
    fn from(error: DecodeHeadError) -> Self {
        match error {
            DecodeHeadError::TooLarge => Self::TooLarge,
            error @ (DecodeHeadError::PrefixRead { .. }
            | DecodeHeadError::Prefix { .. }
            | DecodeHeadError::FieldLine { .. }
            | DecodeHeadError::InvalidReference { .. }) => {
                Self::Decompression(FieldSectionDecompressionError::new(error))
            }
        }
    }
}

#[derive(Numbered)]
pub struct QpackTablesTag;

/// The state QPACK keeps for a connection.
#[derive(Debug)]
pub struct QpackTables<P, S, D = (), E = ()> {
    /// The decoder's state for tracking field origins.
    decoder_origins: D,
    /// The decoder's dynamic table.
    pub(crate) decoder: DecoderTable<E>,
    /// The encoder's dynamic table and outstanding section ledger.
    pub(crate) encoder: EncoderTable<P, S>,
    /// The streams that wait for the decoder's table.
    blocked: BlockedStreams,
    /// What the decoder owes the peer's encoder.
    instructions: DecoderInstructions,
    /// What this endpoint's encoder owes the peer's decoder.
    encoder_instructions: EncoderInstructions,
}

/// The QPACK state of a connection with the type choices `T`.
pub type QpackTablesOf<T> = QpackTables<
    crate::EncoderPolicyOf<T>,
    crate::EncoderTableStorageOf<T>,
    crate::DecoderOriginsOf<T>,
    EntryOf<T>,
>;

impl<P, S, D, E> Numbered for QpackTables<P, S, D, E> {
    type Number = <QpackTablesTag as Numbered>::Number;
}

impl<P, S: EncoderStore, D, E> QpackTables<P, S, D, E> {
    /// The state of a connection that has exchanged no instruction: the
    /// decoder's table is empty, and the encoder's dynamic table starts at 0
    /// up to `encoder_max_capacity` governed by `encoder_policy`.
    pub(crate) fn new(
        encoder_max_capacity: VarInt,
        encoder_policy: P,
        decoder_origins: D,
        wakes: &Wakes,
    ) -> Self {
        Self {
            decoder_origins,
            decoder: DecoderTable::empty(crate::MAXIMUM_TABLE_CAPACITY),
            encoder: EncoderTable::new(encoder_max_capacity, encoder_policy),
            blocked: BlockedStreams::new(
                usize::try_from(crate::MAXIMUM_BLOCKED_STREAMS.get()).unwrap_or(usize::MAX),
                wakes.sibling(),
            ),
            instructions: DecoderInstructions::new(
                crate::MAXIMUM_PENDING_DECODER_INSTRUCTIONS,
                wakes.sibling(),
            ),
            encoder_instructions: EncoderInstructions::new(wakes.sibling()),
        }
    }

    /// Records the peer's `SETTINGS_QPACK_MAX_TABLE_CAPACITY` and queues a
    /// `SetDynamicTableCapacity` instruction on the encoder stream when the
    /// negotiated capacity is at least 32 octets.
    pub(crate) fn apply_peer_settings(&mut self, peer_max_table_capacity: VarInt) {
        if let Some(capacity) = self.encoder.apply_peer_settings(peer_max_table_capacity) {
            self.encoder_instructions.push_capacity(capacity);
        }
    }

    /// The octets of the encoder instructions to write to the encoder stream
    /// next, waiting for some.
    pub(crate) fn poll_encoder_instruction_octets(&mut self, cx: &Context<'_>) -> Poll<Vec<u8>> {
        self.encoder_instructions.poll_octets(cx)
    }

    /// The octets that
    /// [`poll_encoder_instruction_octets`](Self::poll_encoder_instruction_octets)
    /// gave are written: the next field section may emit new insertions.
    pub(crate) fn finish_encoder_instruction_write(&mut self) {
        self.encoder_instructions.finish_write();
    }

    /// Applies an instruction the peer's decoder sent, which can acknowledge
    /// only the insertions that were written to the encoder stream.
    ///
    /// # Errors
    ///
    /// [`DecoderInstructionError`] when the instruction does not fit.
    pub(crate) fn apply_decoder_instruction<M>(
        &mut self,
        instruction: &DecoderInstruction<M>,
    ) -> Result<(), DecoderInstructionError> {
        let unsent = self.encoder_instructions.unwritten_insertions();
        self.encoder.apply_with_unsent(instruction, unsent)
    }

    /// Applies an instruction the peer's encoder sent, and wakes what waits
    /// for the table it changes: the streams that can be read now, and the
    /// call that tells the encoder what the decoder received.
    ///
    /// # Errors
    ///
    /// [`EncoderInstructionError`] when the instruction does not fit.
    pub(crate) fn apply_encoder_instruction<M>(
        &mut self,
        span: Option<Span>,
        instruction: EncoderInstruction<EntryBytes, Vec<u8>, M>,
    ) -> Result<(), EncoderInstructionError>
    where
        D: DecoderOrigins<M, Entry = E>,
    {
        self.decoder
            .apply_with_origins(&mut self.decoder_origins, span, instruction)?;
        self.blocked.wake_ready(self.decoder.total_inserts().get());
        self.instructions.wake();
        Ok(())
    }

    /// Reads a field section of the stream `stream` with `decode`, against
    /// the decoder's table as it is now.
    ///
    /// A section that needs insertions the table has not received is blocked:
    /// the stream is registered with the waker of `cx` and the result is
    /// `Pending`, and it is read again, from its start, when it is woken.
    /// The section that is read is acknowledged to the peer's encoder
    /// ([RFC 9204 §4.4.1]); that the instruction queue is full fails the
    /// connection, in `closing`.
    ///
    /// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
    pub(crate) fn poll_decode<T>(
        &mut self,
        closing: &mut Closing,
        task: &mut Option<core::task::Waker>,
        stream: StreamId,
        decode: impl FnOnce(&DecoderTable<E>, &mut D) -> Result<Decoded<T>, DecodeHeadError>,
    ) -> Poll<Result<T, DecodeFailure>> {
        match decode(&self.decoder, &mut self.decoder_origins) {
            Ok(Decoded::Ready {
                value,
                required_insert_count,
            }) => {
                self.finish_read(closing, stream, required_insert_count);
                Poll::Ready(Ok(value))
            }
            // QPACK read the section to its end, so it is acknowledged like
            // any other ([RFC 9204 §2.2.2.1]); the stream is then stopped,
            // and its cancellation follows.
            //
            // [RFC 9204 §2.2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.1
            Ok(Decoded::Malformed {
                source,
                required_insert_count,
            }) => {
                self.finish_read(closing, stream, required_insert_count);
                Poll::Ready(Err(DecodeFailure::Malformed(source)))
            }
            Ok(Decoded::Blocked {
                required_insert_count,
            }) => match self.blocked.block(stream, required_insert_count, task) {
                Ok(()) => Poll::Pending,
                Err(TooManyBlockedStreamsError { maximum }) => {
                    Poll::Ready(Err(DecodeFailure::TooManyBlockedStreams { maximum }))
                }
            },
            Err(error) => {
                self.blocked.unblock(stream);
                Poll::Ready(Err(error.into()))
            }
        }
    }

    /// Whether the table has received the insertions the section of `stream`
    /// whose prefix is `prefix` requires, which is learned from the prefix
    /// alone ([RFC 9204 §2.1.2], [RFC 9204 §4.5.1.1]).
    ///
    /// If it has not, the stream is registered as blocked with the waker of
    /// `cx`, and the result is `Pending`; it is called again when the waker
    /// is woken. The section is not read, and so not acknowledged: that is
    /// [`poll_decode`](Self::poll_decode).
    ///
    /// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
    /// [RFC 9204 §4.5.1.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.1.1
    pub(crate) fn poll_section_ready(
        &mut self,
        task: &mut Option<core::task::Waker>,
        stream: StreamId,
        prefix: SectionPrefix,
    ) -> Poll<Result<(), DecodeFailure>> {
        match read_section::<_, Vec<u8>, _>(prefix, Bytes::new(), &self.decoder, 0, 0) {
            Ok(SectionStatus::Ready(_)) => {
                self.blocked.unblock(stream);
                Poll::Ready(Ok(()))
            }
            Ok(SectionStatus::Blocked {
                required_insert_count,
            }) => match self
                .blocked
                .block(stream, required_insert_count.get(), task)
            {
                Ok(()) => Poll::Pending,
                Err(TooManyBlockedStreamsError { maximum }) => {
                    Poll::Ready(Err(DecodeFailure::TooManyBlockedStreams { maximum }))
                }
            },
            Err(source) => {
                self.blocked.unblock(stream);
                Poll::Ready(Err(DecodeHeadError::Prefix { source }.into()))
            }
        }
    }

    /// The section of `stream` was read: it is not blocked, and it is
    /// acknowledged if it required insertions. That the instruction queue is
    /// full fails the connection, in `closing`.
    fn finish_read(&mut self, closing: &mut Closing, stream: StreamId, required_insert_count: u64) {
        self.blocked.unblock(stream);
        if required_insert_count != 0
            && let Err(error) = self.instructions.acknowledge(stream, required_insert_count)
        {
            closing.fail(ConnectionError::QpackDecoderBacklog {
                limit: error.maximum,
            });
        }
    }

    /// Tells the peer's encoder that this endpoint stopped reading the
    /// stream `stream` before it was done with it, or that the peer reset it
    /// ([RFC 9204 §2.2.2.2], [RFC 9204 §4.4.2]), and no longer waits for it
    /// to be unblocked. That the instruction queue is full fails the
    /// connection, in `closing`.
    ///
    /// [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
    /// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
    pub(crate) fn cancel_stream(&mut self, closing: &mut Closing, stream: StreamId) {
        self.blocked.unblock(stream);
        if let Err(error) = self.instructions.cancel(stream) {
            closing.fail(ConnectionError::QpackDecoderBacklog {
                limit: error.maximum,
            });
        }
    }

    /// The octets of the decoder instructions to write to the decoder stream
    /// next, waiting for some. The write is held up until
    /// [`finish_instruction_write`](Self::finish_instruction_write): the
    /// instructions queued meanwhile are limited.
    pub(crate) fn poll_instruction_octets(&mut self, cx: &Context<'_>) -> Poll<Vec<u8>> {
        let inserted = self.decoder.total_inserts().get();
        self.instructions.poll_octets(cx, inserted)
    }

    /// The octets that [`poll_instruction_octets`](Self::poll_instruction_octets)
    /// gave are written: the instructions queued since are taken at the next
    /// turn of the call that writes.
    pub(crate) fn finish_instruction_write(&mut self) {
        self.instructions.finish_write();
    }

    /// How many streams are blocked now.
    #[cfg(test)]
    pub(crate) fn blocked_streams(&self) -> usize {
        self.blocked.len()
    }

    /// Moves the wakers the parts of this are done with into `wakes`.
    pub(crate) fn give_wakes(&mut self, wakes: &mut Wakes) {
        wakes.collect(self.blocked.wakes_mut());
        wakes.collect(self.instructions.wakes_mut());
        wakes.collect(self.encoder_instructions.wakes_mut());
    }
}

impl<P, S, D, E> Drop for QpackTables<P, S, D, E> {
    fn drop(&mut self) {
        self.blocked.wake_all();
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::task::Waker;

    use hatate_qpack::integer::{PrefixedField, PrefixedInt};
    use hatate_wire::error_code::ErrorCode;
    use nitori_buffer::record_queue::ring::RingRecordQueue;
    use sakuya_var_int::VarInt;

    use super::{decoder::TableEntry, *};
    use crate::{head::MalformedMessageError, state::CloseReason};

    fn stream(number: u32) -> StreamId {
        StreamId::new(VarInt::from_u32(number * 4))
    }

    fn poll<P, S: EncoderStore>(
        tables: &mut QpackTables<P, S>,
        closing: &mut Closing,
        stream: StreamId,
    ) -> Poll<bool> {
        let cx = Context::from_waker(Waker::noop());
        tables
            .poll_decode(closing, &mut Some(cx.waker().clone()), stream, |_, _| {
                Ok(Decoded::<()>::Blocked {
                    required_insert_count: 1,
                })
            })
            .map(|read| read.is_ok())
    }

    fn tables() -> QpackTables<crate::NameListPolicy, RingRecordQueue<EncoderEntryMeta>> {
        QpackTables::new(
            crate::MAXIMUM_TABLE_CAPACITY,
            crate::NameListPolicy::default(),
            (),
            &Wakes::default(),
        )
    }

    #[test]
    fn a_section_that_is_read_is_acknowledged_when_it_required_insertions() {
        let mut tables = tables();
        let mut closing = Closing::default();
        let cx = Context::from_waker(Waker::noop());
        let read = tables.poll_decode(
            &mut closing,
            &mut Some(cx.waker().clone()),
            stream(1),
            |_, _| {
                Ok(Decoded::Ready {
                    value: (),
                    required_insert_count: 0,
                })
            },
        );
        assert!(matches!(read, Poll::Ready(Ok(()))));
        let read = tables.poll_decode(
            &mut closing,
            &mut Some(cx.waker().clone()),
            stream(2),
            |_, _| {
                Ok(Decoded::Ready {
                    value: (),
                    required_insert_count: 1,
                })
            },
        );
        assert!(matches!(read, Poll::Ready(Ok(()))));
        // Only the section with a Required Insert Count is acknowledged: the
        // stream 8.
        assert_eq!(tables.poll_instruction_octets(&cx), Poll::Ready(vec![0x88]));
        assert_eq!(closing.reason, None);
    }

    #[test]
    fn a_section_that_is_malformed_is_acknowledged_when_it_required_insertions() {
        let mut tables = tables();
        let mut closing = Closing::default();
        let cx = Context::from_waker(Waker::noop());
        let read = tables.poll_decode(
            &mut closing,
            &mut Some(cx.waker().clone()),
            stream(1),
            |_, _| {
                Ok(Decoded::<()>::Malformed {
                    source: MalformedMessageError::MissingStatus,
                    required_insert_count: 1,
                })
            },
        );
        assert!(matches!(
            read,
            Poll::Ready(Err(DecodeFailure::Malformed(
                MalformedMessageError::MissingStatus
            )))
        ));
        assert_eq!(tables.poll_instruction_octets(&cx), Poll::Ready(vec![0x84]));
        // One that required none is not.
        let read = tables.poll_decode(
            &mut closing,
            &mut Some(cx.waker().clone()),
            stream(2),
            |_, _| {
                Ok(Decoded::<()>::Malformed {
                    source: MalformedMessageError::MissingStatus,
                    required_insert_count: 0,
                })
            },
        );
        assert!(matches!(
            read,
            Poll::Ready(Err(DecodeFailure::Malformed(_)))
        ));
        tables.finish_instruction_write();
        assert_eq!(tables.poll_instruction_octets(&cx), Poll::Pending);
    }

    #[test]
    fn a_section_that_qpack_cannot_read_fails_the_connection_and_one_over_the_size_does_not() {
        let mut tables = tables();
        let mut closing = Closing::default();
        let cx = Context::from_waker(Waker::noop());
        let read = tables.poll_decode(
            &mut closing,
            &mut Some(cx.waker().clone()),
            stream(1),
            |_, _| -> Result<Decoded<()>, _> {
                Err(DecodeHeadError::Prefix {
                    source: hatate_qpack::section::PrefixError::ImpossibleInsertCount {
                        encoded_insert_count: PrefixedInt::from(1u8),
                    },
                })
            },
        );
        let Poll::Ready(Err(DecodeFailure::Decompression(error))) = read else {
            panic!("the connection fails");
        };
        assert_eq!(error.clone(), error);
        let read = tables.poll_decode(
            &mut closing,
            &mut Some(cx.waker().clone()),
            stream(2),
            |_, _| -> Result<Decoded<()>, _> { Err(DecodeHeadError::TooLarge) },
        );
        assert!(matches!(read, Poll::Ready(Err(DecodeFailure::TooLarge))));
    }

    /// The prefix of a section that needs `required` insertions, with a Base
    /// at its Required Insert Count: the Encoded Insert Count is 0 for none,
    /// else `required` + 1 while the table holds at most `required` entries
    /// of those the capacity gives.
    fn prefix(encoded_insert_count: u16) -> SectionPrefix {
        SectionPrefix::new(
            PrefixedField::shortest(PrefixedInt::from(encoded_insert_count)),
            false,
            PrefixedField::shortest(PrefixedInt::from(0_u8)),
        )
        .unwrap()
    }

    fn insert_entry<P, S: EncoderStore>(tables: &mut QpackTables<P, S>) {
        tables.decoder.set_capacity(220).unwrap();
        tables
            .decoder
            .insert(TableEntry::new(
                Bytes::from_static(b"x-t"),
                Bytes::from_static(b"v"),
            ))
            .unwrap();
    }

    #[test]
    fn a_section_that_needs_no_insertions_is_ready_and_leaves_no_instruction() {
        let mut tables = tables();
        let cx = Context::from_waker(Waker::noop());
        let stream = stream(1);
        assert!(matches!(
            tables.poll_section_ready(&mut Some(cx.waker().clone()), stream, prefix(0)),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(tables.blocked_streams(), 0);
        // Nothing is acknowledged: the section is not read yet.
        assert_eq!(tables.poll_instruction_octets(&cx), Poll::Pending);
    }

    #[test]
    fn a_section_that_needs_insertions_the_table_lacks_waits_until_they_arrive() {
        let mut tables = tables();
        let cx = Context::from_waker(Waker::noop());
        // Encoded Insert Count 2: a Required Insert Count of 1.
        assert!(
            tables
                .poll_section_ready(&mut Some(cx.waker().clone()), stream(1), prefix(2))
                .is_pending()
        );
        assert_eq!(tables.blocked_streams(), 1);
        // The same stream, polled again, is the same blocked stream.
        assert!(
            tables
                .poll_section_ready(&mut Some(cx.waker().clone()), stream(1), prefix(2))
                .is_pending()
        );
        assert_eq!(tables.blocked_streams(), 1);
        insert_entry(&mut tables);
        assert!(matches!(
            tables.poll_section_ready(&mut Some(cx.waker().clone()), stream(1), prefix(2)),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(tables.blocked_streams(), 0, "it is not blocked any more");
        // Being ready is no acknowledgment: that is for the section read.
        assert_eq!(tables.poll_instruction_octets(&cx), Poll::Ready(vec![0x01]));
    }

    #[test]
    fn a_prefix_that_no_table_gives_fails_the_connection_and_blocks_nothing() {
        let mut tables = tables();
        let cx = Context::from_waker(Waker::noop());
        // Over twice the number of entries the maximum capacity holds.
        let read = tables.poll_section_ready(&mut Some(cx.waker().clone()), stream(1), prefix(300));
        assert!(matches!(
            read,
            Poll::Ready(Err(DecodeFailure::Decompression(_)))
        ));
        assert_eq!(tables.blocked_streams(), 0);
    }

    #[test]
    fn a_prefix_beyond_the_blocked_streams_the_setting_allows_fails_the_connection() {
        let mut tables = tables();
        let cx = Context::from_waker(Waker::noop());
        let maximum = u32::try_from(crate::MAXIMUM_BLOCKED_STREAMS.get()).unwrap();
        for number in 0..maximum {
            assert!(
                tables
                    .poll_section_ready(&mut Some(cx.waker().clone()), stream(number), prefix(2))
                    .is_pending()
            );
        }
        let read =
            tables.poll_section_ready(&mut Some(cx.waker().clone()), stream(maximum), prefix(2));
        assert!(matches!(
            read,
            Poll::Ready(Err(DecodeFailure::TooManyBlockedStreams { .. }))
        ));
    }

    #[test]
    fn no_more_streams_than_the_setting_say_are_blocked() {
        let mut tables = tables();
        let mut closing = Closing::default();
        let maximum = u32::try_from(crate::MAXIMUM_BLOCKED_STREAMS.get()).unwrap();
        for number in 0..maximum {
            assert_eq!(
                poll(&mut tables, &mut closing, stream(number)),
                Poll::Pending
            );
        }
        // A stream that is blocked again is the same one.
        assert_eq!(poll(&mut tables, &mut closing, stream(0)), Poll::Pending);
        assert_eq!(
            poll(&mut tables, &mut closing, stream(maximum)),
            Poll::Ready(false)
        );
        // Giving a stream up, or reading its section, makes room.
        tables.cancel_stream(&mut closing, stream(0));
        assert_eq!(
            poll(&mut tables, &mut closing, stream(maximum)),
            Poll::Pending
        );
    }

    #[test]
    fn instructions_that_wait_beyond_the_limit_fail_the_connection_with_h3_excessive_load() {
        // Busy writer: cancellations beyond the limit fail the connection.
        let mut busy = tables();
        let mut closing = Closing::default();
        for number in 0..crate::MAXIMUM_PENDING_DECODER_INSTRUCTIONS {
            busy.cancel_stream(&mut closing, stream(u32::try_from(number).unwrap()));
        }
        assert_eq!(closing.reason, None);
        busy.cancel_stream(&mut closing, stream(5000));
        let Some(CloseReason::Failure(error)) = closing.reason else {
            panic!("the connection fails");
        };
        assert_eq!(
            error,
            ConnectionError::QpackDecoderBacklog {
                limit: crate::MAXIMUM_PENDING_DECODER_INSTRUCTIONS
            }
        );
        assert_eq!(error.code(), ErrorCode::H3_EXCESSIVE_LOAD);

        // Waiting writer: a local burst of cancellations does not fail the
        // connection, while peer-driven acknowledgments remain bounded.
        let mut waiting = tables();
        let cx = Context::from_waker(Waker::noop());
        assert!(waiting.poll_instruction_octets(&cx).is_pending());
        let mut closing = Closing::default();
        for number in 0..=crate::MAXIMUM_PENDING_DECODER_INSTRUCTIONS {
            waiting.cancel_stream(&mut closing, stream(u32::try_from(number).unwrap()));
        }
        assert_eq!(closing.reason, None);
        for number in 0..crate::MAXIMUM_PENDING_DECODER_INSTRUCTIONS {
            waiting.finish_read(&mut closing, stream(u32::try_from(number).unwrap()), 1);
        }
        assert_eq!(closing.reason, None);
        waiting.finish_read(&mut closing, stream(5000), 1);
        let Some(CloseReason::Failure(error)) = closing.reason else {
            panic!("the connection fails on acknowledgment backlog");
        };
        assert_eq!(
            error,
            ConnectionError::QpackDecoderBacklog {
                limit: crate::MAXIMUM_PENDING_DECODER_INSTRUCTIONS
            }
        );
        assert_eq!(error.code(), ErrorCode::H3_EXCESSIVE_LOAD);
    }
}
