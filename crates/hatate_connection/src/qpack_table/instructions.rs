//! The instructions of this endpoint's decoder that wait to be written to
//! the QPACK decoder stream ([RFC 9204 §4.4]).
//!
//! What the decoder tells the encoder is queued here by the readers of the
//! request streams and written by the call that owns the stream. Insert Count
//! Increment is not queued: it is made when the instructions are taken, from
//! the insertions the encoder has not been told of.
//!
//! Waking the writer does not free queue space. Each batch takes at most
//! the queue limit plus one Insert Count Increment. While the writer sends
//! that batch, at most another queue's worth of instructions can accumulate.
//!
//! [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
use alloc::{collections::VecDeque, vec::Vec};
use core::{
    num::NonZeroU64,
    task::{Context, Poll, Waker},
};

use hatate_qpack::{
    decoder_instruction::{
        DecoderInstruction, DecoderStream, DecoderStreamLimits, EncodeDecoderInstructionError,
        Increment, InsertCountIncrement, SectionAcknowledgment, StreamCancellation,
        StreamId as InstructionStreamId,
    },
    integer::PrefixedField,
};
use nitori_call::{ReceiverAccess, call};
use nitori_io::{Value, Write};
use snafu::Snafu;

use crate::{quic::StreamId, wakes::Wakes};

/// The decoder instruction queue is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("more than {maximum} decoder instructions wait to be written"))]
pub(crate) struct DecoderBacklogError {
    /// The most instructions that may wait.
    pub(crate) maximum: usize,
}

/// How many instructions the queue keeps room for while it is empty. The end of
/// many streams at once does not keep the room for all of their instructions.
const KEPT_ROOM: usize = 32;

/// An instruction that waits to be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Queued {
    /// A Section Acknowledgment for a field section with the Required Insert
    /// Count that is given ([RFC 9204 §4.4.1]).
    ///
    /// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
    Acknowledgment {
        stream: StreamId,
        required_insert_count: u64,
    },
    /// A Stream Cancellation ([RFC 9204 §4.4.2]).
    ///
    /// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
    Cancellation { stream: StreamId },
}

/// Where the call that writes the instructions is.
#[derive(Debug)]
enum Writer {
    /// It has not opened the stream, or it has taken the octets of the
    /// instructions and has not finished writing them: the peer may be
    /// holding it up.
    Busy,
    /// It waits for instructions, and takes the ones queued at its next
    /// turn; the waker is there until it is woken.
    Waiting(Option<Waker>),
}

/// The instructions of the decoder that wait to be written, and how many
/// insertions the encoder has been told of.
#[derive(Debug)]
pub(crate) struct DecoderInstructions {
    maximum: usize,
    queue: VecDeque<Queued>,
    /// Number of queued Section Acknowledgments, bounded in every writer state
    /// because peer-sent field sections drive them.
    acknowledgments: usize,
    /// The Known Received Count the peer's encoder has from this decoder: the
    /// insertions that the Insert Count Increments written so far, and the
    /// Section Acknowledgments, count ([RFC 9204 §2.1.4]).
    ///
    /// [RFC 9204 §2.1.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.4
    told: u64,
    /// The call that writes the instructions.
    writer: Writer,
    wakes: Wakes,
}

impl DecoderInstructions {
    /// Starts with room for at most `maximum` pending instructions.
    /// The call that writes starts busy, for it has the stream to open.
    pub(crate) const fn new(maximum: usize, wakes: Wakes) -> Self {
        Self {
            maximum,
            queue: VecDeque::new(),
            acknowledgments: 0,
            told: 0,
            writer: Writer::Busy,
            wakes,
        }
    }

    /// Queues the Section Acknowledgment for a field section on `stream`
    /// whose Required Insert Count is not 0 ([RFC 9204 §4.4.1]).
    ///
    /// Bounded in every writer state so peer-driven dynamic-table sections
    /// cannot grow the backlog unboundedly while the writer is waiting to run.
    ///
    /// # Errors
    ///
    /// [`DecoderBacklogError`], when too many instructions wait.
    ///
    /// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
    pub(crate) fn acknowledge(
        &mut self,
        stream: StreamId,
        required_insert_count: u64,
    ) -> Result<(), DecoderBacklogError> {
        if self.acknowledgments >= self.maximum
            || (matches!(self.writer, Writer::Busy) && self.queue.len() >= self.maximum)
        {
            return Err(DecoderBacklogError {
                maximum: self.maximum,
            });
        }
        self.acknowledgments += 1;
        self.queue.push_back(Queued::Acknowledgment {
            stream,
            required_insert_count,
        });
        self.wake();
        Ok(())
    }

    /// Queues the Stream Cancellation for `stream`, whose reading was
    /// stopped or which was reset ([RFC 9204 §4.4.2]).
    ///
    /// Bounded only while the writer is held up (`Writer::Busy`), so a local
    /// burst of dropped readers before the driver polls next does not fail a
    /// healthy connection with `H3_EXCESSIVE_LOAD`.
    ///
    /// # Errors
    ///
    /// [`DecoderBacklogError`], when the write is held up and too many
    /// instructions wait.
    ///
    /// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
    pub(crate) fn cancel(&mut self, stream: StreamId) -> Result<(), DecoderBacklogError> {
        if matches!(self.writer, Writer::Busy) && self.queue.len() >= self.maximum {
            return Err(DecoderBacklogError {
                maximum: self.maximum,
            });
        }
        self.queue.push_back(Queued::Cancellation { stream });
        self.wake();
        Ok(())
    }

    pub(super) const fn wakes_mut(&mut self) -> &mut Wakes {
        &mut self.wakes
    }

    /// Wakes the call that writes: there is something to write, or there may
    /// be, as the table received insertions.
    pub(crate) fn wake(&mut self) {
        if let Writer::Waiting(waker) = &mut self.writer
            && let Some(waker) = waker.take()
        {
            self.wakes.wake_call(waker);
        }
    }

    /// The call that writes is done with the octets it took: it is not held
    /// up any more, and the instructions queued since are taken at its next
    /// turn.
    pub(crate) fn finish_write(&mut self) {
        self.writer = Writer::Waiting(None);
    }

    /// The octets of the instructions to write next, once there are any: the
    /// queued ones in order, and then an Insert Count Increment for the
    /// `inserted` insertions of the table that the encoder was not told of
    /// ([RFC 9204 §4.4.3]).
    ///
    /// The octets are taken for a write that is held up until
    /// [`finish_write`](Self::finish_write); the instructions queued meanwhile
    /// are limited.
    ///
    /// [RFC 9204 §4.4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.3
    pub(crate) fn poll_octets(&mut self, cx: &Context<'_>, inserted: u64) -> Poll<Vec<u8>> {
        let mut instructions = Vec::with_capacity(self.queue.len() + 1);
        for queued in self.queue.drain(..) {
            instructions.push(match queued {
                Queued::Acknowledgment {
                    stream,
                    required_insert_count,
                } => {
                    // A section acknowledged raises what the encoder knows to
                    // the insertions it required (§4.4.1).
                    self.told = self.told.max(required_insert_count);
                    DecoderInstruction::SectionAcknowledgment(SectionAcknowledgment {
                        stream_id: plain(PrefixedField::shortest(instruction_stream(stream))),
                    })
                }
                Queued::Cancellation { stream } => {
                    DecoderInstruction::StreamCancellation(StreamCancellation {
                        stream_id: plain(PrefixedField::shortest(instruction_stream(stream))),
                    })
                }
            });
        }
        self.acknowledgments = 0;
        self.queue.shrink_to(KEPT_ROOM);
        if let Some(untold) = inserted.checked_sub(self.told).and_then(NonZeroU64::new) {
            self.told = inserted;
            instructions.push(DecoderInstruction::InsertCountIncrement(
                InsertCountIncrement {
                    increment: plain(PrefixedField::shortest(Increment::new(untold))),
                },
            ));
        }
        if instructions.is_empty() {
            match &mut self.writer {
                Writer::Waiting(Some(waker)) => waker.clone_from(cx.waker()),
                writer => *writer = Writer::Waiting(Some(cx.waker().clone())),
            }
            return Poll::Pending;
        }
        self.writer = Writer::Busy;
        let mut octets = Vec::new();
        octets
            .sync_write_instructions_unpin(instructions)
            .expect("a vector takes every instruction");
        Poll::Ready(octets)
    }
}

/// A field of an instruction without metadata.
const fn plain<V>(value: V) -> Value<V, ()> {
    Value {
        value,
        metadata: (),
    }
}

/// `stream` as the instructions carry it.
fn instruction_stream(stream: StreamId) -> InstructionStreamId {
    InstructionStreamId::new(stream.get())
}

/// Writes the instructions one after the other.
#[call(sync)]
async fn write_instructions<G: Write<(), Report = ()>, A: ReceiverAccess<Family = G>>(
    io: &mut A,
    instructions: Vec<DecoderInstruction>,
) -> Result<(), EncodeDecoderInstructionError<G::Error>> {
    let mut stream = DecoderStream::new(io, DecoderStreamLimits::default());
    for instruction in instructions {
        stream.write_instruction(instruction).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use sakuya_var_int::VarInt;

    use super::*;

    fn stream(number: u32) -> StreamId {
        StreamId::new(VarInt::from_u32(number))
    }

    fn octets(instructions: &mut DecoderInstructions, inserted: u64) -> Option<Vec<u8>> {
        match instructions.poll_octets(&Context::from_waker(Waker::noop()), inserted) {
            Poll::Ready(octets) => Some(octets),
            Poll::Pending => None,
        }
    }

    #[test]
    fn nothing_is_written_while_nothing_is_queued_or_inserted() {
        let mut instructions = DecoderInstructions::new(8, Wakes::default());
        assert_eq!(octets(&mut instructions, 0), None);
    }

    #[test]
    fn the_queued_instructions_are_written_in_order() {
        let mut instructions = DecoderInstructions::new(8, Wakes::default());
        instructions.acknowledge(stream(4), 1).unwrap();
        instructions.cancel(stream(8)).unwrap();
        // RFC 9204 Appendix B.2 and B.4: acknowledge stream 4, cancel stream 8;
        // the insertion that the acknowledgment counts is not told again.
        assert_eq!(octets(&mut instructions, 1), Some(vec![0x84, 0x48]));
        assert_eq!(octets(&mut instructions, 1), None);
    }

    #[test]
    fn the_insertions_the_encoder_was_not_told_of_are_an_increment() {
        let mut instructions = DecoderInstructions::new(8, Wakes::default());
        assert_eq!(octets(&mut instructions, 2), Some(vec![0x02]));
        assert_eq!(octets(&mut instructions, 2), None);
        assert_eq!(octets(&mut instructions, 5), Some(vec![0x03]));
    }

    #[test]
    fn an_acknowledgment_counts_the_insertions_it_required() {
        let mut instructions = DecoderInstructions::new(8, Wakes::default());
        instructions.acknowledge(stream(0), 3).unwrap();
        // Three of the four insertions are told by the acknowledgment.
        assert_eq!(octets(&mut instructions, 4), Some(vec![0x80, 0x01]));
    }

    #[test]
    fn more_instructions_than_the_maximum_do_not_queue_while_the_write_is_held_up() {
        let mut instructions = DecoderInstructions::new(2, Wakes::default());
        instructions.cancel(stream(0)).unwrap();
        instructions.cancel(stream(4)).unwrap();
        assert_eq!(
            instructions.cancel(stream(8)),
            Err(DecoderBacklogError { maximum: 2 })
        );
        assert_eq!(octets(&mut instructions, 0), Some(vec![0x40, 0x44]));
        // The octets that were taken are not written yet: the two that
        // queue meanwhile fill the queue.
        instructions.cancel(stream(8)).unwrap();
        instructions.cancel(stream(12)).unwrap();
        assert_eq!(
            instructions.cancel(stream(16)),
            Err(DecoderBacklogError { maximum: 2 })
        );
        instructions.finish_write();
        assert_eq!(octets(&mut instructions, 0), Some(vec![0x48, 0x4c]));
    }

    #[test]
    fn waking_the_writer_still_bounds_acknowledgments_but_allows_local_cancellation_bursts() {
        let mut instructions = DecoderInstructions::new(2, Wakes::default());
        assert_eq!(octets(&mut instructions, 0), None);
        assert!(matches!(instructions.writer, Writer::Waiting(Some(_))));
        // Local cancellation bursts are not capped while the writer is waiting.
        instructions.cancel(stream(0)).unwrap();
        assert!(matches!(instructions.writer, Writer::Waiting(None)));
        instructions.cancel(stream(4)).unwrap();
        instructions.cancel(stream(8)).unwrap();
        // Peer-driven section acknowledgments remain capped even while waiting.
        instructions.acknowledge(stream(12), 1).unwrap();
        instructions.acknowledge(stream(16), 2).unwrap();
        assert_eq!(
            instructions.acknowledge(stream(20), 3),
            Err(DecoderBacklogError { maximum: 2 })
        );
        assert_eq!(
            octets(&mut instructions, 2),
            Some(vec![0x40, 0x44, 0x48, 0x8c, 0x90])
        );
        instructions.finish_write();
        instructions.acknowledge(stream(20), 3).unwrap();
        assert_eq!(octets(&mut instructions, 3), Some(vec![0x94]));
    }

    #[test]
    fn a_zero_limit_rejects_before_taking_the_waiting_waker() {
        let mut instructions = DecoderInstructions::new(0, Wakes::default());
        assert_eq!(octets(&mut instructions, 0), None);
        assert_eq!(
            instructions.acknowledge(stream(0), 1),
            Err(DecoderBacklogError { maximum: 0 })
        );
        assert!(matches!(instructions.writer, Writer::Waiting(Some(_))));
        assert!(instructions.queue.is_empty());
    }

    #[test]
    fn the_room_of_many_instructions_is_let_go_of_once_they_are_taken() {
        let mut instructions = DecoderInstructions::new(1000, Wakes::default());
        assert_eq!(octets(&mut instructions, 0), None);
        for number in 0..1000 {
            instructions.cancel(stream(number * 4)).unwrap();
        }
        assert!(octets(&mut instructions, 0).is_some());
        assert!(instructions.queue.capacity() <= 2 * KEPT_ROOM);
    }

    #[test]
    fn the_stream_that_is_yet_to_be_opened_holds_up_the_write() {
        let mut instructions = DecoderInstructions::new(2, Wakes::default());
        instructions.cancel(stream(0)).unwrap();
        instructions.cancel(stream(4)).unwrap();
        assert!(instructions.cancel(stream(8)).is_err());
    }
}
