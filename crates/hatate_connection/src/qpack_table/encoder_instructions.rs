//! The instructions of this endpoint's encoder that wait to be written to
//! the QPACK encoder stream ([RFC 9204 §4.3]).
//!
//! Unlike the decoder stream, the encoder instruction buffer uses single
//! in-flight batch backpressure: [`can_insert`](EncoderInstructions::can_insert)
//! returns `true` only when the encoder stream is open, not currently writing a
//! previous batch, and has no unsent bytes queued. When it returns `false`,
//! new field sections fall back to literal / static / known-received entries
//! without growing an unbounded queue or deadlocking on QUIC stream flow
//! control.
//!
//! This batch does not query QUIC stream flow-control credit directly (an
//! intentional deviation from the [RFC 9204 §2.1.3] SHOULD) because
//! [`QuicLayer`](crate::quic::QuicLayer) does not yet expose an API to query or
//! reserve flow-control credit; single in-flight batch backpressure together
//! with `EncoderStreamLimits` bounds queued instructions and prevents
//! unbounded buffering or flow-control deadlock.
//!
//! [RFC 9204 §2.1.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.3
//! [RFC 9204 §4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3
use alloc::vec::Vec;
use core::task::{Context, Poll, Waker};

use hatate_qpack::{
    encoder_instruction::{
        EncodeEncoderInstructionError, EncoderInstruction, EncoderStream, EncoderStreamLimits,
        SetDynamicTableCapacity,
    },
    integer::{PrefixedField, PrefixedInt},
};
use nitori_call::{ReceiverAccess, call};
use nitori_io::{Value, Write, calls::WriteAllError};
use sakuya_var_int::VarInt;

/// Where the call that writes encoder instructions is.
#[derive(Debug)]
enum Writer {
    /// The encoder stream has not been opened yet, or the writer call has
    /// taken a batch of octets and has not finished writing it.
    Busy,
    /// The writer call is idle and waits for octets; the waker is kept until
    /// woken.
    Waiting(Option<Waker>),
}

/// Pending encoder instruction octets and flow-control backpressure state for
/// this endpoint's QPACK encoder stream.
#[derive(Debug)]
pub(crate) struct EncoderInstructions {
    pending: Vec<u8>,
    writer: Writer,
}

impl EncoderInstructions {
    /// Creates an empty instruction queue whose writer starts busy until the
    /// encoder stream has been opened and its stream type written.
    pub(crate) const fn new() -> Self {
        Self {
            pending: Vec::new(),
            writer: Writer::Busy,
        }
    }

    /// Whether a new field section may emit dynamic table insertions without
    /// piling up behind an unopened stream or an in-flight write.
    pub(crate) fn can_insert(&self) -> bool {
        matches!(self.writer, Writer::Waiting(_)) && self.pending.is_empty()
    }

    /// Encodes a `SetDynamicTableCapacity` instruction for `capacity` and
    /// queues it to be written to the encoder stream.
    pub(crate) fn push_capacity(&mut self, capacity: VarInt) {
        let instruction: EncoderInstruction<&[u8], &[u8], ()> =
            EncoderInstruction::SetDynamicTableCapacity(SetDynamicTableCapacity {
                capacity: Value {
                    value: PrefixedField::shortest(PrefixedInt::from(capacity.get())),
                    metadata: (),
                },
            });
        // SetDynamicTableCapacity has one prefixed integer and no literals, so
        // default limits always accommodate it and a Vec<u8> write never fails.
        self.pending
            .sync_write_encoder_instruction_unpin(
                instruction,
                EncoderStreamLimits::for_table_capacity(capacity),
            )
            .expect("SetDynamicTableCapacity fits its limits and Vec takes every byte");
        self.wake();
    }

    /// Appends a batch of encoded encoder instruction octets and wakes the
    /// writer task if it is waiting.
    pub(crate) fn push_batch(&mut self, octets: Vec<u8>) {
        if octets.is_empty() {
            return;
        }
        if self.pending.is_empty() {
            self.pending = octets;
        } else {
            self.pending.extend_from_slice(&octets);
        }
        self.wake();
    }

    /// Wakes the writer task if it is waiting for octets.
    pub(crate) fn wake(&mut self) {
        if let Writer::Waiting(waker) = &mut self.writer
            && let Some(waker) = waker.take()
        {
            waker.wake();
        }
    }

    /// Returns the next batch of encoder instruction octets to write, marking
    /// the writer busy until [`finish_write`](Self::finish_write) is called.
    pub(crate) fn poll_octets(&mut self, cx: &Context<'_>) -> Poll<Vec<u8>> {
        if !self.pending.is_empty() {
            self.writer = Writer::Busy;
            return Poll::Ready(core::mem::take(&mut self.pending));
        }
        match &mut self.writer {
            Writer::Waiting(Some(waker)) => waker.clone_from(cx.waker()),
            writer => *writer = Writer::Waiting(Some(cx.waker().clone())),
        }
        Poll::Pending
    }

    /// Marks the current write complete so [`can_insert`](Self::can_insert)
    /// may allow the next batch.
    pub(crate) fn finish_write(&mut self) {
        self.writer = Writer::Waiting(None);
    }
}

/// Encodes one `EncoderInstruction` into `octets` within `limits`.
#[call(sync)]
pub(super) async fn write_encoder_instruction<
    G: Write<(), Report = ()>,
    A: ReceiverAccess<Family = G>,
>(
    io: &mut A,
    instruction: EncoderInstruction<&[u8], &[u8], ()>,
    limits: EncoderStreamLimits,
) -> Result<(), EncodeEncoderInstructionError<G::Error, WriteAllError<G::Error>>> {
    let mut stream = EncoderStream::new(io, limits);
    stream.write_instruction(instruction).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use alloc::vec;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct CountWake(AtomicUsize);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn backpressure_gates_can_insert_and_wakes_on_push() {
        let mut instr = EncoderInstructions::new();
        assert!(!instr.can_insert(), "starts busy before stream opens");

        // Opening stream completes initial stream type write.
        instr.finish_write();
        assert!(instr.can_insert());

        // Polling when empty parks the writer and preserves can_insert.
        let wakes = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let cx = Context::from_waker(&waker);
        assert_eq!(instr.poll_octets(&cx), Poll::Pending);
        assert!(instr.can_insert());

        // Pushing a batch wakes the writer and blocks further inserts until written.
        instr.push_batch(vec![0x41, b'x', 0x00]);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(!instr.can_insert(), "pending bytes block new inserts");

        assert_eq!(instr.poll_octets(&cx), Poll::Ready(vec![0x41, b'x', 0x00]));
        assert!(!instr.can_insert(), "in-flight write blocks new inserts");

        instr.finish_write();
        assert!(instr.can_insert());
    }

    #[test]
    fn capacity_pushed_before_stream_opens_is_taken_when_stream_opens() {
        let mut instr = EncoderInstructions::new();
        instr.push_capacity(VarInt::from_u32(220));
        assert!(!instr.can_insert());

        let waker = Waker::noop();
        let cx = Context::from_waker(waker);
        // Opening stream calls finish_write(), then poll_octets() takes SetDynamicTableCapacity(220).
        instr.finish_write();
        assert!(!instr.can_insert());
        assert_eq!(instr.poll_octets(&cx), Poll::Ready(vec![0x3f, 0xbd, 0x01]));
        instr.finish_write();
        assert!(instr.can_insert());
    }

    #[test]
    fn empty_batch_does_not_wake_or_block() {
        let mut instr = EncoderInstructions::new();
        instr.finish_write();
        let wakes = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let cx = Context::from_waker(&waker);
        assert_eq!(instr.poll_octets(&cx), Poll::Pending);

        instr.push_batch(Vec::new());
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        assert!(instr.can_insert());
    }
}
