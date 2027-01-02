//! QPACK encoder stream boundaries, interruption and recovery of the underlying I/O.
#![feature(impl_trait_in_assoc_type)]
mod common;

use common::{Flaky, PausingSink, Trickle, encoder_stream, next_encoder, plain};
use core::fmt::Debug;
use hatate_qpack::{
    encoder_instruction::{
        DecodeEncoderInstructionError as StartError, DecodeLiteralError, Duplicate,
        EncodeEncoderInstructionError, EncoderInstruction as E, EncoderStream, EncoderStreamLimits,
        SetDynamicTableCapacity,
    },
    instruction::WireLimitError,
    integer::{PrefixedField, PrefixedInt},
};
use nitori_call::{ReceiverAccess, call};
use nitori_io::prelude::*;

fn capacity_of<S, H>(instruction: &E<S, H>) -> Option<u64> {
    match instruction {
        E::SetDynamicTableCapacity(SetDynamicTableCapacity { capacity }) => {
            Some(capacity.value.value().get())
        }
        _ => None,
    }
}

#[call(sync)]
async fn zero_budget<F: ReadChunk<Metadata = ()>>(io: &mut impl ReceiverAccess<Family = F>)
where
    <F as Read>::Error: Debug,
{
    let mut reader = encoder_stream(io);
    assert!(matches!(
        next_encoder(&mut reader, 0, 0).await,
        Err(StartError::Prefix {
            source: hatate_qpack::instruction::OctetError::WireLimit { .. }
        })
    ));
    // The failed call read nothing and left the stream at the boundary: with
    // a limit that admits it, the instruction is read.
    assert!(next_encoder(&mut reader, 1, 0).await.is_ok());
}

#[test]
fn zero_budget_failure_leaves_the_stream_at_the_boundary() {
    let mut input = &[2, 0x20][..];
    input.sync_zero_budget_unpin();
    assert_eq!(input, [0x20]);
}

/// Drops the call after `polls` pending polls, then asks again: the
/// capacity the next instruction sets, or `None` if the stream was left
/// interrupted.
#[call(sync)]
async fn dropped_start<F: ReadChunk<Metadata = ()>>(
    io: &mut impl ReceiverAccess<Family = F>,
    polls: usize,
) -> Option<u64>
where
    <F as Read>::Error: Debug,
{
    use core::{
        future::{Future, poll_fn},
        pin::pin,
        task::Poll,
    };
    let mut reader = encoder_stream(io);
    {
        let mut first = pin!(next_encoder(&mut reader, 8, 8));
        poll_fn(|cx| {
            for _ in 0..polls {
                assert!(first.as_mut().poll(cx).is_pending());
            }
            Poll::Ready(())
        })
        .await;
    }
    match next_encoder(&mut reader, 8, 8).await {
        Ok(Some(instruction)) => {
            Some(capacity_of(&instruction).expect("the next instruction is a capacity"))
        }
        Err(StartError::Interrupted) => None,
        _ => panic!("the next instruction was not a capacity or an interruption"),
    }
}

#[test]
fn dropped_call_before_the_first_octet_leaves_the_stream_at_the_boundary() {
    use core::{
        future::Future,
        pin::{Pin, pin},
        task::{Context, Poll, Waker},
    };
    use nitori_call::CallExecutor;

    let read_after = |polls| {
        let mut host = Trickle {
            rest: &[0x3f, 0xbd, 0x01, 0x20],
            waiting: false,
        };
        let mut call = pin!(CallExecutor::execute(
            Pin::new(&mut host),
            DroppedStart::new(polls)
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..64 {
            if let Poll::Ready(value) = call.as_mut().poll(&mut cx) {
                return value;
            }
        }
        panic!("the call did not finish");
    };
    // No poll, or one in which the opcode has not arrived: nothing was read,
    // so the next call reads the instruction as if the first had not been
    // made.
    assert_eq!(read_after(0), Some(220));
    assert_eq!(read_after(1), Some(220));
    // Once the opcode is consumed, a dropped call leaves the stream
    // interrupted.
    for polls in [2, 3] {
        assert_eq!(read_after(polls), None, "{polls}");
    }
}

/// What each of `count` successive instructions came to.
#[call(sync)]
async fn walk<F: ReadChunk<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
    count: usize,
) -> Vec<&'static str> {
    let mut stream = encoder_stream(io);
    let mut outcomes = Vec::new();
    for _ in 0..count {
        outcomes.push(match next_encoder(&mut stream, 64, 64).await {
            Ok(None) => "end",
            Ok(Some(E::SetDynamicTableCapacity(SetDynamicTableCapacity { .. }))) => "capacity",
            Ok(Some(E::Duplicate(Duplicate { .. }))) => "duplicate",
            Ok(Some(_)) => "insertion",
            Err(StartError::Interrupted) => "interrupted",
            Err(_) => "error",
        });
    }
    outcomes
}

#[test]
fn stream_ending_at_a_boundary_gives_none() {
    let mut empty = &[][..];
    assert_eq!(empty.sync_walk_unpin(2), ["end", "end"]);
    // Instructions and then the end.
    let mut input = &[0x02, 0x3f, 0xbd, 0x01][..];
    assert_eq!(
        input.sync_walk_unpin(4),
        ["duplicate", "capacity", "end", "end"]
    );
    assert!(input.is_empty());
}

#[test]
fn unfinished_failed_or_truncated_instruction_interrupts_the_stream() {
    // The end inside a number: an error, not the end.
    let mut input = &[0x02, 0x3f][..];
    assert_eq!(
        input.sync_walk_unpin(4),
        ["duplicate", "error", "interrupted", "interrupted"]
    );
    // The end inside the value of an insertion: the insertion is read
    // whole or not at all.
    let mut input = &[0x41, b'x', 0x02, b'y'][..];
    assert_eq!(
        input.sync_walk_unpin(3),
        ["error", "interrupted", "interrupted"]
    );
    assert!(input.is_empty());
    // A whole insertion is one instruction.
    let mut input = &[0x41, b'x', 0x01, b'y', 0x02][..];
    assert_eq!(input.sync_walk_unpin(3), ["insertion", "duplicate", "end"]);
}

#[call(sync)]
async fn handed_back<F: ReadChunk<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
) -> [&'static str; 4] {
    let mut stream = encoder_stream(io);
    let first = match next_encoder(&mut stream, 64, 64).await {
        Ok(Some(E::Duplicate(Duplicate { index }))) if index.value.value().get() == 2 => {
            "duplicate"
        }
        _ => "other",
    };
    let mut stream = encoder_stream(stream.into_io());
    // This one fails on its wire limit after its first octet; the
    // interrupted stream still gives the access back.
    let second = match next_encoder(&mut stream, 1, 0).await {
        Err(StartError::Capacity { .. }) => "limit error",
        _ => "other",
    };
    let third = match next_encoder(&mut stream, 64, 64).await {
        Err(StartError::Interrupted) => "interrupted",
        _ => "other",
    };
    let mut stream = encoder_stream(stream.into_io());
    let fourth = match next_encoder(&mut stream, 64, 64).await {
        Ok(Some(instruction)) if capacity_of(&instruction) == Some(32) => "capacity",
        _ => "other",
    };
    [first, second, third, fourth]
}

#[test]
fn into_io_gives_back_the_access_at_the_cursor() {
    let mut input = &[0x02, 0x3f, 0x3f, 0x01][..];
    assert_eq!(
        input.sync_handed_back_unpin(),
        ["duplicate", "limit error", "interrupted", "capacity"]
    );
    assert!(input.is_empty());
}

#[call(sync)]
async fn short_insertion<F: ReadChunk<Metadata = ()>>(
    io: &mut impl ReceiverAccess<Family = F>,
    limit: usize,
) -> u128 {
    let mut reader = encoder_stream(io);
    let source: WireLimitError = match next_encoder(&mut reader, limit, usize::MAX).await {
        // Found from the index of a name reference.
        Err(StartError::WireLimit { source }) => source,
        // Found from the length of a literal name.
        Err(StartError::Name {
            source: DecodeLiteralError::WireLimit { source },
        }) => source,
        _ => panic!("expected the known minimum insertion size to exceed the limit"),
    };
    assert_eq!(source.limit(), limit);
    source.required()
}

#[test]
fn reject_impossible_insertions_at_the_first_decisive_octet() {
    // Each tuple specifies the first decisive prefix, unconsumed bytes,
    // maximum wire size, and minimum size known from just that prefix.
    let cases: &[(&[u8], &[u8], usize, u128)] = &[
        (&[0x41], b"x\0", 2, 3),             // raw literal name
        (&[0x61], &[0x1f, 0], 2, 3),         // Huffman literal name
        (&[0x80], &[0], 1, 2),               // dynamic name reference
        (&[0xc1], &[0], 1, 2),               // static name reference
        (&[0xff], &[0, 0], 2, 3),            // index needs another digit
        (&[0xbf, 0x80], &[0, 0], 3, 4),      // nonminimal, still incomplete
        (&[0x5f], &[0, b'x'], 33, 34),       // name length is already >= 31
        (&[0x7f, 0x82], &[0, 0x1f], 36, 37), // >= 33 octets, still needs a digit
        (&[0x5f, 4], b"x", 37, 38),          // full length 35 now known
    ];
    for &(prefix, tail, limit, required) in cases {
        let input = [prefix, tail].concat();
        let mut src = input.as_slice();
        assert_eq!(src.sync_short_insertion_unpin(limit), required);
        assert_eq!(src, tail);
    }
}

/// Writes Set Dynamic Table Capacity 220, in one octet more than it needs
/// (four), drops the write after `polls` pending polls, then writes
/// Duplicate 0: whether that was written.
#[call(sync)]
async fn dropped_write<G: Write<(), Report = ()>>(
    io: &mut impl ReceiverAccess<Family = G>,
    polls: usize,
) -> bool
where
    <G as Write<()>>::Error: Debug,
{
    use core::{
        future::{Future, poll_fn},
        pin::pin,
        task::Poll,
    };
    let mut writer = EncoderStream::new(io, EncoderStreamLimits::default());
    let capacity = PrefixedField::new::<5>(PrefixedInt::from(220u8), 1).unwrap();
    {
        let first: E<&[u8], &[u8]> = E::SetDynamicTableCapacity(SetDynamicTableCapacity {
            capacity: plain(capacity),
        });
        let mut write = pin!(writer.write_instruction(first));
        poll_fn(|cx| {
            for _ in 0..polls {
                assert!(write.as_mut().poll(cx).is_pending());
            }
            Poll::Ready(())
        })
        .await;
    }
    let second: E<&[u8], &[u8]> = E::Duplicate(Duplicate {
        index: plain(PrefixedField::shortest(PrefixedInt::ZERO)),
    });
    match writer.write_instruction(second).await {
        Ok(_) => true,
        Err(EncodeEncoderInstructionError::Interrupted) => false,
        Err(other) => panic!("{other:?}"),
    }
}

#[test]
fn an_interrupted_write_takes_precedence_over_a_new_wire_limit() {
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use nitori_call::OnReceiver;

    let mut stream = EncoderStream::new(PausingSink::default(), EncoderStreamLimits::default());
    let mut cx = Context::from_waker(Waker::noop());
    let instruction = || SetDynamicTableCapacity {
        capacity: plain(PrefixedField::shortest(PrefixedInt::from(220u8))),
    };
    {
        let mut first = pin!(stream.write_instruction::<_, OnReceiver>(instruction()));
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(first.as_mut().poll(&mut cx).is_pending());
    }
    // No new instruction can start, even one that would itself be rejected
    // before writing any bytes.
    stream.set_limits(EncoderStreamLimits {
        max_wire_len: 0,
        max_decoded_len: 0,
    });
    assert!(matches!(
        pin!(stream.write_instruction::<_, OnReceiver>(instruction())).poll(&mut cx),
        Poll::Ready(Err(EncodeEncoderInstructionError::Interrupted))
    ));
    assert_eq!(stream.into_io().wire, [0x3f]);
}

#[test]
fn dropped_write_before_the_first_octet_leaves_the_stream_at_the_boundary() {
    use core::{
        future::Future,
        pin::{Pin, pin},
        task::{Context, Poll, Waker},
    };
    use nitori_call::CallExecutor;

    let write_after = |polls| {
        let mut sink = PausingSink::default();
        let written = {
            let mut call = pin!(CallExecutor::execute(
                Pin::new(&mut sink),
                DroppedWrite::new(polls)
            ));
            let mut cx = Context::from_waker(Waker::noop());
            (0..64)
                .find_map(|_| match call.as_mut().poll(&mut cx) {
                    Poll::Ready(written) => Some(written),
                    Poll::Pending => None,
                })
                .expect("the call did not finish")
        };
        (written, sink.wire)
    };
    // No poll, or one in which the sink has not accepted an octet: nothing
    // was written, so the next instruction is.
    assert_eq!(write_after(0), (true, vec![0x00]));
    assert_eq!(write_after(1), (true, vec![0x00]));
    // Once the sink accepted an octet, the dropped write leaves the stream
    // interrupted, and the rest of the instruction is never written.
    assert_eq!(write_after(2), (false, vec![0x3f]));
    assert_eq!(write_after(3), (false, vec![0x3f, 0xbd]));
}

/// What each of `count` successive instructions came to when the host
/// failed once: a host failure, an instruction, or an interruption.
#[call(sync)]
async fn through_a_failure<F: ReadChunk<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
    count: usize,
) -> Vec<String> {
    let mut stream = encoder_stream(io);
    let mut outcomes = Vec::new();
    for _ in 0..count {
        outcomes.push(match next_encoder(&mut stream, 64, 64).await {
            Ok(None) => "end".to_owned(),
            Ok(Some(instruction)) => match capacity_of(&instruction) {
                Some(capacity) => format!("capacity {capacity}"),
                None => "other".to_owned(),
            },
            Err(StartError::Interrupted) => "interrupted".to_owned(),
            Err(_) => "failed".to_owned(),
        });
    }
    outcomes
}

#[test]
fn a_host_failure_before_the_first_octet_leaves_the_stream_at_the_boundary() {
    // The capacity instruction takes three octets.
    let wire = [0x3f, 0xbd, 0x01, 0x3f, 0xbd, 0x01];
    let mut host = Flaky::new(&wire, 0);
    let results = host.sync_through_a_failure_unpin(3);
    assert_eq!(results[0], "failed");
    assert_eq!(results[1..], ["capacity 220", "capacity 220"]);
    // The failure of the first octet of a later instruction is the same.
    let mut host = Flaky::new(&wire, 3);
    let results = host.sync_through_a_failure_unpin(3);
    assert_eq!(results, ["capacity 220", "failed", "capacity 220"]);
}

#[test]
fn a_host_failure_after_the_first_octet_interrupts_the_stream() {
    let wire = [0x3f, 0xbd, 0x01, 0x3f, 0xbd, 0x01];
    for fail_after in [1, 2, 4] {
        let mut host = Flaky::new(&wire, fail_after);
        let results = host.sync_through_a_failure_unpin(3);
        let first = if fail_after < 3 { 0 } else { 1 };
        assert_eq!(results[first], "failed", "{fail_after}");
        assert!(
            results[first + 1..]
                .iter()
                .all(|result| result == "interrupted"),
            "{fail_after}: {results:?}"
        );
    }
}
