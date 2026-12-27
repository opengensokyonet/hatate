//! A frame is written with a payload of exactly its Length: one that writes
//! more is stopped at the Length and fails with its own error, one that
//! writes fewer fails the frame, and neither panics.
#![feature(impl_trait_in_assoc_type)]
mod common;

use common::{Liar, Quota, run};
use hatate_wire::frame::{
    DataFrameType, Frame,
    codec::{EncodePayloadError, EncodeTlvError, WriteHeaderError},
};
use nitori_call::{ReceiverAccess, call};
use nitori_codec::{
    payload::{Buffered, Fill},
    prelude::*,
};
use nitori_io::{
    ExactLen, Read, Value, Write, WriteLent,
    calls::{CopyBufferedError, CopyIntoLentError},
};
use sakuya_var_int::{VarInt, VarIntField, stream::WriteVarIntError};

type WriteError<P> =
    EncodeTlvError<WriteHeaderError<WriteVarIntError<!>, WriteVarIntError<!>>, P, VarInt>;

#[call(sync)]
async fn write_buffered<
    R: Read<Metadata = (), Error = !> + ExactLen<Length = usize, RemainderError = !>,
    W: Write<(), Report = (), Error = !>,
>(
    source: &mut impl ReceiverAccess<Family = R>,
    sink: &mut impl ReceiverAccess<Family = W>,
) -> Result<(), WriteError<CopyBufferedError<!, !>>> {
    let frame = Frame::new_async(
        DataFrameType,
        Buffered {
            source,
            buffer: [0; 4],
        },
    )
    .await
    .unwrap();
    sink.encode(frame).await.map(|_| ())
}

fn write(
    data: &[u8],
    claimed: usize,
    sink: &mut Vec<u8>,
) -> Result<(), WriteError<CopyBufferedError<!, !>>> {
    (&mut Liar::new(data, claimed), sink).sync_write_buffered_unpin()
}

#[test]
fn a_source_shorter_than_its_length_fails_the_frame() {
    let mut out = Vec::new();
    let Err(EncodeTlvError::Payload {
        source: EncodePayloadError::ShortPayload { source },
    }) = write(b"ab", 3, &mut out)
    else {
        panic!("expected a short payload");
    };
    assert_eq!(
        (source.length().get(), source.missing().get().get()),
        (3, 1)
    );
    assert_eq!(out, b"\x00\x03ab");
}

#[test]
fn a_source_longer_than_its_length_stops_at_it() {
    let mut out = Vec::new();
    assert!(matches!(
        write(b"abc", 2, &mut out),
        Err(EncodeTlvError::Payload {
            source: EncodePayloadError::Value {
                source: CopyBufferedError::WriteZero { source },
            },
        }) if source.completed == 2
    ));
    // Nothing beyond the Length reaches the sink.
    assert_eq!(out, b"\x00\x02ab");
}

#[test]
fn a_payload_swapped_for_a_longer_one_stops_at_the_length() {
    let short = Value {
        value: VarIntField::shortest(VarInt::from_u32(1)),
        metadata: (),
    };
    let frame = Frame::new(DataFrameType, short).unwrap();
    let longer = frame.map_payload(|_| Value {
        value: VarIntField::shortest(VarInt::from_u32(300)),
        metadata: (),
    });
    let mut out = Vec::new();
    assert!(matches!(
        out.sync_encode_unpin(longer),
        Err(EncodeTlvError::Payload {
            source: EncodePayloadError::Value {
                source: WriteVarIntError::WriteZero { source },
            },
        }) if source.completed == 1
    ));
    // 300 takes two bytes; the Length of 1 holds the first.
    assert_eq!(out, b"\x00\x01\x41");
}

#[test]
fn a_source_that_keeps_its_length_is_written_whole() {
    let mut out = Vec::new();
    write(b"abc", 3, &mut out).unwrap();
    assert_eq!(out, b"\x00\x03abc");
}

#[call(sync)]
async fn write_fill<
    R: Read<Metadata = (), Error = !> + ExactLen<Length = usize, RemainderError = !>,
    W: WriteLent<(), Report = (), Error = !>,
>(
    source: &mut impl ReceiverAccess<Family = R>,
    sink: &mut impl ReceiverAccess<Family = W>,
) -> Result<(), WriteError<CopyIntoLentError<!, !, !>>> {
    let frame = Frame::new_async(
        DataFrameType,
        Fill {
            source,
            chunk_maximum: core::num::NonZeroUsize::new(16).unwrap(),
        },
    )
    .await
    .unwrap();
    sink.encode(frame).await.map(|_| ())
}

/// A sink that goes `Pending` once full still takes a whole frame that fills
/// it exactly: the payload's last loan is not asked of the sink below.
#[test]
fn a_filled_payload_is_written_to_a_sink_that_is_then_full() {
    let mut source = Liar::new(b"abc", 3);
    let mut sink = Quota::new(5);
    let (result, _) = run((&mut source, &mut sink).write_fill_unpin());
    result.unwrap();
    assert_eq!(sink.written(), b"\x00\x03abc");
}

/// A source longer than its Length ends the copy with the copy's no-progress
/// error; what was written is the head and the Length.
#[test]
fn a_filled_source_longer_than_its_length_fails_without_panicking() {
    let mut source = Liar::new(b"abcd", 3);
    let mut sink = Quota::new(100);
    let (result, _) = run((&mut source, &mut sink).write_fill_unpin());
    let Err(EncodeTlvError::Payload {
        source:
            EncodePayloadError::Value {
                source: CopyIntoLentError::WriteZero { .. },
            },
    }) = result
    else {
        panic!("expected a WriteZero payload error");
    };
    assert_eq!(sink.written(), b"\x00\x03abc");
}
