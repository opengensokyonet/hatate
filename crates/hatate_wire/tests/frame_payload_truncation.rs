#![feature(impl_trait_in_assoc_type)]
//! FramePayload::truncated: whether a read found the stream ended inside the
//! payload (RFC 9114 §7.1), as against one that failed otherwise.
mod common;

use hatate_wire::{
    frame::{
        DataFrameType, Frame,
        payload::{FramePayload, PayloadError},
    },
    test_support::PacedSlice,
};
use nitori_call::{ReceiverAccess, call};
use nitori_codec::prelude::*;
use nitori_io::{Read, Skip, prelude::*};
use sakuya_var_int::VarInt;

/// Whether the payload of the DATA frame at the start of the stream said it
/// was truncated before each read of up to 8 bytes, and after the last, and
/// what the reads gave.
#[call(sync)]
async fn truncated_around_reads<
    F: Skip<Count = usize, Metadata = ()>,
    A: ReceiverAccess<Family = F>,
>(
    io: &mut A,
    reads: usize,
) -> (
    Vec<bool>,
    Vec<Result<usize, PayloadError<F::Error, VarInt>>>,
)
where
    <F as Read>::Error: core::fmt::Debug,
{
    let mut payload = Frame::<DataFrameType, FramePayload<&mut A>, ()>::decode_from(io)
        .await
        .unwrap()
        .into_payload();
    let mut seen = vec![payload.truncated()];
    let mut results = Vec::new();
    for _ in 0..reads {
        let mut buffer = [0; 8];
        results.push(
            payload
                .read(&mut &mut buffer[..])
                .await
                .map(|segment| segment.map_or(0, |segment| segment.count.get())),
        );
        seen.push(payload.truncated());
    }
    (seen, results)
}

#[test]
fn a_stream_that_ends_inside_the_payload_leaves_it_truncated_for_good() {
    let mut input = PacedSlice::new(&[0x00, 5, 1, 2]);
    let (seen, results) = input.sync_truncated_around_reads_unpin(3);
    // Two bytes arrive, then the stream ends: the truncation is found by the
    // second read, and stays when a later read fails with `Failed`.
    assert_eq!(seen, [false, false, true, true]);
    assert!(matches!(results[0], Ok(2)), "{results:?}");
    assert!(
        matches!(results[1], Err(PayloadError::Truncated { missing }) if missing.get().get() == 3),
        "{results:?}"
    );
    assert!(
        matches!(results[2], Err(PayloadError::Failed)),
        "{results:?}"
    );
}

#[test]
fn a_payload_read_to_its_end_is_not_truncated() {
    let mut input = PacedSlice::new(&[0x00, 2, 1, 2]);
    let (seen, results) = input.sync_truncated_around_reads_unpin(2);
    assert_eq!(seen, [false, false, false]);
    assert!(matches!(results[0], Ok(2)), "{results:?}");
    assert!(matches!(results[1], Ok(0)), "{results:?}");
}
