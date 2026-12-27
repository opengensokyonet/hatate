#![feature(impl_trait_in_assoc_type)]
//! The prefix of a field section read from the payload of a frame, as the
//! reader of a request stream reads it before the rest of the payload.
mod common;

use common::run;
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use hatate_qpack::section::{DecodeSectionPrefixError, SectionPrefix};
use hatate_wire::{
    frame::{
        DataFrameType, Frame,
        payload::{FramePayload, PayloadError},
    },
    test_support::PacedSlice,
};
use nitori_call::{ReceiverAccess, call};
use nitori_codec::{PoisonError, prelude::*};
use nitori_io::Read;
use sakuya_var_int::VarInt;

/// The bytes of a DATA frame of a payload of up to 63 bytes, at the shortest
/// widths.
fn data(body: &[u8]) -> Vec<u8> {
    let mut wire = vec![0x00, u8::try_from(body.len()).unwrap()];
    wire.extend_from_slice(body);
    wire
}

/// The payload of the DATA frame at the start of the stream.
async fn open<A: ReceiverAccess<Family: Read<Metadata = ()>>>(io: &mut A) -> FramePayload<&mut A>
where
    <A::Family as Read>::Error: core::fmt::Debug,
{
    Frame::<DataFrameType, FramePayload<&mut A>, ()>::decode_from(io)
        .await
        .unwrap()
        .into_payload()
}

/// Polls `future` `polls` times, which leaves it pending, and drops it.
fn drop_after<F: Future>(future: F, polls: usize) {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..polls {
        assert!(matches!(future.as_mut().poll(&mut cx), Poll::Pending));
    }
}

/// What reading the prefix of a field section on the payload, and dropping
/// that read after `polls` polls of a stream that answers Pending before
/// every byte, leaves for a second read of the prefix: its result, and what is
/// left of the payload.
#[call(sync)]
async fn drop_a_section_prefix<F: Read<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
    polls: usize,
) -> (
    Result<SectionPrefix, DecodeSectionPrefixError<PayloadError<F::Error, VarInt>>>,
    u64,
)
where
    <F as Read>::Error: core::fmt::Debug,
{
    let mut payload = open(io).await;
    drop_after(payload.decode::<SectionPrefix, _>(), polls);
    let result = payload.decode::<SectionPrefix, _>().await;
    (result, payload.remaining().get())
}

#[test]
fn a_section_prefix_is_read_from_a_payload_and_leaves_the_rest() {
    // Encoded Insert Count 255 in two octets, the sign bit and Delta Base 3,
    // then a line.
    let wire = data(&[0xff, 0x00, 0x83, 0xd1]);
    let mut host = PacedSlice::dribbling(&wire, 1);
    let ((result, remaining), _) = run(host.drop_a_section_prefix_unpin(1));
    let prefix = result.unwrap();
    assert_eq!(prefix.encoded_insert_count().value().get(), 255);
    assert!(prefix.is_negative());
    assert_eq!(prefix.delta_base().value().get(), 3);
    assert_eq!(remaining, 1);
}

#[test]
fn a_section_prefix_dropped_after_some_of_its_octets_interrupts_the_payload() {
    let wire = data(&[0xff, 0x00, 0x83, 0xd1]);
    // The first poll takes nothing, and the second takes one octet.
    let mut host = PacedSlice::dribbling(&wire, 1);
    let ((result, remaining), _) = run(host.drop_a_section_prefix_unpin(2));
    let error = result.unwrap_err();
    assert!(
        matches!(
            error.host_error(),
            Some(PayloadError::Interrupted {
                source: PoisonError::Midway
            })
        ),
        "{error:?}"
    );
    // What the dropped read took is gone, and the rest is still to skip.
    assert_eq!(remaining, 3);
}

#[test]
fn a_section_prefix_that_the_payload_ends_inside_is_a_truncated_payload() {
    // The payload says four octets and the stream has two, which end before
    // Delta Base.
    let wire = [0x00, 0x04, 0xff, 0x00];
    let mut host = PacedSlice::dribbling(&wire, 1);
    let ((result, _), _) = run(host.drop_a_section_prefix_unpin(0));
    let error = result.unwrap_err();
    assert!(
        matches!(error.host_error(), Some(PayloadError::Truncated { .. })),
        "{error:?}"
    );
}
