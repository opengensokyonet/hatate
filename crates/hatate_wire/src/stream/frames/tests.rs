//! What needs the inside of the crate: a payload over a source that is
//! midway.
use super::*;
use crate::{
    Part,
    frame::payload::FramePayload,
    stream::kind::RequestStreamKind,
    test_support::{RecordedSlice, RecordedSliceError},
};
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use frunk_core::HList;
use nitori_call::OnReceiver;
use nitori_codec::PoisonError;
use sakuya_var_int::stream::ReadVarIntError;

type Parts = HList![Part];
type Integer = Value<VarIntField<VarInt>, ()>;

fn poll_once<F: Future>(future: &mut core::pin::Pin<&mut F>) -> Poll<F::Output> {
    future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn a_head_midway_on_the_source_refuses_a_payload_read_over_it() {
    // The payload of a frame is read through the source, whose record refuses
    // the payload's reads as well while a head is midway on it. That cannot
    // happen while the payload borrows a stream, so the source is made midway
    // first, and the payload is made over it after.
    let mut source = RecordedSlice::dribbling(&[0x01, 0x00, 1, 2, 3, 4], 1);
    {
        // The Type of a frame is read, and the Length is waited for.
        let read = FrameStream::<Parts, RequestStreamKind, _>::read::<OnReceiver, _>(
            &mut source,
            Role::Server,
        );
        let mut read = pin!(read);
        assert!(poll_once(&mut read).is_pending());
        assert!(poll_once(&mut read).is_pending());
    }
    let mut payload = FramePayload::new(&mut source, 4);
    let read = payload.decode::<Integer, OnReceiver>();
    let mut read = pin!(read);
    let Poll::Ready(Err(error)) = (loop {
        if let Poll::Ready(output) = poll_once(&mut read) {
            break Poll::Ready(output);
        }
    }) else {
        panic!("the source refuses the read");
    };
    let ReadVarIntError::Receiver {
        source:
            PayloadError::Host {
                source: RecordedSliceError::Refused { source: refusal },
            },
        ..
    } = error
    else {
        panic!("a refusal of the source: {error:?}");
    };
    assert_eq!(refusal, PoisonError::Midway);
}
