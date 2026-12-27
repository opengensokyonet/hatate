//! What needs the inside of the crate: a payload over a source that is
//! midway.
use super::*;
use crate::{
    Part, frame::payload::FramePayload, stream::kind::RequestStreamKind, test_support::PacedSlice,
};
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use nitori_call::OnReceiver;
use nitori_codec::{PoisonError, Poisonable, PoisonableError};
use nitori_hetero::List;
use sakuya_var_int::stream::ReadVarIntError;

type Parts = List![Part];
type Integer = Value<VarIntField<VarInt>, ()>;

fn poll_once<F: Future>(future: &mut core::pin::Pin<&mut F>) -> Poll<F::Output> {
    future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}

mod lent;

#[test]
fn a_head_midway_on_the_poison_state_refuses_a_payload_read_over_it() {
    // A payload laid over the poisonable IO is refused by its poison state while a
    // head is midway on it. The payload of a frame stream does not lie over
    // the poison state (and cannot be made while a head is midway), so the IO is
    // made midway first, and the payload is made over it after.
    let mut source = Poisonable::new(PacedSlice::dribbling(&[0x01, 0x00, 1, 2, 3, 4], 1));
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
    let mut payload = FramePayload::new(&mut source, VarInt::from_u32(4));
    let read = payload.decode::<Integer, OnReceiver>();
    let mut read = pin!(read);
    let Poll::Ready(Err(error)) = (loop {
        if let Poll::Ready(output) = poll_once(&mut read) {
            break Poll::Ready(output);
        }
    }) else {
        panic!("the source refuses the read");
    };
    assert_eq!(error.error_code(), None);
    let ReadVarIntError::Receiver {
        source:
            PayloadError::Host {
                source: PoisonableError::Refused { source: refusal },
            },
        ..
    } = error
    else {
        panic!("a refusal of the source: {error:?}");
    };
    assert_eq!(refusal, PoisonError::Midway);
}
