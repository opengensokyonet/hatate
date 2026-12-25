//! Writes that have the component only while they are polled, so that another
//! write can begin on it before the stream took an octet of the first.
use alloc::boxed::Box;
use core::{
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use nitori_call::{CallSlot, Operation, Receiver as _, RootOperation};
use nitori_codec::{EncodeInto as _, host::EncodeOperation};

use super::{
    writes::{outstanding, with_table},
    *,
};
use crate::{
    Client, Server, WriteRequestStreamError,
    request_stream::tests::written::{get, response},
};

/// Polls the write that runs in `slot`, or is begun with `operation`, on a
/// view of `http` of its own.
fn poll_write<R: RequestStreamRole, O>(
    slot: Pin<&mut CallSlot<HttpSendSource<Shared, R>, O>>,
    operation: &mut Option<O>,
    http: &mut Send<R>,
    waker: &Waker,
) -> Poll<<O as Operation<HttpSendSource<Shared, R>>>::Output>
where
    O: RootOperation<HttpSendSource<Shared, R>>,
{
    let mut view = Pin::new(http).view();
    slot.poll_with(Pin::new(&mut view), &mut Context::from_waker(waker), |_| {
        operation.take()
    })
    .map(|written| written.expect("the frame is being written"))
}

/// The write of the next frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// The stream takes the frame.
    Written,
    /// The write is dropped before the stream took an octet.
    Dropped,
}

/// The decoder of the peer acknowledges the sections of a stream in their
/// order on it, whichever was encoded first.
fn assert_given_up<R: RequestStreamRole>(role: R, head: fn() -> Headers, next: Next) {
    let mut rig = Rig::new();
    let [_control, decoder] = with_table(&mut rig);
    // Another message has QPACK insert its line, which is acknowledged.
    let (http, _other) = rig.http_send(role, &RequestRecord::new());
    let mut other = RequestStreamWriter::new(http);
    rig.run(HeadersFrame(head()).encode_into(&mut other))
        .unwrap();
    decoder.write(&[0x01]);
    rig.settle();
    let before = outstanding(&rig);

    rig.own.limit_next_write(0);
    let (mut http, peer) = rig.http_send(role, &RequestRecord::new());
    let id = u8::try_from(http.id().get().get()).unwrap();
    let mut slot = pin!(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(HeadersFrame(head())));
    let first = poll_write(slot.as_mut(), &mut frame, &mut http, Waker::noop());
    assert!(first.is_pending());
    assert_eq!(outstanding(&rig), before + 1, "it refers to the table");

    {
        let mut writer = RequestStreamWriter::new(&mut http);
        let mut write = Box::pin(HeadersFrame(head()).encode_into(&mut writer));
        assert!(rig.waits(&mut write));
        assert_eq!(outstanding(&rig), before + 1, "the first is given up");
        if next == Next::Written {
            peer.peer.grant_write(1000);
            rig.run(write).unwrap();
        }
    }
    peer.peer.grant_write(1000);
    let sections = usize::from(next == Next::Written);
    let written = peer.take();
    assert_eq!(written.is_empty(), next == Next::Dropped);
    assert_eq!(outstanding(&rig), before + sections);

    let first = poll_write(slot.as_mut(), &mut frame, &mut http, Waker::noop());
    assert!(
        matches!(
            first,
            Poll::Ready(Err(WriteRequestStreamError::Interrupted))
        ),
        "{first:?}"
    );
    slot.set(CallSlot::new());
    assert_eq!(peer.take(), []);
    assert_eq!(outstanding(&rig), before + sections);
    if next == Next::Written {
        // The acknowledgment of the section of this stream.
        decoder.write(&[0x80 | id]);
        rig.settle();
    }
    assert_eq!(outstanding(&rig), before);
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_head_that_waits_is_given_up_for_the_next_one() {
    for next in [Next::Written, Next::Dropped] {
        assert_given_up(Server, || response(103, &[("server", "a")]), next);
        assert_given_up(Client, || get(&[("server", "a")]), next);
    }
}
