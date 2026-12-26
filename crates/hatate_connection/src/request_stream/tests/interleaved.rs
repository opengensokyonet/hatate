//! Writes that have the component only while they are polled, so that another
//! write can begin on it before the stream took an octet of the first.
use alloc::{boxed::Box, format, sync::Arc};
use core::{
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use hatate_wire::error_code::ErrorCode;
use iku_semantics::method::Method;
use nitori_call::{CallSlot, Operation, Receiver as _, RootOperation};
use nitori_codec::{EncodeInto as _, host::EncodeOperation};

use super::{
    tracked::{Counter, REASON, abort_end, attempt, request, run},
    writes::{outstanding, with_table},
    *,
};
use crate::{
    Client, ConnectionHandle, Server, SharedConnection, WriteRequestStreamError,
    protocol::StreamSide,
    request_stream::tests::written::{Told, data, get, response, trailers},
};

/// Polls the write that runs in `slot`, or is begun with `operation`, on a
/// view of `http` of its own.
fn poll_write<S: SharedConnection, R: RequestStreamRole, O>(
    slot: Pin<&mut CallSlot<HttpSendSource<S, R>, O>>,
    operation: &mut Option<O>,
    http: &mut HttpSend<S, R>,
    waker: &Waker,
) -> Poll<<O as Operation<HttpSendSource<S, R>>>::Output>
where
    O: RootOperation<HttpSendSource<S, R>>,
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

/// What ends a write that waits for the length of its payload.
#[derive(Clone, Copy, Debug)]
enum Ends {
    Connection,
    Abort,
}

/// A DATA frame whose payload does not tell its length has nothing on the
/// stream. Another one that is written meanwhile leaves it as it was.
#[test]
fn a_write_that_waits_for_its_length_is_woken_also_after_another_one() {
    for ends in [Ends::Connection, Ends::Abort] {
        for between in [Next::Written, Next::Dropped] {
            let case = format!("{ends:?}, {between:?}");
            // The room that the head takes.
            let mut request = request(Server, &[], Some(5));
            let head = HeadersFrame(response(200, &[])).encode_into(&mut request.writer);
            run(&mut request.driver, head).unwrap();

            let counter = Arc::new(Counter::default());
            let waker = Waker::from(counter.clone());
            let payload = Told::<_, usize, !>::silent(data(b"first"));
            let mut slot = pin!(CallSlot::new());
            let mut first = Some(EncodeOperation::new(Data(payload)));
            let http = request.writer.view().http;
            assert!(poll_write(slot.as_mut(), &mut first, http, &waker).is_pending());

            {
                let mut write = Box::pin(Data(data(b"next")).encode_into(&mut request.writer));
                assert!(attempt(&mut request.driver, &mut write).is_pending());
                if between == Next::Written {
                    request.peer.receive.grant_write(1000);
                    run(&mut request.driver, write).unwrap();
                }
            }
            assert_eq!(counter.count(), 0, "{case}");

            match ends {
                Ends::Connection => {
                    ConnectionHandle::new(request.shared.clone())
                        .close(ErrorCode::H3_NO_ERROR)
                        .unwrap();
                    let mut cx = Context::from_waker(Waker::noop());
                    assert!(Pin::new(&mut request.driver).poll(&mut cx).is_ready());
                }
                Ends::Abort => {
                    let abort = request.record.abort_handle();
                    abort.abort(StreamSide::Send, REASON);
                    abort_end(&request.shared, request.id, StreamSide::Send);
                }
            }
            assert_eq!(counter.count(), 1, "{case}");
            let http = request.writer.view().http;
            let written = poll_write(slot.as_mut(), &mut first, http, &waker);
            let Poll::Ready(Err(error)) = written else {
                panic!("{case}: the write is over");
            };
            match ends {
                Ends::Connection => assert!(
                    matches!(error, WriteRequestStreamError::ConnectionEnded { .. }),
                    "{case}: {error:?}"
                ),
                Ends::Abort => assert!(
                    matches!(error, WriteRequestStreamError::DatagramWithoutSemantics),
                    "{case}: {error:?}"
                ),
            }
            drop(waker);
            assert_eq!(
                Arc::strong_count(&counter),
                1,
                "{case}: the waker is dropped"
            );
        }
    }
}

/// Trailers that wait do not say that they would be in a tunnel, nor touch the
/// state of the writer, while another write is inside its frame.
#[test]
fn trailers_that_wait_leave_a_frame_that_was_begun_meanwhile() {
    // The room that the head takes.
    let mut request = request(Server, &[], Some(5));
    let head = HeadersFrame(response(200, &[])).encode_into(&mut request.writer);
    run(&mut request.driver, head).unwrap();

    let mut waits = pin!(CallSlot::new());
    let mut last = Some(EncodeOperation::new(HeadersFrame(trailers(&[]))));
    let http = request.writer.view().http;
    assert!(poll_write(waits.as_mut(), &mut last, http, Waker::noop()).is_pending());

    request.peer.receive.grant_write(1);
    let mut begun = pin!(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(Data(data(b"next"))));
    assert!(poll_write(begun.as_mut(), &mut frame, http, Waker::noop()).is_pending());

    request.record.set(&Method::CONNECT);
    ConnectionHandle::new(request.shared.clone())
        .close(ErrorCode::H3_NO_ERROR)
        .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut request.driver).poll(&mut cx).is_ready());

    let written = poll_write(waits.as_mut(), &mut last, http, Waker::noop());
    assert!(
        matches!(
            written,
            Poll::Ready(Err(WriteRequestStreamError::Interrupted))
        ),
        "{written:?}"
    );
    let written = poll_write(begun.as_mut(), &mut frame, http, Waker::noop());
    assert!(
        matches!(
            written,
            Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { .. }))
        ),
        "{written:?}"
    );
}
