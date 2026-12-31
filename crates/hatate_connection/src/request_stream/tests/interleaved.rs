//! Writes that borrow the component for a single poll. Length queries may
//! overlap, but only one writer can encode or use the stream.
use alloc::{boxed::Box, format, rc::Rc, sync::Arc};
use core::{
    cell::Cell,
    fmt::Debug,
    panic::AssertUnwindSafe,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use std::panic::{catch_unwind, panic_any};

use hatate_wire::error_code::ErrorCode;
use iku_semantics::method::Method;
use nitori_call::{CallSlot, Operation, Receiver as _, RootOperation};
use nitori_codec::{EncodeInto as _, host::EncodeOperation};

use super::{
    tracked::{Counter, REASON, Request, abort_end, attempt, request, run},
    waiting_writes::{For, late},
    writes::{outstanding, with_table},
    *,
};
use crate::{
    Client, ConnectionHandle, Server, SharedConnection, WriteRequestStreamError,
    protocol::StreamSide,
    request_stream::tests::written::{Told, data, get, response, trailers},
    test_support::MemoryWriteError,
};

mod unwind;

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
    nitori_call::ReceiverAccess::poll_access(http, &mut Context::from_waker(waker), |access, cx| {
        slot.poll_with(access.into_pin(), cx, |_| operation.take())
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
    let mut other = http;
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

    let busy = rig.run(HeadersFrame(head()).encode_into(&mut http));
    assert!(matches!(busy, Err(WriteRequestStreamError::WriteBusy)));
    let busy = rig.run(Data(data(b"other")).encode_into(&mut http));
    assert!(matches!(busy, Err(WriteRequestStreamError::WriteBusy)));
    assert_eq!(outstanding(&rig), before + 1);
    if next == Next::Written {
        peer.peer.grant_write(1000);
        assert!(matches!(
            poll_write(slot.as_mut(), &mut frame, &mut http, Waker::noop()),
            Poll::Ready(Ok(_))
        ));
        assert!(!peer.take().is_empty());
        decoder.write(&[0x80 | id]);
    } else {
        slot.set(CallSlot::new());
        assert_eq!(outstanding(&rig), before);
        peer.peer.grant_write(1000);
        rig.run(HeadersFrame(head()).encode_into(&mut http))
            .unwrap();
        decoder.write(&[0x80 | id]);
    }
    rig.settle();
    assert_eq!(outstanding(&rig), before);
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_head_that_waits_keeps_its_qpack_references() {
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
            let mut request = responding();
            let (counter, waker) = counter();
            let payload = Told::<_, usize, !>::silent(data(b"first"));
            let mut slot = pin!(CallSlot::new());
            let mut first = Some(EncodeOperation::new(Data(payload)));
            let http = &mut request.writer;
            assert!(poll_write(slot.as_mut(), &mut first, http, &waker).is_pending());

            {
                let mut write = Box::pin(Data(data(b"next")).encode_into(&mut request.writer));
                assert!(attempt(&mut request.driver, &mut write).is_pending());
                if between == Next::Written {
                    request.peer.receive.grant_write(1000);
                    run(&mut request.driver, write).unwrap();
                }
            }
            // The other write may have woken it, for it to wait again.
            let http = &mut request.writer;
            assert!(poll_write(slot.as_mut(), &mut first, http, &waker).is_pending());
            let before = counter.count();

            end(&mut request, ends);
            assert_eq!(counter.count(), before + 1, "{case}");
            let http = &mut request.writer;
            let written = poll_write(slot.as_mut(), &mut first, http, &waker);
            let Poll::Ready(Err(error)) = written else {
                panic!("{case}: the write is over");
            };
            assert_ended(&error, ends, &case);
            drop(waker);
            assert_eq!(
                Arc::strong_count(&counter),
                1,
                "{case}: the waker is dropped"
            );
        }
    }
}

/// Ends the connection of `request`, or aborts the sending side of it.
fn end(request: &mut Request<Server>, ends: Ends) {
    match ends {
        Ends::Connection => {
            ConnectionHandle::new(request.shared.clone())
                .unwrap()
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
}

fn assert_ended<L: Debug, E: Debug>(
    error: &WriteRequestStreamError<MemoryWriteError, L, E>,
    ends: Ends,
    case: &str,
) {
    let told = match error {
        WriteRequestStreamError::ConnectionEnded { .. } => matches!(ends, Ends::Connection),
        WriteRequestStreamError::RequestAborted {
            source:
                crate::RequestAbortedError {
                    reason: crate::protocol::RequestAbort::DatagramWithoutSemantics,
                },
        } => matches!(ends, Ends::Abort),
        _ => false,
    };
    assert!(told, "{case}: {error:?}");
}

/// A response whose head was written, on a stream without room for more.
fn responding() -> Request<Server> {
    let mut request = request(Server, &[], Some(5));
    let head = HeadersFrame(response(200, &[])).encode_into(&mut request.writer);
    run(&mut request.driver, head).unwrap();
    request
}

fn counter() -> (Arc<Counter>, Waker) {
    let counter = Arc::new(Counter::default());
    (counter.clone(), counter.into())
}

#[test]
fn a_write_that_waits_for_its_length_does_not_take_the_place_at_the_stream() {
    let mut request = responding();
    let (counter, waker) = counter();
    let (_, other_waker) = self::counter();
    let mut waits = pin!(CallSlot::new());
    let mut first = Some(EncodeOperation::new(Data(data(b"first"))));
    let mut next = Box::pin(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(Data(data(b"next"))));
    let mut silent = pin!(CallSlot::new());
    let mut length = Some(EncodeOperation::new(Data(Told::<_, u64, &str>::silent(
        data(b"x"),
    ))));
    let http = &mut request.writer;
    assert!(poll_write(waits.as_mut(), &mut first, http, &waker).is_pending());
    assert!(matches!(
        poll_write(next.as_mut(), &mut frame, http, &other_waker),
        Poll::Ready(Err(WriteRequestStreamError::WriteBusy))
    ));
    assert!(poll_write(silent.as_mut(), &mut length, http, &other_waker).is_pending());
    drop(next);
    assert_eq!(counter.count(), 0);
}

/// A write that waits for the length of its payload is not inside a frame.
/// When it finds that the stream is over, it leaves the frame that another
/// write is inside to that one, whichever is polled first.
#[test]
fn a_write_that_waits_for_its_length_leaves_a_frame_that_was_begun_meanwhile() {
    #[derive(Clone, Copy, Debug)]
    enum Length {
        Silent,
        Unknown,
        TooLong,
    }

    for ends in [Ends::Connection, Ends::Abort] {
        for length in [Length::Silent, Length::Unknown, Length::TooLong] {
            for waits_first in [true, false] {
                let case = format!("{ends:?}, {length:?}, {waits_first}");
                let mut request = responding();
                let come = Rc::new(Cell::new(false));
                let told = match length {
                    Length::Silent => Told::silent(data(b"first")),
                    Length::Unknown => Told::after(data(b"first"), come.clone(), Err("unknown")),
                    Length::TooLong => Told::after(data(b"first"), come.clone(), Ok(u64::MAX)),
                };
                let mut waits = pin!(CallSlot::new());
                let mut first = Some(EncodeOperation::new(Data(told)));
                let http = &mut request.writer;
                assert!(poll_write(waits.as_mut(), &mut first, http, Waker::noop()).is_pending());

                request.peer.receive.grant_write(1);
                let mut begun = pin!(CallSlot::new());
                let mut frame = Some(EncodeOperation::new(Data(data(b"next"))));
                assert!(poll_write(begun.as_mut(), &mut frame, http, Waker::noop()).is_pending());

                end(&mut request, ends);
                come.set(true);
                for waits_now in [waits_first, !waits_first] {
                    let http = &mut request.writer;
                    if waits_now {
                        let written = poll_write(waits.as_mut(), &mut first, http, Waker::noop());
                        let Poll::Ready(Err(error)) = written else {
                            panic!("{case}: the write is over");
                        };
                        assert_ended(&error, ends, &case);
                    } else {
                        let written = poll_write(begun.as_mut(), &mut frame, http, Waker::noop());
                        let Poll::Ready(Err(error)) = written else {
                            panic!("{case}: the write is over");
                        };
                        assert_ended(&error, ends, &case);
                    }
                }
            }
        }
    }
}

#[test]
fn competing_data_does_not_poll_the_stream() {
    for room in [0, 1] {
        let mut request = responding();
        request.peer.receive.grant_write(room);
        let mut slot = pin!(CallSlot::new());
        let mut frame = Some(EncodeOperation::new(Data(data(b"first"))));
        let http = &mut request.writer;
        assert!(poll_write(slot.as_mut(), &mut frame, http, Waker::noop()).is_pending());
        assert!(matches!(
            run(
                &mut request.driver,
                Data(data(b"other")).encode_into(&mut *http)
            ),
            Err(WriteRequestStreamError::WriteBusy)
        ));
        assert!(matches!(
            run(
                &mut request.driver,
                HeadersFrame(trailers(&[])).encode_into(&mut *http)
            ),
            Err(WriteRequestStreamError::WriteBusy)
        ));
        request.peer.receive.grant_write(100);
        assert!(matches!(
            poll_write(slot.as_mut(), &mut frame, http, Waker::noop()),
            Poll::Ready(Ok(_))
        ));
    }
}

#[test]
fn exclusive_writes_are_per_request_and_abort_preserves_the_cause() {
    let mut req = request(Client, &[], Some(0));
    let (mut second, record, peer) = req.open_another(Client, 1000);
    let mut slot = pin!(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(HeadersFrame(get(&[]))));
    assert!(poll_write(slot.as_mut(), &mut frame, &mut req.writer, Waker::noop()).is_pending());
    super::tracked::abort_with_the_head(&record);
    let error = run(
        &mut req.driver,
        HeadersFrame(get(&[])).encode_into(&mut second),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        WriteRequestStreamError::RequestAborted {
            source: RequestAbortedError { reason: REASON }
        }
    ));
    assert_eq!(peer.receive.reset_code(), Some(REASON.code()));
    slot.set(CallSlot::new());
    req.peer.receive.grant_write(1000);
    run(
        &mut req.driver,
        HeadersFrame(get(&[])).encode_into(&mut req.writer),
    )
    .unwrap();
}
