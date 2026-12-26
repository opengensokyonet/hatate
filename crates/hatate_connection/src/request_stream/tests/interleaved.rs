//! Writes that have the component only while they are polled, so that another
//! write can begin on it before the stream took an octet of the first.
use alloc::{boxed::Box, format, rc::Rc, sync::Arc, task::Wake};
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
    tracked::{
        Connection, Counter, REASON, Request, abort_end, abort_with_the_head, attempt, request,
        request_with, run,
    },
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
            let mut request = responding();
            let (counter, waker) = counter();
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
            // The other write may have woken it, for it to wait again.
            let http = request.writer.view().http;
            assert!(poll_write(slot.as_mut(), &mut first, http, &waker).is_pending());
            let before = counter.count();

            end(&mut request, ends);
            assert_eq!(counter.count(), before + 1, "{case}");
            let http = request.writer.view().http;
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
        WriteRequestStreamError::DatagramWithoutSemantics => matches!(ends, Ends::Abort),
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

/// The component that the writer of a request has.
type Component = HttpSendSource<Connection, Server>;

/// What happens to the writes that wait for the first octet of their frames.
#[derive(Clone, Copy, Debug)]
enum Then {
    Ends(Ends),
    /// The application resets the stream itself.
    Reset,
    /// There is room, first for the write that waited last.
    Room,
    /// The write that waited last is dropped, and then there is room.
    Dropped,
}

/// The write `first` waits for its first octet, and then another one does. The
/// stream may keep the waker of the last one only, and both are woken when
/// they can go on or are over.
fn assert_each_is_woken<O, T, L: Debug, E: Debug>(first: impl Fn() -> O)
where
    O: RootOperation<Component>
        + Operation<Component, Output = Result<T, WriteRequestStreamError<MemoryWriteError, L, E>>>,
{
    for then in [
        Then::Ends(Ends::Abort),
        Then::Ends(Ends::Connection),
        Then::Reset,
        Then::Room,
        Then::Dropped,
    ] {
        let case = format!("{} {then:?}", core::any::type_name::<O>());
        let mut request = responding();
        let [(first_wakes, first_waker), (next_wakes, next_waker)] = [counter(), counter()];

        let mut waits = pin!(CallSlot::new());
        let mut operation = Some(first());
        let http = request.writer.view().http;
        assert!(poll_write(waits.as_mut(), &mut operation, http, &first_waker).is_pending());
        let mut next = Box::pin(CallSlot::new());
        let mut frame = Some(EncodeOperation::new(Data(data(b"next"))));
        assert!(poll_write(next.as_mut(), &mut frame, http, &next_waker).is_pending());
        assert_eq!((first_wakes.count(), next_wakes.count()), (0, 0), "{case}");

        match then {
            Then::Ends(ends) => {
                end(&mut request, ends);
                assert_ne!(first_wakes.count(), 0, "{case}");
                assert_ne!(next_wakes.count(), 0, "{case}");
                let http = request.writer.view().http;
                let written = poll_write(waits.as_mut(), &mut operation, http, &first_waker);
                let Poll::Ready(Err(error)) = written else {
                    panic!("{case}: the write is over");
                };
                assert_ended(&error, ends, &case);
                let written = poll_write(next.as_mut(), &mut frame, http, &next_waker);
                let Poll::Ready(Err(error)) = written else {
                    panic!("{case}: the write is over");
                };
                assert_ended(&error, ends, &case);
            }
            Then::Reset => {
                http.reset(ErrorCode::H3_REQUEST_CANCELLED);
                assert_ne!(first_wakes.count(), 0, "{case}");
                assert_ne!(next_wakes.count(), 0, "{case}");
                let written = poll_write(waits.as_mut(), &mut operation, http, &first_waker);
                let Poll::Ready(Err(error)) = written else {
                    panic!("{case}: the write is over");
                };
                assert!(
                    matches!(error, WriteRequestStreamError::Interrupted),
                    "{case}: {error:?}"
                );
            }
            Then::Room | Then::Dropped => {
                if let Then::Dropped = then {
                    next.set(CallSlot::new());
                }
                request.peer.receive.grant_write(1000);
                let http = request.writer.view().http;
                if let Then::Room = then {
                    let written = poll_write(next.as_mut(), &mut frame, http, &next_waker);
                    assert!(matches!(written, Poll::Ready(Ok(_))), "{case}");
                    next.set(CallSlot::new());
                }
                assert_ne!(first_wakes.count(), 0, "{case}");
                let written = poll_write(waits.as_mut(), &mut operation, http, &first_waker);
                assert!(matches!(written, Poll::Ready(Ok(_))), "{case}");
            }
        }
        waits.set(CallSlot::new());
        next.set(CallSlot::new());
        drop([first_waker, next_waker]);
        for counter in [first_wakes, next_wakes] {
            assert_eq!(Arc::strong_count(&counter), 1, "{case}: a waker is kept");
        }
    }
}

#[test]
fn writes_that_wait_for_their_first_octets_are_each_woken() {
    assert_each_is_woken(|| EncodeOperation::new(HeadersFrame(trailers(&[]))));
    assert_each_is_woken(|| EncodeOperation::new(Data(data(b"first"))));
}

/// A task may try another write each time it runs, and drop it as it waits. That
/// does not wake the task, for which the write that stays waits as well.
#[test]
fn a_write_that_is_tried_and_dropped_does_not_wake_its_own_task() {
    let mut request = responding();
    let (counter, waker) = counter();
    let mut waits = pin!(CallSlot::new());
    let mut first = Some(EncodeOperation::new(HeadersFrame(trailers(&[]))));
    let http = request.writer.view().http;
    for _ in 0..3 {
        assert!(poll_write(waits.as_mut(), &mut first, http, &waker).is_pending());
        let mut tried = Box::pin(CallSlot::new());
        let mut frame = Some(EncodeOperation::new(Data(data(b"tried"))));
        assert!(poll_write(tried.as_mut(), &mut frame, http, &waker).is_pending());
        drop(tried);
        assert_eq!(counter.count(), 0);
    }
    request.peer.receive.grant_write(1000);
    assert_ne!(counter.count(), 0);
    let http = request.writer.view().http;
    let written = poll_write(waits.as_mut(), &mut first, http, &waker);
    assert!(matches!(written, Poll::Ready(Ok(()))), "{written:?}");
}

/// Of three writes two are of one task. The one of the other task polled the
/// stream last, so only that one wakes the others once it is over.
#[test]
fn a_write_that_a_later_one_took_the_place_of_is_woken_once_that_is_over() {
    for next_is_dropped in [false, true] {
        let mut request = responding();
        let (counter, waker) = counter();
        let (next_counter, next_waker) = self::counter();
        let mut waits = pin!(CallSlot::new());
        let mut first = Some(EncodeOperation::new(HeadersFrame(trailers(&[]))));
        let mut tried = Box::pin(CallSlot::new());
        let mut frame = Some(EncodeOperation::new(Data(data(b"tried"))));
        let mut next = Box::pin(CallSlot::new());
        let mut next_frame = Some(EncodeOperation::new(Data(data(b"next"))));

        let http = request.writer.view().http;
        assert!(poll_write(waits.as_mut(), &mut first, http, &waker).is_pending());
        assert!(poll_write(tried.as_mut(), &mut frame, http, &waker).is_pending());
        assert!(poll_write(next.as_mut(), &mut next_frame, http, &next_waker).is_pending());
        drop(tried);
        assert_eq!(counter.count(), 0, "{next_is_dropped}");
        assert_eq!(next_counter.count(), 0, "{next_is_dropped}");
        if next_is_dropped {
            drop(next);
            request.peer.receive.grant_write(1000);
        } else {
            request.peer.receive.grant_write(1000);
            let http = request.writer.view().http;
            let written = poll_write(next.as_mut(), &mut next_frame, http, &next_waker);
            assert!(matches!(written, Poll::Ready(Ok(()))), "{written:?}");
            drop(next);
        }
        assert_ne!(counter.count(), 0, "{next_is_dropped}");
        let http = request.writer.view().http;
        let written = poll_write(waits.as_mut(), &mut first, http, &waker);
        assert!(matches!(written, Poll::Ready(Ok(()))), "{written:?}");
    }
}

/// Only the second task hears that there is room. The first task starts a
/// frame whose payload waits without leaving a waker with the stream.
fn assert_woken_after_payload(completes: bool, waits_for_room: bool) {
    let mut request = responding();
    request.peer.receive.read_available();
    let [(a, first_waker), (b, other_waker)] = [counter(), counter()];
    let http = request.writer.view().http;
    let mut waits = pin!(CallSlot::new());
    let mut first = Some(EncodeOperation::new(Data(data(b"first"))));
    assert!(poll_write(waits.as_mut(), &mut first, http, &first_waker).is_pending());
    let come = Rc::default();
    let mut begun = Box::pin(CallSlot::new());
    let payload = late(For::Octets, &come, b"hello");
    let mut frame = Some(EncodeOperation::new(Data(payload)));
    if waits_for_room {
        // This same registration must change once the stream takes the head.
        assert!(poll_write(begun.as_mut(), &mut frame, http, &first_waker).is_pending());
    }
    let mut other = Box::pin(CallSlot::new());
    let mut next = Some(EncodeOperation::new(Data(data(b"next"))));
    assert!(poll_write(other.as_mut(), &mut next, http, &other_waker).is_pending());
    assert_eq!((a.count(), b.count()), (0, 0));

    request.peer.receive.grant_write(1000);
    assert_eq!((a.count(), b.count()), (0, 1));
    assert!(poll_write(begun.as_mut(), &mut frame, http, &first_waker).is_pending());
    assert_eq!(request.peer.receive.read_available(), b"\x00\x05");
    drop(other);
    assert_eq!(a.count(), 0, "the frame is still waiting for its payload");
    if completes {
        come.set(true);
        let written = poll_write(begun.as_mut(), &mut frame, http, &other_waker);
        assert!(matches!(written, Poll::Ready(Ok(()))), "{written:?}");
        assert_eq!(request.peer.receive.read_available(), b"hello");
    } else {
        drop(begun);
    }

    assert_ne!(a.count(), 0, "the first write must be woken");
    let written = poll_write(waits.as_mut(), &mut first, http, &first_waker);
    if completes {
        assert!(matches!(written, Poll::Ready(Ok(()))), "{written:?}");
        assert_eq!(request.peer.receive.read_available(), b"\x00\x05first");
    } else {
        assert!(
            matches!(
                written,
                Poll::Ready(Err(WriteRequestStreamError::Interrupted))
            ),
            "{written:?}"
        );
    }
}

#[test]
fn dropping_a_frame_waiting_for_its_payload_wakes_the_first_write() {
    assert_woken_after_payload(false, false);
}

#[test]
fn completing_a_frame_waiting_for_its_payload_on_another_task_wakes_the_first_write() {
    assert_woken_after_payload(true, false);
}

#[test]
fn a_frame_that_waited_for_room_then_for_its_payload_wakes_the_first_write() {
    assert_woken_after_payload(false, true);
}

/// A task may begin its next write before it drops the one that waits. The next
/// one has the place at the stream then, and nobody is to be woken, also when the
/// write that is dropped was woken before.
#[test]
fn a_write_that_is_replaced_by_the_next_one_does_not_wake_its_own_task() {
    let mut request = responding();
    let (counter, waker) = counter();
    let (_, other_waker) = self::counter();
    let begin = |http: &mut _, waker: &Waker| {
        let mut slot = Box::pin(CallSlot::new());
        let mut frame = Some(EncodeOperation::new(Data(data(b"x"))));
        assert!(poll_write(slot.as_mut(), &mut frame, http, waker).is_pending());
        slot
    };
    let http = request.writer.view().http;
    let mut kept = begin(http, &waker);
    drop(begin(http, &other_waker));
    let woken = counter.count();
    assert_ne!(woken, 0);
    for _ in 0..3 {
        kept = begin(http, &waker);
        assert_eq!(counter.count(), woken);
    }
    request.peer.receive.grant_write(1000);
    assert_ne!(counter.count(), woken);
    let http = request.writer.view().http;
    let written = poll_write(kept.as_mut(), &mut None, http, &waker);
    assert!(matches!(written, Poll::Ready(Ok(_))), "{written:?}");
}

/// A write that waits for the length of its payload leaves no waker with the
/// stream. Those that wait there are woken by the end of the last of them.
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
    let http = request.writer.view().http;
    assert!(poll_write(waits.as_mut(), &mut first, http, &waker).is_pending());
    assert!(poll_write(next.as_mut(), &mut frame, http, &other_waker).is_pending());
    assert!(poll_write(silent.as_mut(), &mut length, http, &other_waker).is_pending());
    drop(next);
    assert_ne!(counter.count(), 0);
}

/// A task that is woken as a head is encoded panics, after the encoder counted
/// the section: it gives its references back all the same.
#[test]
fn a_head_gives_its_references_back_though_a_task_panics_as_it_is_woken() {
    struct Panics;
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic_any("woken");
        }
    }

    let mut request = request_with(&[0x00, 0x04, 0x03, 0x01, 0x40, 0xdc], Client, &[], None);
    // This puts the line into the table, which the peer acknowledges.
    let head = HeadersFrame(get(&[])).encode_into(&mut request.writer);
    run(&mut request.driver, head).unwrap();
    let decoder = request.peer_layer.open_unidirectional();
    decoder.write(&[0x03, 0x01]);
    run(&mut request.driver, core::future::ready(()));
    let (mut writer, record, peer) = request.open_another(Client, 0);
    let outstanding = || request.shared.borrow_mut().outstanding_sections();
    let before = outstanding();

    let http = writer.view().http;
    let panics = Waker::from(Arc::new(Panics));
    let mut first = Box::pin(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(HeadersFrame(get(&[]))));
    assert!(poll_write(first.as_mut(), &mut frame, http, &panics).is_pending());
    assert_eq!(outstanding(), before + 1);
    abort_with_the_head(&record);
    let mut next = Box::pin(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(HeadersFrame(get(&[]))));
    let woken = catch_unwind(AssertUnwindSafe(|| {
        let _ = poll_write(next.as_mut(), &mut frame, http, Waker::noop());
    }));
    assert_eq!(woken.unwrap_err().downcast_ref(), Some(&"woken"));
    drop((first, next));
    assert_eq!(outstanding(), before);
    assert_eq!(peer.receive.read_available(), []);
    assert!(request.shared.borrow_mut().end_mut().is_none());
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
                let http = request.writer.view().http;
                assert!(poll_write(waits.as_mut(), &mut first, http, Waker::noop()).is_pending());

                request.peer.receive.grant_write(1);
                let mut begun = pin!(CallSlot::new());
                let mut frame = Some(EncodeOperation::new(Data(data(b"next"))));
                assert!(poll_write(begun.as_mut(), &mut frame, http, Waker::noop()).is_pending());

                end(&mut request, ends);
                come.set(true);
                for waits_now in [waits_first, !waits_first] {
                    let http = request.writer.view().http;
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

/// Trailers that wait do not say that they would be in a tunnel, nor touch the
/// state of the writer, while another write is inside its frame.
#[test]
fn trailers_that_wait_leave_a_frame_that_was_begun_meanwhile() {
    let mut request = responding();
    let mut waits = pin!(CallSlot::new());
    let mut last = Some(EncodeOperation::new(HeadersFrame(trailers(&[]))));
    let http = request.writer.view().http;
    assert!(poll_write(waits.as_mut(), &mut last, http, Waker::noop()).is_pending());

    request.peer.receive.grant_write(1);
    let mut begun = pin!(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(Data(data(b"next"))));
    assert!(poll_write(begun.as_mut(), &mut frame, http, Waker::noop()).is_pending());

    request.record.set(&Method::CONNECT);
    end(&mut request, Ends::Connection);

    let http = request.writer.view().http;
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
