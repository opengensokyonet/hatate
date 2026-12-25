//! A request aborted by a protocol part: seen by reads and writes, and what
//! the part is told of the ends.
use alloc::{boxed::Box, sync::Arc};
use core::{
    future::pending,
    task::{Context, Poll, Waker},
};

use hatate_wire::error_code::{ErrorCode, ErrorCodeOf as _};
use nitori_call::ReceiverAccess;
use nitori_codec::{EncodeInto as _, EncodeOn};
use nitori_io::{
    Combine, Write,
    calls::{WriteAllError, WriteAllExt as _},
};

use super::{
    tracked::{
        Connection, Counter, Event, REASON, Request, abort_end, attempt, events, request, run,
    },
    *,
};
use crate::{
    FinishRequestStreamError, ReadRequestStreamError, Server, WriteRequestStreamError,
    protocol::StreamSide,
    request_reader::tests::{get, headers_frame},
    request_writer::tests::{Told, data, response},
};

/// A HEADERS frame whose section requires an insertion that never comes.
fn blocked() -> alloc::vec::Vec<u8> {
    headers_frame(&[0x02, 0x00, 0x80])
}

/// Polls `operation` until it waits, has the part abort `side`, and checks
/// that this wakes the operation.
fn abort_wakes<F: Future>(
    driver: &mut crate::SharedConnectionDriver<Connection>,
    shared: &Connection,
    record: &RequestRecord,
    id: crate::quic::StreamId,
    side: StreamSide,
    operation: F,
) -> F::Output {
    let mut operation = Box::pin(operation);
    assert!(attempt(driver, &mut operation).is_pending());
    let counter = Arc::new(Counter::default());
    let waker = Waker::from(counter.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(operation.as_mut().poll(&mut cx).is_pending());
    record.abort_handle().abort(side, REASON);
    assert_eq!(counter.count(), 0);
    abort_end(shared, id, side);
    assert!(counter.count() > 0, "the abort wakes the operation");
    let Poll::Ready(output) = operation.as_mut().poll(&mut cx) else {
        panic!("the operation ends when it is polled again");
    };
    output
}

#[test]
fn an_abort_wakes_a_read_that_waits_and_is_told_once() {
    // A read that waits for the first octet, for the rest of a frame head and
    // for the dynamic table.
    for bytes in [alloc::vec![], alloc::vec![0x01], blocked()] {
        let mut request = request(Server, &bytes, None);
        let error = abort_wakes(
            &mut request.driver,
            &request.shared,
            &request.record,
            request.id,
            StreamSide::Receive,
            next(&mut request.reader),
        )
        .unwrap_err();
        assert_eq!(error.error_code(), Some(REASON.code()), "{error:?}");
        assert_eq!(request.peer.send.stopped(), Some(REASON.code()));
        assert!(matches!(
            run(&mut request.driver, next(&mut request.reader)),
            Err(ReadRequestStreamError::Failed)
        ));
        assert_eq!(events(), [Event::SideClosed(StreamSide::Receive)]);
        drop(request.reader);
        assert_eq!(events(), [Event::Released(StreamSide::Receive)]);
    }
}

#[test]
fn an_abort_while_a_section_waits_for_the_table_cancels_the_stream_once() {
    let mut request = request(Server, &blocked(), None);
    let error = {
        let mut read = Box::pin(next(&mut request.reader));
        assert!(attempt(&mut request.driver, &mut read).is_pending());
        assert_eq!(request.shared.borrow_mut().blocked_streams(), 1);
        request
            .record
            .abort_handle()
            .abort(StreamSide::Receive, REASON);
        let Poll::Ready(Err(error)) = attempt(&mut request.driver, &mut read) else {
            panic!("the read ends");
        };
        error
    };
    assert_eq!(error.error_code(), Some(REASON.code()), "{error:?}");
    // The stream is not registered as blocked again after it was cancelled.
    assert_eq!(request.shared.borrow_mut().blocked_streams(), 0);
    drop(request.reader);
    assert!(attempt(&mut request.driver, &mut Box::pin(pending::<()>())).is_pending());
    let id = u8::try_from(request.id.get().get()).unwrap();
    let decoder = core::iter::from_fn(|| request.peer_layer.accept_unidirectional())
        .map(|stream| stream.read_available())
        .find(|bytes| bytes.first() == Some(&0x03))
        .expect("the decoder stream");
    // One Stream Cancellation.
    assert_eq!(decoder, [0x03, 0x40 | id]);
}

/// Waits before it writes an octet.
struct Never;

impl<'x, S> EncodeOn<&'x mut S> for Never
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = WriteAllError<<S::Family as Write<()>>::Error>;
    type EncodingOn = impl Future<Output = Result<(), Self::Error>>;

    fn encode_on(self, _: &'x mut S) -> Self::EncodingOn {
        async move {
            pending::<()>().await;
            Ok(())
        }
    }
}

/// The octets of the head `response(200, &[])`.
const HEAD: usize = 5;

#[test]
fn an_abort_wakes_a_write_that_waits() {
    // No room for the head of the response, and for some of a DATA frame:
    // its head, none of its payload, and one octet of it.
    for room in [0, HEAD, HEAD + 2, HEAD + 3] {
        let mut request = request(Server, &[], Some(room));
        let Request {
            driver,
            shared,
            record,
            id,
            writer,
            ..
        } = &mut request;
        let head = HeadersFrame(response(200, &[]));
        if room == 0 {
            let write = head.encode_into(&mut *writer);
            let written = abort_wakes(driver, shared, record, *id, StreamSide::Send, write);
            assert!(
                matches!(
                    written,
                    Err(WriteRequestStreamError::DatagramWithoutSemantics)
                ),
                "{written:?}"
            );
        } else {
            run(driver, head.encode_into(&mut *writer)).unwrap();
            let write = Data(data(b"abc")).encode_into(&mut *writer);
            let written = abort_wakes(driver, shared, record, *id, StreamSide::Send, write);
            assert!(
                matches!(
                    written,
                    Err(WriteRequestStreamError::DatagramWithoutSemantics)
                ),
                "{written:?}"
            );
        }
        assert_eq!(request.peer.receive.reset_code(), Some(REASON.code()));
    }
}

#[test]
fn an_abort_wakes_a_write_whose_payload_is_not_ready() {
    // One whose length is not known yet, and one that has no octet yet.
    let payloads: [Told<_, usize, !>; 2] = [Told::silent(Never), Told::new(Never, Ok(3))];
    for payload in payloads {
        let mut request = request(Server, &[], None);
        let Request {
            driver,
            shared,
            record,
            id,
            writer,
            peer,
            ..
        } = &mut request;
        run(
            driver,
            HeadersFrame(response(200, &[])).encode_into(&mut *writer),
        )
        .unwrap();
        let write = Data(payload).encode_into(&mut *writer);
        let error = abort_wakes(driver, shared, record, *id, StreamSide::Send, write).unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::DatagramWithoutSemantics),
            "{error:?}"
        );
        assert_eq!(peer.receive.reset_code(), Some(REASON.code()));
    }
}

#[test]
fn an_abort_resets_the_sending_end_and_every_write_tells_it() {
    let mut request = request(Server, &[], None);
    let Request {
        driver,
        writer,
        record,
        ..
    } = &mut request;
    run(
        driver,
        HeadersFrame(response(200, &[])).encode_into(&mut *writer),
    )
    .unwrap();
    let mut sink = run(driver, DataFrameHead { len: 1 }.encode_into(&mut *writer)).unwrap();
    record.abort_handle().abort(StreamSide::Send, REASON);
    for _ in 0..2 {
        let error = run(driver, sink.write_all(&b"x"[..], ())).unwrap_err();
        assert!(
            matches!(
                error,
                WriteAllError::Receiver {
                    source: WriteDataPayloadError::Writer {
                        source: WriteRequestStreamError::DatagramWithoutSemantics
                    },
                    ..
                }
            ),
            "{error:?}"
        );
    }
    for _ in 0..2 {
        let error = run(driver, Data(data(b"x")).encode_into(&mut *writer)).unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::DatagramWithoutSemantics),
            "{error:?}"
        );
    }
    assert_eq!(request.peer.receive.reset_code(), Some(REASON.code()));
    assert!(matches!(
        request.writer.finish(),
        Err(FinishRequestStreamError::DatagramWithoutSemantics)
    ));
    assert_eq!(
        events(),
        [
            Event::SideClosed(StreamSide::Send),
            Event::Released(StreamSide::Send)
        ]
    );
}

#[test]
fn an_end_dropped_with_an_abort_that_is_due_carries_it_out() {
    let aborted = request(Server, &get(), None);
    for side in [StreamSide::Receive, StreamSide::Send] {
        aborted.record.abort_handle().abort(side, REASON);
    }
    drop((aborted.reader, aborted.writer));
    assert_eq!(aborted.peer.send.stopped(), Some(REASON.code()));
    assert_eq!(aborted.peer.receive.reset_code(), Some(REASON.code()));

    let dropped = request(Server, &get(), None);
    drop((dropped.reader, dropped.writer));
    assert_eq!(dropped.peer.send.stopped(), Some(ErrorCode::H3_NO_ERROR));
    assert_eq!(
        dropped.peer.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
}

#[test]
fn an_end_tells_once_that_its_side_closed_and_is_released_when_it_is_dropped() {
    let closed = [Event::SideClosed(StreamSide::Send)];
    let released = [Event::Released(StreamSide::Send)];
    for finish in [true, false] {
        let mut request = request(Server, &[], None);
        let mut end = request.writer.into_end();
        let mut writer = RequestStreamWriter::new(&mut end);
        run(
            &mut request.driver,
            HeadersFrame(response(200, &[])).encode_into(&mut writer),
        )
        .unwrap();
        assert_eq!(events(), []);
        if finish {
            writer.finish().unwrap();
        } else {
            writer.reset(ErrorCode::H3_REQUEST_REJECTED);
        }
        assert_eq!(events(), closed);
        // The borrow of the end is over, and the end is still held.
        RequestStreamWriter::new(&mut end).reset(ErrorCode::H3_REQUEST_CANCELLED);
        assert_eq!(events(), []);
        drop(end);
        assert_eq!(events(), released);
    }

    let request = request(Server, &[], None);
    let mut end = request.reader.into_end();
    let mut reader = RequestStreamReader::new(&mut end);
    reader.stop_sending(ErrorCode::H3_EXCESSIVE_LOAD);
    reader.stop_sending(ErrorCode::H3_EXCESSIVE_LOAD);
    assert_eq!(events(), [Event::SideClosed(StreamSide::Receive)]);
    drop(end);
    assert_eq!(events(), [Event::Released(StreamSide::Receive)]);
}
