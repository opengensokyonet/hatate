//! A request aborted by a protocol part: seen by reads and writes, and what
//! the part is told of the ends.
use alloc::{boxed::Box, sync::Arc};
use core::{
    future::pending,
    pin::pin,
    task::{Context, Poll, Waker},
};

use hatate_wire::error_code::{ErrorCode, ErrorCodeOf as _};
use iku_semantics::{method::Method, status::StatusCode};
use nitori_call::ReceiverAccess;
use nitori_codec::{EncodeInto as _, EncodeOn};
use nitori_io::{
    AtEndHostExt as _, Combine, FlushHostExt as _, ReadChunkHostExt as _, Write,
    adapters::UnitWriteBuffer,
    calls::{WriteAllError, WriteAllExt as _, WriteAllHostExt as _},
};

use super::{
    tracked::{
        Connection, Counter, Event, REASON, Request, abort_end, attempt, events, request, run,
    },
    *,
};
use crate::{
    ConnectionHandle, FinishRequestStreamError, ReadRequestStreamError, Server,
    WriteRequestStreamError,
    protocol::StreamSide,
    request_stream::tests::received::{data_frame, get, headers_frame, trailers},
    request_stream::tests::written::{self as written, Told, data, response},
};

/// A HEADERS frame whose section requires an insertion that never comes.
fn blocked() -> alloc::vec::Vec<u8> {
    headers_frame(&[0x02, 0x00, 0x80])
}

/// Polls `operation` until it waits, has the part abort `side`, and checks
/// that this wakes the operation, which then ends in one poll.
fn abort_wakes<F: Future>(
    driver: &mut crate::ConnectionDriver<Connection>,
    shared: &Connection,
    record: &RequestRecord,
    id: crate::quic::StreamId,
    side: StreamSide,
    operation: F,
) -> F::Output {
    let (woken, output) = wakes_of_abort(driver, shared, record, id, side, operation);
    assert!(woken > 0, "the abort wakes the operation");
    output
}

/// The same for an operation of which only the stream has the waker, which is
/// woken once.
fn abort_wakes_once<F: Future>(
    driver: &mut crate::ConnectionDriver<Connection>,
    shared: &Connection,
    record: &RequestRecord,
    id: crate::quic::StreamId,
    side: StreamSide,
    operation: F,
) -> F::Output {
    let (woken, output) = wakes_of_abort(driver, shared, record, id, side, operation);
    assert_eq!(woken, 1, "the abort wakes the operation once");
    output
}

/// How often the abort of `side` wakes `operation`, which waits, and what the
/// operation gives in the poll after it.
fn wakes_of_abort<F: Future>(
    driver: &mut crate::ConnectionDriver<Connection>,
    shared: &Connection,
    record: &RequestRecord,
    id: crate::quic::StreamId,
    side: StreamSide,
    operation: F,
) -> (usize, F::Output) {
    let mut operation = Box::pin(operation);
    assert!(attempt(driver, &mut operation).is_pending());
    let counter = Arc::new(Counter::default());
    let waker = Waker::from(counter.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(operation.as_mut().poll(&mut cx).is_pending());
    record.abort_handle().abort(side, REASON);
    assert_eq!(counter.count(), 0);
    abort_end(shared, id, side);
    let woken = counter.count();
    let Poll::Ready(output) = operation.as_mut().poll(&mut cx) else {
        panic!("the operation ends when it is polled again");
    };
    (woken, output)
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
        assert_eq!(
            request
                .shared
                .borrow_mut()
                .direct(|op| op.blocked_streams()),
            1
        );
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
    assert_eq!(
        request
            .shared
            .borrow_mut()
            .direct(|op| op.blocked_streams()),
        0
    );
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

/// What the part is told of a final response that a server writes.
fn answered(status: u16) -> Event {
    Event::FinalResponse(StreamSide::Send, StatusCode::new(status).unwrap())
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
                    Err(WriteRequestStreamError::RequestAborted {
                        source: crate::RequestAbortedError {
                            reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
                        }
                    })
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
                    Err(WriteRequestStreamError::RequestAborted {
                        source: crate::RequestAbortedError {
                            reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
                        }
                    })
                ),
                "{written:?}"
            );
        }
        assert_eq!(request.peer.receive.reset_code(), Some(REASON.code()));
    }
}

/// Trailers that wait while the request turns out to be a CONNECT request are
/// refused, unless the stream is over anyway.
#[test]
fn an_abort_or_the_end_is_told_before_the_tunnel_that_trailers_would_be_in() {
    for aborts in [true, false] {
        let mut request = request(Server, &[], Some(HEAD));
        let head = HeadersFrame(response(200, &[])).encode_into(&mut request.writer);
        run(&mut request.driver, head).unwrap();
        request.record.set(&Method::GET);
        let trailers = HeadersFrame(written::trailers(&[]));
        let mut write = Box::pin(trailers.encode_into(&mut request.writer));
        assert!(attempt(&mut request.driver, &mut write).is_pending());

        let mut cx = Context::from_waker(Waker::noop());
        if aborts {
            let abort = request.record.abort_handle();
            abort.abort(StreamSide::Send, REASON);
            abort_end(&request.shared, request.id, StreamSide::Send);
        } else {
            ConnectionHandle::new(request.shared.clone())
                .unwrap()
                .close(ErrorCode::H3_NO_ERROR)
                .unwrap();
            assert!(pin!(&mut request.driver).poll(&mut cx).is_ready());
        }
        let Poll::Ready(Err(error)) = write.as_mut().poll(&mut cx) else {
            panic!("the write is over");
        };
        let told = match error {
            WriteRequestStreamError::RequestAborted {
                source:
                    crate::RequestAbortedError {
                        reason: crate::protocol::RequestAbort::DatagramWithoutSemantics,
                    },
            } => aborts,
            WriteRequestStreamError::ConnectionEnded { .. } => !aborts,
            _ => false,
        };
        assert!(told, "{aborts} {error:?}");
    }
}

#[test]
fn an_abort_wakes_the_write_of_a_frame_head_that_waits() {
    for room in [HEAD, HEAD + 1] {
        let mut request = request(Server, &[], Some(room));
        let Request {
            driver,
            shared,
            record,
            id,
            writer,
            ..
        } = &mut request;
        run(
            driver,
            HeadersFrame(response(200, &[])).encode_into(&mut *writer),
        )
        .unwrap();
        let write = DataFrameHead { len: 3 }.encode_into(&mut *writer);
        let written = abort_wakes(driver, shared, record, *id, StreamSide::Send, write);
        assert!(
            matches!(
                written,
                Err(WriteRequestStreamError::RequestAborted {
                    source: crate::RequestAbortedError {
                        reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
                    }
                })
            ),
            "{written:?}"
        );
        assert_eq!(request.peer.receive.reset_code(), Some(REASON.code()));
    }
}

#[test]
fn an_abort_wakes_the_write_of_a_payload_that_waits() {
    // After the head of the frame, and after an octet of the payload.
    for room in [HEAD + 2, HEAD + 3] {
        let mut request = request(Server, &[], Some(room));
        let Request {
            driver,
            shared,
            record,
            id,
            writer,
            ..
        } = &mut request;
        run(
            driver,
            HeadersFrame(response(200, &[])).encode_into(&mut *writer),
        )
        .unwrap();
        let mut sink = run(driver, DataFrameHead { len: 3 }.encode_into(&mut *writer)).unwrap();
        let write = sink.write_all(&b"abc"[..], ());
        let written = abort_wakes_once(driver, shared, record, *id, StreamSide::Send, write);
        assert!(
            matches!(
                written,
                Err(WriteAllError::Receiver {
                    source: WriteDataPayloadError::Writer {
                        source: WriteRequestStreamError::RequestAborted {
                            source: crate::RequestAbortedError {
                                reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
                            }
                        }
                    },
                    ..
                })
            ),
            "{written:?}"
        );
        assert_eq!(request.peer.receive.reset_code(), Some(REASON.code()));
    }
}

#[test]
fn an_abort_wakes_a_buffered_frame_that_waits() {
    for room in [HEAD, HEAD + 3] {
        let mut request = request(Server, &[], Some(room));
        let Request {
            driver,
            shared,
            record,
            id,
            writer,
            ..
        } = &mut request;
        run(
            driver,
            HeadersFrame(response(200, &[])).encode_into(&mut *writer),
        )
        .unwrap();
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0; 4]).unwrap());
        run(driver, buffer.as_mut().write_all(&b"abc"[..], ())).unwrap();
        let flush = buffer.as_mut().flush();
        let written = abort_wakes(driver, shared, record, *id, StreamSide::Send, flush);
        assert!(
            matches!(
                written,
                Err(WriteRequestStreamError::RequestAborted {
                    source: crate::RequestAbortedError {
                        reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
                    }
                })
            ),
            "{written:?}"
        );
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
            matches!(
                error,
                WriteRequestStreamError::RequestAborted {
                    source: crate::RequestAbortedError {
                        reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
                    }
                }
            ),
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
                        source: WriteRequestStreamError::RequestAborted {
                            source: crate::RequestAbortedError {
                                reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
                            }
                        }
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
            matches!(
                error,
                WriteRequestStreamError::RequestAborted {
                    source: crate::RequestAbortedError {
                        reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
                    }
                }
            ),
            "{error:?}"
        );
    }
    assert_eq!(request.peer.receive.reset_code(), Some(REASON.code()));
    assert!(matches!(
        request.writer.finish(),
        Err(FinishRequestStreamError::RequestAborted {
            source: crate::RequestAbortedError {
                reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    assert_eq!(
        events(),
        [
            answered(200),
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
        let mut end = request.writer;
        let mut writer = &mut end;
        run(
            &mut request.driver,
            HeadersFrame(response(200, &[])).encode_into(&mut writer),
        )
        .unwrap();
        assert_eq!(events(), [answered(200)]);
        if finish {
            writer.0.0.finish().unwrap();
        } else {
            writer.0.0.reset(ErrorCode::H3_REQUEST_REJECTED);
        }
        assert_eq!(events(), closed);
        // The borrow of the end is over, and the end is still held.
        end.0.0.reset(ErrorCode::H3_REQUEST_CANCELLED);
        assert_eq!(events(), []);
        drop(end);
        assert_eq!(events(), released);
    }

    let request = request(Server, &[], None);
    let mut end = request.reader;
    let reader = &mut end;
    reader.stop_in_place(ErrorCode::H3_EXCESSIVE_LOAD);
    reader.stop_in_place(ErrorCode::H3_EXCESSIVE_LOAD);
    assert_eq!(events(), [Event::SideClosed(StreamSide::Receive)]);
    drop(end);
    assert_eq!(events(), [Event::Released(StreamSide::Receive)]);
}

#[test]
fn an_abort_fails_a_read_of_the_content_before_and_after_it() {
    let message = [get(), data_frame(b"abc"), trailers(&[("x-t", "v")])].concat();
    for frames in [1, 3] {
        let mut request = request(Server, &message, None);
        for _ in 0..frames {
            run(&mut request.driver, next(&mut request.reader)).unwrap();
        }
        request
            .record
            .abort_handle()
            .abort(StreamSide::Receive, REASON);
        let mut stream = pin!(request.reader.into_data_stream().unwrap());
        let error = run(&mut request.driver, stream.as_mut().at_end()).unwrap_err();
        assert_eq!(
            error.error_code(),
            Some(REASON.code()),
            "{frames} {error:?}"
        );
        let error = run(&mut request.driver, stream.read_chunk(most())).unwrap_err();
        assert!(
            matches!(error, ReadRequestStreamError::Failed),
            "{frames} {error:?}"
        );
    }
}
