//! How a writer ends: finished, reset, dropped, given up, or interrupted;
//! and what it tells the reader of its stream.
use core::future::pending;

use nitori_call::ReceiverAccess;
use nitori_codec::EncodeOn;
use nitori_io::{
    Combine, Write,
    calls::{WriteAllError, WriteAllExt as _, WriteAllHostExt as _},
};

use super::{Told, *};
use crate::{
    error::StreamWriteError,
    quic::{FinishSending as _, QuicLayer as _, StopSending as _, StreamIdentity as _},
};

/// A payload that tells a length of 10 and writes `first` and then waits for
/// ever.
struct Stalls;

impl<'x, S> EncodeOn<&'x mut S> for Stalls
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = WriteAllError<<S::Family as Write<()>>::Error>;
    type EncodingOn = impl Future<Output = Result<(), Self::Error>>;
    fn encode_on(self, sink: &'x mut S) -> Self::EncodingOn {
        async move {
            sink.write_all(&b"abc"[..], ()).await?;
            pending::<()>().await;
            Ok(())
        }
    }
}

/// A payload that tells a length of 10 and writes 3 bytes, or fails after 2.
struct Cut {
    fail: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Failure;

impl<'x, S> EncodeOn<&'x mut S> for Cut
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = Result<WriteAllError<<S::Family as Write<()>>::Error>, Failure>;
    type EncodingOn = impl Future<Output = Result<(), Self::Error>>;
    fn encode_on(self, sink: &'x mut S) -> Self::EncodingOn {
        async move {
            if self.fail {
                sink.write_all(&b"ab"[..], ()).await.map_err(Ok)?;
                return Err(Err(Failure));
            }
            sink.write_all(&b"abc"[..], ()).await.map_err(Ok)?;
            Ok(())
        }
    }
}

/// A payload that cannot tell its length.
struct Unknown;

impl<'x, S> EncodeOn<&'x mut S> for Unknown
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = !;
    type EncodingOn = impl Future<Output = Result<(), !>>;
    fn encode_on(self, _: &'x mut S) -> Self::EncodingOn {
        async move { unreachable!("a frame is not made of it") }
    }
}

#[test]
fn a_finished_message_ends_the_stream_and_is_not_reset() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.writer.finish().unwrap();
    assert!(open.peer_receive.finished());
    assert_eq!(open.peer_receive.reset_code(), None);
}

#[test]
fn a_message_that_is_not_complete_is_not_finished() {
    let mut rig = Rig::new();
    // A client that wrote no request head.
    let open = rig.writer(Client);
    let peer = open.peer_receive;
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Incomplete),
        "{error:?}"
    );
    assert!(!peer.finished());
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    // A server that wrote only informational responses.
    let mut open = rig.writer(Server);
    rig.run(open.writer.write_headers(&response(103, &[])))
        .unwrap();
    let peer = open.peer_receive;
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Incomplete),
        "{error:?}"
    );
    assert!(!peer.finished());
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    // With the final response, it is.
    let mut open = rig.writer(Server);
    rig.run(open.writer.write_headers(&response(404, &[])))
        .unwrap();
    open.writer.finish().unwrap();
    assert!(open.peer_receive.finished());
}

#[test]
fn a_writer_dropped_before_it_finished_resets_the_stream() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    assert_eq!(open.peer_receive.reset_code(), None);
    drop(open.writer);
    assert_eq!(
        open.peer_receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    assert!(!open.peer_receive.finished());
}

#[test]
fn a_writer_is_reset_with_the_code_it_is_given() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Server);
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    open.writer.reset(ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(
        open.peer_receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_REJECTED)
    );
}

#[test]
fn the_sending_end_is_given_up_as_it_is_and_the_connection_checks_no_more() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    let id = open.writer.id();
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    let before = open.written();
    assert!(!before.is_empty());
    let Opened {
        writer,
        peer_receive,
        ..
    } = open;
    let mut raw = writer.into_send_stream();
    assert_eq!(raw.stream_id(), id);
    // What is written to it from now on reaches the stream unchecked: a
    // response head on the stream of a request, which the writer refuses.
    let head = [0x01, 0x03, 0x00, 0x00, 0xd9];
    rig.run(async { raw.write_all_unpin(&head[..], ()).await.unwrap() });
    assert_eq!(peer_receive.read_available(), head);
    assert_eq!(peer_receive.reset_code(), None);
    raw.finish().unwrap();
    assert!(peer_receive.finished());
    assert_eq!(peer_receive.reset_code(), None);
}

#[test]
fn a_write_dropped_in_the_middle_abandons_the_writer() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.written();
    {
        let mut write = Box::pin(
            open.writer
                .write_data(Told::new(Stalls, Ok::<_, !>(10_usize))),
        );
        assert!(rig.waits(&mut write), "the payload waits for ever");
    }
    // The frame head and a part of the payload were written.
    assert_eq!(open.written(), [0x00, 10, b'a', b'b', b'c']);
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
    let error = rig
        .run(open.writer.write_headers(&trailers(&[])))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    let peer = open.peer_receive;
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Interrupted),
        "{error:?}"
    );
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn a_payload_that_ends_short_or_fails_leaves_the_frame_cut_and_the_writer_abandoned() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.written();
    let error = rig
        .run(
            open.writer
                .write_data(Told::new(Cut { fail: false }, Ok::<_, !>(10_usize))),
        )
        .unwrap_err();
    let WriteRequestStreamError::PayloadLength { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!((source.length(), source.missing().get()), (10, 7));
    assert_eq!(open.written(), [0x00, 10, b'a', b'b', b'c']);
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );

    let mut open = rig.writer(Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    let error = rig
        .run(
            open.writer
                .write_data(Told::new(Cut { fail: true }, Ok::<_, !>(10_usize))),
        )
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Payload {
                source: Err(Failure)
            }
        ),
        "{error:?}"
    );
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
}

#[test]
fn a_payload_that_cannot_tell_its_length_writes_nothing() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.written();
    let error = rig
        .run(
            open.writer
                .write_data(Told::new(Unknown, Err::<usize, _>(Failure))),
        )
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::PayloadLengthUnknown { source: Failure }
        ),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    rig.run(open.writer.write_data(data(b"x"))).unwrap();
}

#[test]
fn a_stream_the_peer_stopped_fails_the_write_and_the_finish() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Server);
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    open.peer_receive
        .stop_sending(ErrorCode::H3_REQUEST_REJECTED);
    // The code of the peer's STOP_SENDING is in the source.
    let stopped = MemoryWriteError::Stopped {
        code: ErrorCode::H3_REQUEST_REJECTED,
    };
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                if source == stopped
        ),
        "{error:?}"
    );
    let error = rig
        .run(open.writer.write_headers(&trailers(&[])))
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                if source == stopped
        ),
        "{error:?}"
    );
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(
            error,
            FinishRequestStreamError::Stream { source: StreamWriteError { source } }
                if source == stopped
        ),
        "{error:?}"
    );
}

#[test]
fn a_head_written_to_a_stream_the_peer_stopped_fails_with_the_code_of_the_peer() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Server);
    open.peer_receive.stop_sending(ErrorCode::H3_NO_ERROR);
    let error = rig
        .run(open.writer.write_headers(&response(200, &[])))
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Stream {
                source: StreamWriteError {
                    source: MemoryWriteError::Stopped { code }
                }
            } if code == ErrorCode::H3_NO_ERROR
        ),
        "{error:?}"
    );
}

#[test]
fn a_connection_that_ended_is_what_fails_the_write() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Server);
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    rig.own.close(ErrorCode::H3_NO_ERROR);
    rig.settle();
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
    let error = rig
        .run(open.writer.write_headers(&trailers(&[("x-t", "v")])))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
    // A second response is invalid here, but the connection has already ended.
    let error = rig
        .run(open.writer.write_headers(&response(200, &[])))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
}

#[test]
fn the_client_tells_the_reader_of_the_response_the_method_of_its_request() {
    // A response to a HEAD request has the Content-Length of the content it
    // does not carry.
    let response_bytes = {
        let mut head = response(200, &[("content-length", "10")]);
        head.fields = fields(&[("content-length", "10")]);
        let mut bytes = BytesMut::new();
        crate::headers::encode_headers(&head, &mut bytes);
        let mut frame = vec![0x01, u8::try_from(bytes.len()).unwrap()];
        frame.extend(bytes);
        frame
    };
    let mut rig = Rig::new();
    let slot = RequestRecord::new();
    let mut open = rig.writer_sharing(Client, slot.clone());
    let (mut reader, peer) = rig.reader_on_sharing(Client, &response_bytes, &slot);
    peer.end();
    rig.run(
        open.writer
            .write_headers(&get(&[]).with_method(Method::HEAD)),
    )
    .unwrap();
    assert!(matches!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Headers(_)
    ));
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);

    // The same response to a GET request is a message that is short of its
    // content, and to one that was not written at all, it is taken for one.
    let slot = RequestRecord::new();
    let mut open = rig.writer_sharing(Client, slot.clone());
    let (mut reader, peer) = rig.reader_on_sharing(Client, &response_bytes, &slot);
    peer.end();
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    assert!(matches!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Headers(_)
    ));
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
}

/// A head of a request whose method is `method`.
trait WithMethod {
    fn with_method(self, method: Method) -> Self;
}

impl WithMethod for Headers {
    fn with_method(mut self, new: Method) -> Self {
        if let PseudoHeaders::Request(RequestPseudoHeaders::Standard { method, .. }) =
            &mut self.pseudo
        {
            method.value = new;
        }
        self
    }
}

#[test]
fn write_zero_during_write_headers_abandons_writer_and_pre_send_failures_leave_request_record_unset()
 {
    use alloc::rc::Rc;
    use bytes::Buf;
    use core::{
        cell::{Cell, RefCell},
        future::Future,
        pin::{Pin, pin},
        task::{Context, Poll, Waker},
    };
    use nitori_call::{Receiver as _, family_receiver};
    use nitori_io::WriteSegment;

    use crate::{
        ConnectionDriver, LayerChoices,
        quic::{
            BidirectionalStream, FinishSending, LayerEnd, QuicLayer, ResetStream, StreamId,
            StreamIdentity,
        },
        test_support::{
            MemoryLayer, MemoryLayerError, MemoryLayerFuture, MemoryWriteError, memory_layers,
        },
    };

    struct WriteZeroSendStream {
        inner: MemorySendStream,
        budget: Rc<Cell<usize>>,
    }

    family_receiver!(impl [] for WriteZeroSendStream);

    impl nitori_io::Write<()> for WriteZeroSendStream {
        type Error = MemoryWriteError;
        type Report = ();

        fn poll_write<'visit, B: Buf + ?Sized>(
            host: Pin<&mut Self::ReceiverView<'visit>>,
            cx: &mut Context<'_>,
            src: &mut B,
            metadata: &(),
        ) -> Poll<Result<Option<WriteSegment<()>>, MemoryWriteError>>
        where
            Self: 'visit,
        {
            let this = host.get_pin_mut().get_mut();
            if !src.has_remaining() {
                return Poll::Ready(Ok(None));
            }
            let budget = this.budget.get();
            if budget == 0 {
                return Poll::Ready(Ok(None));
            }
            let take = src.chunk().len().min(budget);
            let mut limited = &src.chunk()[..take];
            let mut view = Pin::new(&mut this.inner).view();
            let polled =
                MemorySendStream::poll_write(Pin::new(&mut view), cx, &mut limited, metadata);
            if let Poll::Ready(Ok(Some(ref seg))) = polled {
                let wrote = seg.count.get();
                src.advance(wrote);
                this.budget.set(budget - wrote);
            }
            polled
        }
    }

    impl nitori_sync::IsExclusive for WriteZeroSendStream {
        fn is_exclusive(&self) -> bool {
            nitori_sync::IsExclusive::is_exclusive(&self.inner)
        }
    }

    impl StreamIdentity for WriteZeroSendStream {
        fn stream_id(&self) -> StreamId {
            self.inner.stream_id()
        }
    }

    impl FinishSending for WriteZeroSendStream {
        type Error = MemoryWriteError;

        fn finish(&mut self) -> Result<(), MemoryWriteError> {
            self.inner.finish()
        }
    }

    impl ResetStream for WriteZeroSendStream {
        fn reset(&mut self, code: ErrorCode) {
            self.inner.reset(code);
        }
    }

    #[derive(Clone)]
    struct WriteZeroLayer(MemoryLayer);

    impl QuicLayer for WriteZeroLayer {
        type Error = MemoryLayerError;
        type DefaultShare = nitori_sync::LocalShare;
        type ReceiveStream = MemoryReceiveStream;
        type SendStream = WriteZeroSendStream;
        type AcceptUnidirectional<'a> =
            MemoryLayerFuture<'a, Result<MemoryReceiveStream, MemoryLayerError>>;
        type OpenUnidirectional<'a> =
            MemoryLayerFuture<'a, Result<WriteZeroSendStream, MemoryLayerError>>;
        type AcceptBidirectional<'a> = MemoryLayerFuture<
            'a,
            Result<BidirectionalStream<MemoryReceiveStream, WriteZeroSendStream>, MemoryLayerError>,
        >;
        type OpenBidirectional<'a> = MemoryLayerFuture<
            'a,
            Result<BidirectionalStream<MemoryReceiveStream, WriteZeroSendStream>, MemoryLayerError>,
        >;
        type Ended<'a> = MemoryLayerFuture<'a, LayerEnd>;

        fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
            QuicLayer::accept_unidirectional(&self.0)
        }

        fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
            unreachable!("not used by direct writer test")
        }

        fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
            unreachable!("not used by direct writer test")
        }

        fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
            unreachable!("not used by direct writer test")
        }

        fn close(&self, code: ErrorCode) {
            self.0.close(code);
        }

        fn ended(&self) -> Self::Ended<'_> {
            self.0.ended()
        }
    }

    // 1. WriteZero after 1 byte cuts the HEADERS frame short: write_headers returns
    // Interrupted, writer stays abandoned, and subsequent writes/finish return Interrupted.
    let (own, peer) = memory_layers();
    let driver = Rc::new(RefCell::new(
        ConnectionDriver::<LayerChoices<WriteZeroLayer>>::new(
            WriteZeroLayer(own.clone()),
            Role::Client,
        ),
    ));
    let MemoryBidirectionalStream {
        receive: _own_recv,
        send,
    } = own.open_bidirectional();
    let peer_stream = peer.accept_bidirectional().unwrap();
    let limited = WriteZeroSendStream {
        inner: send,
        budget: Rc::new(Cell::new(1)),
    };
    let mut writer =
        RequestStreamWriter::new(driver.clone(), limited, Client, RequestRecord::new());

    let mut cx = Context::from_waker(Waker::noop());
    let head = get(&[]);
    let err = match pin!(writer.write_headers(&head)).poll(&mut cx) {
        Poll::Ready(Err(err)) => err,
        other => panic!("expected WriteZero failure, got {other:?}"),
    };
    assert!(
        matches!(err, WriteRequestStreamError::Interrupted),
        "{err:?}"
    );
    assert!(writer.stream.send.abandoned());
    assert_eq!(peer_stream.receive.read_available().len(), 1);

    let next_err = match pin!(writer.write_headers(&head)).poll(&mut cx) {
        Poll::Ready(Err(err)) => err,
        other => panic!("expected Interrupted on retry, got {other:?}"),
    };
    assert!(
        matches!(next_err, WriteRequestStreamError::Interrupted),
        "{next_err:?}"
    );
    let data_err = match pin!(writer.write_data(data(b"x"))).poll(&mut cx) {
        Poll::Ready(Err(err)) => err,
        other => panic!("expected Interrupted on write_data, got {other:?}"),
    };
    assert!(
        matches!(data_err, WriteRequestStreamError::Interrupted),
        "{data_err:?}"
    );
    assert!(matches!(
        writer.finish(),
        Err(FinishRequestStreamError::Interrupted)
    ));

    // 2. The same for the head of a DATA frame, after its type.
    let MemoryBidirectionalStream {
        receive: _own_recv,
        send,
    } = own.open_bidirectional();
    let peer_stream = peer.accept_bidirectional().unwrap();
    let budget = Rc::new(Cell::new(usize::MAX));
    let limited = WriteZeroSendStream {
        inner: send,
        budget: budget.clone(),
    };
    let mut writer =
        RequestStreamWriter::new(driver.clone(), limited, Client, RequestRecord::new());
    assert!(matches!(
        pin!(writer.write_headers(&head)).poll(&mut cx),
        Poll::Ready(Ok(_))
    ));
    peer_stream.receive.read_available();
    budget.set(1);
    for _ in 0..2 {
        let written = pin!(writer.write_data(data(b"x"))).poll(&mut cx);
        assert!(
            matches!(
                written,
                Poll::Ready(Err(WriteRequestStreamError::Interrupted))
            ),
            "{written:?}"
        );
        budget.set(usize::MAX);
    }
    assert!(matches!(
        writer.finish(),
        Err(FinishRequestStreamError::Interrupted)
    ));
    assert_eq!(peer_stream.receive.read_available(), [0x00]);

    // 3. Failing before sending (ConnectionEnded) does not prematurely write RequestRecord.
    let mut rig = Rig::new();
    let slot = RequestRecord::new();
    let mut open = rig.writer_sharing(Client, slot.clone());
    rig.own.close(ErrorCode::H3_NO_ERROR);
    rig.settle();
    let err = rig
        .run(
            open.writer
                .write_headers(&get(&[]).with_method(Method::HEAD)),
        )
        .unwrap_err();
    assert!(
        matches!(err, WriteRequestStreamError::ConnectionEnded { .. }),
        "{err:?}"
    );
    assert_eq!(slot.method(), None);
}
