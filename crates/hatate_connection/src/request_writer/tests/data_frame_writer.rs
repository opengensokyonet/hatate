//! DATA frames written from a buffer the application gives, through the sink
//! a writer lends ([`DataFrameWriter`]) and `UnitWriteBuffer`.
use alloc::rc::Rc;
use core::{
    cell::{Cell, RefCell},
    future::Future,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use bytes::Buf;
use nitori_call::{Receiver as _, family_receiver};
use nitori_io::{WriteSegment, adapters::UnitWriteBuffer, prelude::*};

use super::*;
use crate::{
    ConnectionDriver, LayerChoices,
    error::StreamWriteError,
    quic::{
        BidirectionalStream, FinishSending, LayerEnd, QuicLayer, ResetStream, StopSending as _,
        StreamId,
    },
    test_support::{MemoryLayer, MemoryLayerError, MemoryLayerFuture, memory_layers},
};

/// The buffer of a writer on the in-memory layer, with storage of `N` bytes.
type Buffer<'w, const N: usize> = UnitWriteBuffer<DataFrameWriter<'w, Shared>, [u8; N]>;

/// A buffer of `N` bytes in front of `writer`.
fn buffer<const N: usize>(writer: &mut Writer<impl RequestStreamRole>) -> Buffer<'_, N> {
    UnitWriteBuffer::new(writer.data_frame_writer(), [0; N]).unwrap()
}

/// Polls `future` with a waker that does nothing until it is ready: its
/// output, and how many polls were `Pending`.
fn until_ready<F: Future>(future: F) -> (F::Output, usize) {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for pending in 0..1000 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return (output, pending);
        }
    }
    panic!("the future is stuck")
}

#[test]
fn a_full_buffer_is_written_as_one_frame_and_a_flush_writes_what_it_holds() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    let head = get(&[]);
    rig.run(open.writer.write_headers(&head)).unwrap();
    let mut wire = open.written();
    {
        let mut buffer = pin!(buffer::<4>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"abcdefghij"[..], ()))
            .unwrap();
        // Each full storage went out as a DATA frame of four bytes when the
        // write needed room; the last two bytes are held.
        let written = open.peer_receive.read_available();
        assert_eq!(
            written,
            [
                0x00, 4, b'a', b'b', b'c', b'd', 0x00, 4, b'e', b'f', b'g', b'h'
            ]
        );
        wire.extend(written);
        assert_eq!(buffer.buffer(), b"ij");
        rig.run(buffer.as_mut().flush()).unwrap();
        let written = open.peer_receive.read_available();
        assert_eq!(written, [0x00, 2, b'i', b'j']);
        wire.extend(written);
        // An empty buffer writes no frame.
        rig.run(buffer.as_mut().flush()).unwrap();
        assert_eq!(open.peer_receive.read_available(), Vec::<u8>::new());
    }
    assert_eq!(
        read_back(&mut rig, Server, &wire),
        [
            Seen::Headers(head),
            Seen::Data(b"abcd".to_vec()),
            Seen::Data(b"efgh".to_vec()),
            Seen::Data(b"ij".to_vec()),
        ]
    );
}

#[test]
fn a_frame_longer_than_63_bytes_has_a_two_byte_length() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.written();
    let body = [7u8; 300];
    {
        let mut buffer = pin!(buffer::<300>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&body[..], ())).unwrap();
        // The storage is full, and is written out when it is flushed.
        assert_eq!(open.peer_receive.read_available(), Vec::<u8>::new());
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    let bytes = open.written();
    assert_eq!(&bytes[..3], &[0x00, 0x41, 0x2c]);
    assert_eq!(&bytes[3..], &body[..]);
}

#[test]
fn buffered_frames_and_the_frames_written_around_them_keep_their_order() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Server);
    let head = response(200, &[]);
    let tail = trailers(&[("x-trailer", "done")]);
    rig.run(open.writer.write_frame(frame::Headers(&head)))
        .unwrap();
    rig.run(open.writer.write_data(data(b"one"))).unwrap();
    {
        let mut buffer = pin!(buffer::<8>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"two"[..], ())).unwrap();
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    rig.run(open.writer.write_frame(frame::Data(data(b"three"))))
        .unwrap();
    {
        let mut buffer = pin!(buffer::<8>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"four"[..], ()))
            .unwrap();
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    rig.run(open.writer.write_headers(&tail)).unwrap();
    let bytes = open.written();
    open.writer.finish().unwrap();
    assert_eq!(
        read_back(&mut rig, Client, &bytes),
        [
            Seen::Headers(head),
            Seen::Data(b"one".to_vec()),
            Seen::Data(b"two".to_vec()),
            Seen::Data(b"three".to_vec()),
            Seen::Data(b"four".to_vec()),
            Seen::Headers(tail),
        ]
    );
}

#[test]
fn a_tunnel_is_written_through_the_buffer() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    rig.run(open.writer.write_headers(&connect())).unwrap();
    {
        let mut buffer = pin!(buffer::<6>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"tunnel bytes"[..], ()))
            .unwrap();
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    let bytes = open.written();
    assert_eq!(
        read_back(&mut rig, Server, &bytes),
        [
            Seen::Headers(connect()),
            Seen::Data(b"tunnel".to_vec()),
            Seen::Data(b" bytes".to_vec()),
        ]
    );
}

#[test]
fn a_frame_out_of_place_is_refused_and_the_buffer_keeps_its_bytes() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Client);
    {
        // Before the head.
        let mut buffer = pin!(buffer::<4>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"ab"[..], ())).unwrap();
        let error = rig.run(buffer.as_mut().flush()).unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::DataBeforeHead),
            "{error:?}"
        );
        assert_eq!(buffer.buffer(), b"ab");
        // A full storage that a write must write out first is refused too.
        rig.run(buffer.as_mut().write_all(&b"cd"[..], ())).unwrap();
        let error = rig
            .run(buffer.as_mut().write_all(&b"e"[..], ()))
            .unwrap_err();
        assert!(
            matches!(
                error,
                WriteAllError::Receiver {
                    source: WriteRequestStreamError::DataBeforeHead,
                    completed: 0,
                }
            ),
            "{error:?}"
        );
        assert_eq!(buffer.buffer(), b"abcd");
    }
    assert_eq!(open.written(), Vec::<u8>::new());
    // The writer is as it was, and the bytes the buffer held are gone.
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    rig.run(open.writer.write_headers(&trailers(&[]))).unwrap();
    open.written();
    {
        // After the trailers.
        let mut buffer = pin!(buffer::<4>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"ab"[..], ())).unwrap();
        let error = rig.run(buffer.as_mut().flush()).unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::FrameAfterTrailers),
            "{error:?}"
        );
    }
    {
        // A flush with nothing held checks the writer only.
        let mut buffer = pin!(buffer::<4>(&mut open.writer));
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    assert_eq!(open.written(), Vec::<u8>::new());
    open.writer.finish().unwrap();
}

#[test]
fn a_stream_the_peer_stopped_fails_the_frame_and_the_writes_after_it() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Server);
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    open.written();
    open.peer_receive
        .stop_sending(ErrorCode::H3_REQUEST_REJECTED);
    let stopped = MemoryWriteError::Stopped {
        code: ErrorCode::H3_REQUEST_REJECTED,
    };
    {
        let mut buffer = pin!(buffer::<4>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"ab"[..], ())).unwrap();
        let error = rig.run(buffer.as_mut().flush()).unwrap_err();
        assert!(
            matches!(
                &error,
                WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                    if *source == stopped
            ),
            "{error:?}"
        );
        // The failure left no frame half written: the writer is not
        // abandoned, and the stream fails again.
        let error = rig.run(buffer.as_mut().flush()).unwrap_err();
        assert!(
            matches!(
                &error,
                WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                    if *source == stopped
            ),
            "{error:?}"
        );
    }
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(
            &error,
            WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                if *source == stopped
        ),
        "{error:?}"
    );
}

/// The sending end of an in-memory stream that waits before every write and
/// then takes at most `step` bytes; once it took the bytes `budget` allows,
/// if it allows a number, it fails as a stream the peer stopped.
struct TrickleSendStream {
    inner: MemorySendStream,
    step: usize,
    ready: bool,
    budget: Rc<Cell<Option<usize>>>,
}

family_receiver!(impl [] for TrickleSendStream);

impl nitori_io::Write<()> for TrickleSendStream {
    type Error = MemoryWriteError;
    type Report = ();

    fn poll_write<'visit, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, MemoryWriteError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        if !this.ready {
            this.ready = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        this.ready = false;
        let budget = this.budget.get();
        if budget == Some(0) {
            return Poll::Ready(Err(MemoryWriteError::Stopped {
                code: ErrorCode::H3_REQUEST_REJECTED,
            }));
        }
        let take = input
            .chunk()
            .len()
            .min(this.step)
            .min(budget.unwrap_or(usize::MAX));
        let mut limited = &input.chunk()[..take];
        let mut view = Pin::new(&mut this.inner).view();
        let polled = <MemorySendStream as nitori_io::Write<()>>::poll_write(
            Pin::new(&mut view),
            cx,
            &mut limited,
            options,
        );
        if let Poll::Ready(Ok(Some(segment))) = &polled {
            input.advance(segment.count.get());
            this.budget
                .set(budget.map(|budget| budget - segment.count.get()));
        }
        polled
    }
}

impl nitori_sync::IsExclusive for TrickleSendStream {
    fn is_exclusive(&self) -> bool {
        nitori_sync::IsExclusive::is_exclusive(&self.inner)
    }
}

impl StreamIdentity for TrickleSendStream {
    fn stream_id(&self) -> StreamId {
        self.inner.stream_id()
    }
}

impl FinishSending for TrickleSendStream {
    type Error = MemoryWriteError;

    fn finish(&mut self) -> Result<(), MemoryWriteError> {
        self.inner.finish()
    }
}

impl ResetStream for TrickleSendStream {
    fn reset(&mut self, code: ErrorCode) {
        self.inner.reset(code);
    }
}

/// The in-memory layer, whose request streams are written through a
/// [`TrickleSendStream`]; only the test opens them.
#[derive(Clone)]
struct TrickleLayer(MemoryLayer);

impl QuicLayer for TrickleLayer {
    type Error = MemoryLayerError;
    type DefaultShare = nitori_sync::LocalShare;
    type ReceiveStream = MemoryReceiveStream;
    type SendStream = TrickleSendStream;
    type AcceptUnidirectional<'a> =
        MemoryLayerFuture<'a, Result<MemoryReceiveStream, MemoryLayerError>>;
    type OpenUnidirectional<'a> =
        MemoryLayerFuture<'a, Result<TrickleSendStream, MemoryLayerError>>;
    type AcceptBidirectional<'a> = MemoryLayerFuture<
        'a,
        Result<BidirectionalStream<MemoryReceiveStream, TrickleSendStream>, MemoryLayerError>,
    >;
    type OpenBidirectional<'a> = MemoryLayerFuture<
        'a,
        Result<BidirectionalStream<MemoryReceiveStream, TrickleSendStream>, MemoryLayerError>,
    >;
    type Ended<'a> = MemoryLayerFuture<'a, LayerEnd>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        QuicLayer::accept_unidirectional(&self.0)
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        unreachable!("the test opens no stream through the layer")
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        unreachable!("the test opens no stream through the layer")
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        unreachable!("the test opens no stream through the layer")
    }

    fn close(&self, code: ErrorCode) {
        self.0.close(code);
    }

    fn ended(&self) -> Self::Ended<'_> {
        self.0.ended()
    }
}

/// A client's writer on a [`TrickleSendStream`], with the head of a request
/// written.
struct Trickling {
    writer: RequestStreamWriter<Rc<RefCell<ConnectionDriver<LayerChoices<TrickleLayer>>>>, Client>,
    /// The receiving end of the peer, with the head read.
    peer: MemoryReceiveStream,
    /// How many more bytes the sending end takes before it fails, if it does.
    budget: Rc<Cell<Option<usize>>>,
}

/// A [`Trickling`] writer whose sending end takes at most `step` bytes at a
/// time.
fn trickling_writer(step: usize) -> Trickling {
    let (own, peer) = memory_layers();
    let driver = Rc::new(RefCell::new(
        ConnectionDriver::<LayerChoices<TrickleLayer>>::new(
            TrickleLayer(own.clone()),
            Role::Client,
        ),
    ));
    let MemoryBidirectionalStream { send, .. } = own.open_bidirectional();
    let peer_stream = peer.accept_bidirectional().unwrap();
    let budget = Rc::new(Cell::new(None));
    let send = TrickleSendStream {
        inner: send,
        step,
        ready: false,
        budget: budget.clone(),
    };
    let mut writer = RequestStreamWriter::new(driver, send, Client, RequestRecord::new());
    let (written, _) = until_ready(writer.write_headers(&get(&[])));
    written.unwrap();
    peer_stream.receive.read_available();
    Trickling {
        writer,
        peer: peer_stream.receive,
        budget,
    }
}

#[test]
fn a_frame_written_out_waits_with_the_sending_end_and_goes_on_from_where_it_was() {
    let Trickling {
        mut writer, peer, ..
    } = trickling_writer(2);
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 5]).unwrap());
        let (written, pending) = until_ready(buffer.as_mut().write_all(&b"hello world"[..], ()));
        written.unwrap();
        // Two frames of five bytes, each written two bytes after a wait:
        // one write of the head and three of the payload.
        assert_eq!(pending, 8);
        let (flushed, pending) = until_ready(buffer.as_mut().flush());
        flushed.unwrap();
        assert_eq!(pending, 2);
    }
    assert_eq!(
        peer.read_available(),
        [
            0x00, 5, b'h', b'e', b'l', b'l', b'o', 0x00, 5, b' ', b'w', b'o', b'r', b'l', 0x00, 1,
            b'd'
        ]
    );
    writer.finish().unwrap();
    assert!(peer.finished());
}

#[test]
fn a_buffer_dropped_while_it_writes_a_frame_out_abandons_the_writer() {
    let Trickling {
        mut writer, peer, ..
    } = trickling_writer(1);
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 4]).unwrap());
        let (written, _) = until_ready(buffer.as_mut().write_all(&b"abcd"[..], ()));
        written.unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut flush = pin!(buffer.as_mut().flush());
        // The sending end waits, then takes the first byte of the head of
        // the frame, and waits again.
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        assert!(flush.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(peer.read_available(), [0x00]);
    let (error, _) = until_ready(writer.write_data(data(b"x")));
    assert!(
        matches!(error, Err(WriteRequestStreamError::Interrupted)),
        "{error:?}"
    );
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 4]).unwrap());
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(error, Err(WriteRequestStreamError::Interrupted)),
            "{error:?}"
        );
        let (written, _) = until_ready(buffer.as_mut().write_all(&b"ab"[..], ()));
        written.unwrap();
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(error, Err(WriteRequestStreamError::Interrupted)),
            "{error:?}"
        );
    }
    assert_eq!(peer.read_available(), Vec::<u8>::new());
    assert_eq!(peer.reset_code(), None);
    drop(writer);
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn a_frame_that_failed_after_part_of_it_was_written_is_not_written_again() {
    let Trickling {
        mut writer,
        peer,
        budget,
    } = trickling_writer(1);
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 4]).unwrap());
        let (written, _) = until_ready(buffer.as_mut().write_all(&b"abcd"[..], ()));
        written.unwrap();
        // The stream fails once it took the head of the frame and a byte
        // of the payload.
        budget.set(Some(3));
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(
                error,
                Err(WriteRequestStreamError::Stream {
                    source: StreamWriteError {
                        source: MemoryWriteError::Stopped { .. }
                    }
                })
            ),
            "{error:?}"
        );
        assert_eq!(peer.read_available(), [0x00, 4, b'a']);
        // The buffer kept its bytes and writes them out again as a new
        // frame, which the writer refuses: it would follow the part.
        assert_eq!(buffer.buffer(), b"abcd");
        budget.set(None);
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(error, Err(WriteRequestStreamError::Interrupted)),
            "{error:?}"
        );
        let (error, _) = until_ready(buffer.as_mut().write_all(&b"e"[..], ()));
        assert!(
            matches!(
                error,
                Err(WriteAllError::Receiver {
                    source: WriteRequestStreamError::Interrupted,
                    ..
                })
            ),
            "{error:?}"
        );
    }
    assert_eq!(peer.read_available(), Vec::<u8>::new());
    let (error, _) = until_ready(writer.write_data(data(b"x")));
    assert!(
        matches!(error, Err(WriteRequestStreamError::Interrupted)),
        "{error:?}"
    );
    drop(writer);
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn a_frame_that_failed_before_any_of_it_was_written_leaves_the_writer_as_it_was() {
    let Trickling {
        mut writer,
        peer,
        budget,
    } = trickling_writer(4);
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 4]).unwrap());
        let (written, _) = until_ready(buffer.as_mut().write_all(&b"abcd"[..], ()));
        written.unwrap();
        budget.set(Some(0));
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(error, Err(WriteRequestStreamError::Stream { .. })),
            "{error:?}"
        );
        assert_eq!(peer.read_available(), Vec::<u8>::new());
        // Nothing was put out: the buffer writes its bytes out again.
        budget.set(None);
        let (flushed, _) = until_ready(buffer.as_mut().flush());
        flushed.unwrap();
    }
    assert_eq!(peer.read_available(), [0x00, 4, b'a', b'b', b'c', b'd']);
    writer.finish().unwrap();
    assert!(peer.finished());
}
