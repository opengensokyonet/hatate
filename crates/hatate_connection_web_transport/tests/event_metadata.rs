//! Mark each byte on the receiving side of a real WebTransport session.
//! A field's metadata must reproduce its bytes and their stream offsets in wire order.
#![feature(impl_trait_in_assoc_type)]
#[path = "event_metadata/application.rs"]
mod application;
mod common;
#[path = "event_metadata/streams.rs"]
mod streams;

use std::{
    num::NonZeroUsize,
    ops::Range,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll},
};

use bytes::{BufMut, Bytes};
use common::{CLIENT_CONTROL, data_frame, drive, poll, response, wire_connect};
use hatate_connection::{
    ConnectionConfig, ConnectionCore, ConnectionHandle, Http, LayerChoices, RequestStreamFrame,
    Server,
    quic::{
        BidirectionalStream, DatagramFrameLimits, DatagramLayer, QuicLayer, ResetStreamAtLayer,
        SendDatagramError, StopSending, StreamId, StreamIdentity,
    },
    test_support::{
        MemoryBidirectionalStream, MemoryLayer, MemoryReadError, MemoryReceiveStream,
        MemorySendStream, memory_layers,
    },
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    NextEventError, ReceivedClose, RunningSession, Session, SessionEnd, SessionEvent,
    TerminatedSessionError,
};
use hatate_wire::{Role, error_code::ErrorCode};
use nitori_call::{Receiver, family_receiver};
use nitori_driver::nitori_hetero::list::list;
use nitori_io::{
    ChunkResult, ChunkSegment, Combine, Read, ReadChunk, ReadChunkHostExt as _, ReadResult,
    ReadSegment, Skip,
};
use sakuya_var_int::VarIntWidth;

#[derive(Default)]
struct Marks {
    bytes: Vec<u8>,
    offsets: Vec<usize>,
}

impl Clone for Marks {
    fn clone(&self) -> Self {
        streams::record_clone(self);
        Self {
            bytes: self.bytes.clone(),
            offsets: self.offsets.clone(),
        }
    }
}

impl Combine for Marks {
    fn combine(mut self, next: Self) -> Self {
        self.bytes.extend(next.bytes);
        self.offsets.extend(next.offsets);
        self
    }
}

#[derive(Clone)]
struct Marked {
    stream: MemoryReceiveStream,
    offset: Rc<std::cell::Cell<usize>>,
}

impl Marked {
    fn new(stream: MemoryReceiveStream) -> Self {
        Self {
            stream,
            offset: Default::default(),
        }
    }
}

family_receiver!(impl [] for Marked);

impl Read for Marked {
    type Error = MemoryReadError;
    type Metadata = Marks;
    fn poll_read<'v, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        out: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        if !out.has_remaining_mut() {
            return Poll::Ready(Ok(None));
        }
        Self::poll_read_chunk(host, cx, NonZeroUsize::MIN).map_ok(|chunk| {
            chunk.map(|segment| {
                out.put_slice(&segment.chunk);
                ReadSegment {
                    count: NonZeroUsize::MIN,
                    metadata: segment.metadata,
                }
            })
        })
    }
}

impl ReadChunk for Marked {
    type Chunk = Bytes;
    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        _: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let mut view = Pin::new(&mut this.stream).view();
        MemoryReceiveStream::poll_read_chunk(Pin::new(&mut view), cx, NonZeroUsize::MIN).map_ok(
            |chunk| {
                chunk.map(|segment| {
                    let start = this.offset.get();
                    this.offset.set(start + segment.chunk.len());
                    ChunkSegment {
                        metadata: Marks {
                            bytes: segment.chunk.to_vec(),
                            offsets: (start..this.offset.get()).collect(),
                        },
                        chunk: segment.chunk,
                    }
                })
            },
        )
    }
}

impl Skip for Marked {
    fn poll_skip<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: usize,
    ) -> Poll<Result<Option<usize>, MemoryReadError>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let mut view = Pin::new(&mut this.stream).view();
        MemoryReceiveStream::poll_skip(Pin::new(&mut view), cx, maximum).map_ok(|count| {
            this.offset
                .set(this.offset.get() + count.unwrap_or_default());
            count
        })
    }
}

impl nitori_sync::IsExclusive for Marked {
    fn is_exclusive(&self) -> bool {
        nitori_sync::IsExclusive::is_exclusive(&self.stream)
    }
}

impl StreamIdentity for Marked {
    fn stream_id(&self) -> StreamId {
        self.stream.stream_id()
    }
}

impl StopSending for Marked {
    fn stop_sending(&mut self, code: ErrorCode) {
        self.stream.stop_sending(code)
    }
}

#[derive(Clone)]
struct MarkedLayer(MemoryLayer);

type Bidi = BidirectionalStream<Marked, MemorySendStream>;

impl QuicLayer for MarkedLayer {
    type Error = <MemoryLayer as QuicLayer>::Error;
    type DefaultShare = nitori_sync::LocalShare;
    type SendStream = MemorySendStream;
    type ReceiveStream = Marked;
    type AcceptUnidirectional<'a> = impl Future<Output = Result<Marked, Self::Error>> + 'a;
    type OpenUnidirectional<'a> = <MemoryLayer as QuicLayer>::OpenUnidirectional<'a>;
    type AcceptBidirectional<'a> = impl Future<Output = Result<Bidi, Self::Error>> + 'a;
    type OpenBidirectional<'a> = impl Future<Output = Result<Bidi, Self::Error>> + 'a;
    type Ended<'a> = <MemoryLayer as QuicLayer>::Ended<'a>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        async {
            QuicLayer::accept_unidirectional(&self.0)
                .await
                .map(Marked::new)
        }
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        QuicLayer::open_unidirectional(&self.0)
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        async {
            let stream = QuicLayer::accept_bidirectional(&self.0).await?;
            Ok(Bidi {
                receive: Marked::new(stream.receive),
                send: stream.send,
            })
        }
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        async {
            let stream = QuicLayer::open_bidirectional(&self.0).await?;
            Ok(Bidi {
                receive: Marked::new(stream.receive),
                send: stream.send,
            })
        }
    }

    fn close(&self, code: ErrorCode) {
        self.0.close(code)
    }
    fn ended(&self) -> Self::Ended<'_> {
        self.0.ended()
    }
}

impl hatate_connection::quic::PeerStreamLimit for MarkedLayer {
    fn peer_limit(
        &self,
        direction: hatate_connection::quic::StreamDirection,
    ) -> Result<sakuya_var_int::VarInt, Self::Error> {
        self.0.peer_limit(direction)
    }
}

impl DatagramLayer for MarkedLayer {
    type DatagramMetadata = ();
    type ReceiveDatagram<'a> = <MemoryLayer as DatagramLayer>::ReceiveDatagram<'a>;
    fn local_advertises_datagrams(&self) -> Result<bool, Self::Error> {
        self.0.local_advertises_datagrams()
    }
    fn datagram_frame_limits(&self) -> Result<Option<DatagramFrameLimits>, Self::Error> {
        self.0.datagram_frame_limits()
    }
    fn send_datagram(&self, payload: Bytes) -> Result<(), SendDatagramError<Self::Error>> {
        self.0.send_datagram(payload)
    }
    fn receive_datagram(&self) -> Self::ReceiveDatagram<'_> {
        self.0.receive_datagram()
    }
}
impl ResetStreamAtLayer for MarkedLayer {
    fn local_advertises_reset_stream_at(&self) -> Result<bool, Self::Error> {
        self.0.local_advertises_reset_stream_at()
    }
    fn peer_advertises_reset_stream_at(&self) -> Result<bool, Self::Error> {
        self.0.peer_advertises_reset_stream_at()
    }
}

struct MarkedWt;
hatate_connection::composition!(
    impl for MarkedWt: LayerChoices<MarkedLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        hatate_connection_web_transport::Part,
    ]
);

type Shared = Rc<hatate_connection::test_support::Driven<MarkedWt>>;

/// A bare client and the established session of the marked server.
struct Rig {
    peer: MemoryLayer,
    streams: hatate_connection_web_transport::SharedSession<Shared>,
    stream: MemoryBidirectionalStream,
    sent: usize,
    session: RunningSession<
        Shared,
        Server,
        hatate_connection_web_transport::LocalSession<Shared, Server>,
    >,
    driver: Shared,
}

fn complete<F: Future>(driver: &Shared, future: F) -> F::Output {
    let mut f = pin!(future);
    for _ in 0..100 {
        if let Poll::Ready(result) = poll(f.as_mut()) {
            return result;
        }
        assert!(poll(Pin::new(&mut *driver.driver())).is_pending());
    }
    panic!("the operation did not complete")
}

impl Rig {
    fn new() -> Self {
        let (peer, layer) = memory_layers();
        let driver = Rc::new(hatate_connection::test_support::Driven::new(
            ConnectionCore::<MarkedWt>::with_settings(
                MarkedLayer(layer),
                Role::Server,
                ConnectionConfig::default(),
                hatate_connection::protocol::PartLocals(list![
                    (),
                    hatate_connection_extended_connect::Settings::enabled(),
                    hatate_connection_datagram::Config::enabled(),
                    hatate_connection_web_transport::Config::enabled()
                ]),
            )
            .unwrap(),
        ));
        let handle = ConnectionHandle::new(driver.clone()).unwrap();
        assert!(poll(Pin::new(&mut *driver.driver())).is_pending());
        let control = peer.open_unidirectional();
        control.write(&CLIENT_CONTROL);
        let stream = peer.open_bidirectional();
        let request_head = wire_connect();
        stream.send.write(&request_head);
        let mut request = complete(&driver, handle.accept_request()).unwrap();
        let head = complete(
            &driver,
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        )
        .unwrap();
        assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
        complete(&driver, handle.peer_settings(|_| ())).unwrap();
        let session = Session::declare(request).unwrap();
        let session = crate::common::running(
            complete(&driver, session.write_response(response(200))).unwrap(),
        );
        let streams = session.session.clone();
        Self {
            peer,
            streams,
            stream,
            sent: request_head.len(),
            session,
            driver,
        }
    }

    fn write_frames(&mut self, frames: &[u8]) {
        self.stream.send.write(frames);
        self.sent += frames.len();
    }

    /// Offsets of just the DATA payload, measured by the sending side.
    fn send(&mut self, capsules: &[u8]) -> Range<usize> {
        self.write_frames(&data_frame(capsules));
        self.sent - capsules.len()..self.sent
    }

    fn fragmented(&mut self, capsules: &[u8]) -> Vec<usize> {
        capsules
            .iter()
            .flat_map(|&byte| self.send(&[byte]))
            .collect()
    }

    /// Poll the next event until it needs more input, then drop the read.
    fn cancel(&mut self) {
        let mut event = pin!(drive(
            &mut self.session.driver,
            self.session.reader.next_event()
        ));
        assert!(poll(event.as_mut()).is_pending());
    }

    fn event(
        &mut self,
    ) -> SessionEvent<
        '_,
        Shared,
        Server,
        hatate_connection_web_transport::LocalSession<Shared, Server>,
    > {
        complete(
            &self.driver,
            drive(&mut self.session.driver, self.session.reader.next_event()),
        )
        .unwrap()
    }

    fn close(&mut self) -> ReceivedClose<Marks> {
        match self.event() {
            SessionEvent::Closed(close) => close,
            other => panic!("expected a close, got {other:?}"),
        }
    }

    fn assert_closed_once(&mut self) {
        assert!(matches!(
            poll(pin!(self.session.reader.next_event())),
            Poll::Ready(Err(NextEventError::Inactive {
                source: TerminatedSessionError {
                    end: SessionEnd::PeerClosed
                }
            }))
        ));
    }

    /// Each byte arrives in its own DATA frame with a fresh application wait.
    /// Use only for prefixes that cannot yet produce an event.
    fn cancel_after_each_byte(&mut self, prefix: &[u8]) -> Vec<usize> {
        let mut offsets = Vec::new();
        for &byte in prefix {
            offsets.extend(self.send(&[byte]));
            self.cancel();
        }
        offsets
    }
}

// WT_CLOSE_SESSION in four bytes, length six in two bytes.
const CLOSE: &[u8] = &[0x80, 0, 0x28, 0x43, 0x40, 6, 1, 2, 3, 4, b'o', b'k'];

fn verify(close: ReceivedClose<Marks>, offsets: impl IntoIterator<Item = usize>) {
    let offsets: Vec<_> = offsets.into_iter().collect();
    assert_eq!(offsets.len(), CLOSE.len());
    assert_eq!(close.application_error_code(), 0x01020304);
    assert_eq!(close.application_error_message(), "ok");
    let ReceivedClose::Capsule { header, value } = close else {
        panic!("expected capsule")
    };
    let h = header.capsule_header();
    assert_eq!(h.capsule_type_field().width(), VarIntWidth::Four);
    assert_eq!(h.length_field().width(), VarIntWidth::Two);
    assert_eq!(h.capsule_type.metadata.bytes, &CLOSE[..4]);
    assert_eq!(h.length.metadata.bytes, &CLOSE[4..6]);
    assert_eq!(value.application_error_code.metadata.bytes, &CLOSE[6..10]);
    assert_eq!(value.application_error_message.metadata.bytes, b"ok");
    assert_eq!(h.capsule_type.metadata.offsets, &offsets[..4]);
    assert_eq!(h.length.metadata.offsets, &offsets[4..6]);
    assert_eq!(
        value.application_error_code.metadata.offsets,
        &offsets[6..10]
    );
    assert_eq!(
        value.application_error_message.metadata.offsets,
        &offsets[10..]
    );
}

#[test]
fn no_progress_then_after_close_then_fin() {
    let mut rig = Rig::new();
    rig.cancel();
    let head = rig.send(&CLOSE[..6]);
    rig.cancel();
    rig.cancel();
    let value = rig.send(&CLOSE[6..]);
    rig.cancel();
    assert!(rig.stream.receive.finished());
    rig.cancel();
    rig.stream.send.end();
    verify(rig.close(), head.chain(value));
    rig.assert_closed_once();
}

#[test]
fn split_everywhere_and_finish_immediately() {
    for split in 1..CLOSE.len() {
        let mut rig = Rig::new();
        let first = rig.send(&CLOSE[..split]);
        let second = rig.send(&CLOSE[split..]);
        rig.stream.send.end();
        verify(rig.close(), first.chain(second));
    }
}

#[test]
fn a_cancelled_close_resumes_inside_the_header_code_or_message() {
    for split in 1..CLOSE.len() {
        let mut rig = Rig::new();
        let first = rig.send(&CLOSE[..split]);
        rig.cancel();
        rig.cancel();
        let second = rig.send(&CLOSE[split..]);
        rig.stream.send.end();
        verify(rig.close(), first.chain(second));
        rig.assert_closed_once();
    }
}

#[test]
fn resuming_a_partial_header_registers_the_new_waiter() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Wake, Waker},
    };

    struct Signal(AtomicBool);

    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let mut rig = Rig::new();
    let first = rig.send(&[0x80, 0]);
    rig.cancel();

    // The cancelled read used the no-op waker. No more bytes have arrived
    // when the replacement read registers its own waker.
    let signal = Arc::new(Signal(AtomicBool::new(false)));
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    let mut read = pin!(rig.session.reader.next_event());
    assert!(read.as_mut().poll(&mut cx).is_pending());

    // The transport wakes the resident driver. Only the driver can finish
    // the capsule header and wake the application's new waiter.
    let resident = Arc::new(Signal(AtomicBool::new(false)));
    let driver_waker = Waker::from(resident.clone());
    let mut driver_cx = Context::from_waker(&driver_waker);
    let mut driver = Pin::new(&mut rig.session.driver);
    assert!(driver.as_mut().poll(&mut driver_cx).is_pending());
    resident.0.store(false, Ordering::Relaxed);
    signal.0.store(false, Ordering::Relaxed);
    let rest = data_frame(&[0x78, 0xae, 0]);
    let second = rig.sent + rest.len() - 3;
    rig.stream.send.write(&rest);
    assert!(resident.0.load(Ordering::Relaxed));
    assert!(driver.as_mut().poll(&mut driver_cx).is_pending());
    assert!(signal.0.load(Ordering::Relaxed));
    let Poll::Ready(Ok(SessionEvent::DrainRequested(header))) = read.as_mut().poll(&mut cx) else {
        panic!("expected the original drain capsule")
    };
    assert_eq!(header.capsule_type.metadata.bytes, [0x80, 0, 0x78, 0xae]);
    assert_eq!(
        header.capsule_type.metadata.offsets,
        [first.start, first.start + 1, second, second + 1]
    );
    assert_eq!(header.length.metadata.bytes, [0]);
    assert_eq!(header.length.metadata.offsets, [second + 2]);
}

#[test]
fn trailing_data_is_rejected_without_losing_close() {
    for wait in [false, true] {
        let mut rig = Rig::new();
        let positions = rig.send(CLOSE);
        if wait {
            rig.cancel();
        }
        rig.send(b"x");
        verify(rig.close(), positions);
        assert_eq!(rig.stream.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(
            rig.stream.receive.reset_code(),
            if wait {
                None
            } else {
                Some(ErrorCode::H3_MESSAGE_ERROR)
            }
        );
    }
}

#[test]
fn skipped_tail_does_not_leak_into_drain() {
    let mut rig = Rig::new();
    rig.send(&[
        0x40, 5, 0x40, 3, b'a', b'b', b'c', 0x80, 0, 0x78, 0xae, 0x40, 0,
    ]);
    {
        let session = &mut rig.session;
        let SessionEvent::UninterpretedCapsuleReceived(mut capsule) = complete(
            &rig.driver,
            drive(&mut session.driver, session.reader.next_event()),
        )
        .unwrap() else {
            panic!("expected an uninterpreted capsule")
        };
        assert_eq!(capsule.header.capsule_type.metadata.bytes, [0x40, 5]);
        assert_eq!(capsule.header.length.metadata.bytes, [0x40, 3]);
        assert_eq!(
            capsule.header.capsule_type_field().width(),
            VarIntWidth::Two
        );
        let first = complete(
            &rig.driver,
            drive(
                &mut session.driver,
                capsule.payload.read_chunk_unpin(NonZeroUsize::MIN),
            ),
        )
        .unwrap()
        .unwrap();
        drop(capsule);
        assert_eq!(&first.chunk[..], b"a");
        assert_eq!(first.metadata.bytes, b"a");
    }
    let SessionEvent::DrainRequested(header) = rig.event() else {
        panic!("expected WT_DRAIN_SESSION")
    };
    assert_eq!(header.capsule_type.metadata.bytes, [0x80, 0, 0x78, 0xae]);
    assert_eq!(header.length.metadata.bytes, [0x40, 0]);
    assert_eq!(header.length_field().width(), VarIntWidth::Two);
}

#[test]
fn field_offsets_survive_fragmented_skip_and_wait_for_fin() {
    let mut rig = Rig::new();
    let mut unknown = rig.cancel_after_each_byte(&[0x40, 5, 0x40]);
    unknown.extend(rig.fragmented(&[4, 0, 0]));
    {
        let session = &mut rig.session;
        let SessionEvent::UninterpretedCapsuleReceived(mut capsule) = complete(
            &rig.driver,
            drive(&mut session.driver, session.reader.next_event()),
        )
        .unwrap() else {
            panic!("expected an uninterpreted capsule")
        };
        assert_eq!(capsule.header.capsule_type.metadata.bytes, [0x40, 5]);
        assert_eq!(capsule.header.capsule_type.metadata.offsets, &unknown[..2]);
        assert_eq!(capsule.header.length.metadata.bytes, [0x40, 4]);
        assert_eq!(capsule.header.length.metadata.offsets, &unknown[2..4]);
        let first = complete(
            &rig.driver,
            drive(
                &mut session.driver,
                capsule.payload.read_chunk_unpin(NonZeroUsize::MIN),
            ),
        )
        .unwrap()
        .unwrap();
        drop(capsule);
        assert_eq!(&first.chunk[..], &[0]);
        assert_eq!(first.metadata.bytes, [0]);
        assert_eq!(first.metadata.offsets, &unknown[4..5]);
    }

    // Only one of the three unread bytes is available. Neither empty DATA
    // nor a reserved frame containing identical bytes can satisfy the skip.
    rig.write_frames(&[0, 0, 0x21, 2, 0, 0]);
    rig.cancel();
    // Resume the skip, then replace the read between every byte of the
    // next header. The final byte completes the event without more input.
    rig.cancel_after_each_byte(&[0, 0]);
    let mut drain = rig.cancel_after_each_byte(&[0x80, 0, 0x78, 0xae, 0x40]);
    drain.extend(rig.send(&[0]));
    let SessionEvent::DrainRequested(header) = rig.event() else {
        panic!("expected WT_DRAIN_SESSION")
    };
    assert_eq!(header.capsule_type.metadata.bytes, [0x80, 0, 0x78, 0xae]);
    assert_eq!(header.capsule_type.metadata.offsets, &drain[..4]);
    assert_eq!(header.length.metadata.bytes, [0x40, 0]);
    assert_eq!(header.length.metadata.offsets, &drain[4..]);

    // An unknown frame repeats the message bytes between the two DATA frames.
    let mut positions = rig.cancel_after_each_byte(&CLOSE[..11]);
    rig.write_frames(&[0x2a, 2, b'o', b'k']);
    positions.extend(rig.fragmented(&CLOSE[11..]));
    rig.cancel();
    assert!(rig.stream.receive.finished());
    rig.stream.send.end();
    verify(rig.close(), positions);
}

#[test]
fn fin_has_no_header_but_explicit_empty_close_has_one() {
    let mut rig = Rig::new();
    rig.stream.send.end();
    let close = rig.close();
    assert_eq!(close.application_error_code(), 0);
    assert_eq!(close.application_error_message(), "");
    assert!(matches!(close, ReceivedClose::Fin));
    let mut rig = Rig::new();
    rig.send(&[0x68, 0x43, 4, 0, 0, 0, 0]);
    rig.stream.send.end();
    let ReceivedClose::Capsule { header, value } = rig.close() else {
        panic!("expected an explicit close")
    };
    assert_eq!(header.capsule_header().length.metadata.bytes, [4]);
    assert_eq!(value.application_error_code.metadata.bytes, [0; 4]);
    assert!(value.application_error_message.metadata.bytes.is_empty());
    assert!(value.application_error_message.metadata.offsets.is_empty());
}

impl hatate_connection::quic::ResetReceived for Marked {
    type Error = MemoryReadError;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<MemoryReadError> {
        hatate_connection::quic::ResetReceived::poll_reset_received(&mut self.stream, cx)
    }
}
impl hatate_connection::quic::PeerResetCode<MemoryReadError> for Marked {
    fn reset_code(error: &MemoryReadError) -> Option<ErrorCode> {
        <MemoryReceiveStream as hatate_connection::quic::PeerResetCode<_>>::reset_code(error)
    }
}

impl nitori_sync::IntoShared<nitori_sync::LocalShare> for Marked {
    type Shared = Self;
    fn into_shared(self) -> Self {
        self
    }
}

impl hatate_connection::quic::AbortReading for Marked {
    fn abort_reading(&mut self, code: ErrorCode) {
        self.stream.abort_reading(code)
    }

    fn reading_ended(&self) -> bool {
        self.stream.reading_ended()
    }
}

impl hatate_connection::quic::PeerFinalSize for Marked {
    type Error = MemoryReadError;
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<hatate_connection::quic::PeerTermination>,
    ) -> Poll<Result<hatate_connection::quic::PeerTermination, Self::Error>> {
        self.stream.poll_final_size(cx, known)
    }
}
impl hatate_connection::quic::LargestReceivedOffset for Marked {
    type Error = MemoryReadError;
    fn largest_received_offset(&self) -> Result<sakuya_var_int::VarInt, Self::Error> {
        self.stream.largest_received_offset()
    }
    fn poll_received_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: sakuya_var_int::VarInt,
    ) -> Poll<Result<sakuya_var_int::VarInt, Self::Error>> {
        self.stream.poll_received_beyond(cx, offset)
    }
}
