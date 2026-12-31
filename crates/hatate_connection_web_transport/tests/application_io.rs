//! The HTTP/3 endpoints need not implement the operations used only after sharing.
#![feature(impl_trait_in_assoc_type)]
mod common;

use hatate_wire_web_transport::StreamErrorCode;
use nitori_sync::IsExclusive;
use std::{
    cell::RefCell,
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll},
};

use bytes::{BufMut, Bytes};
use common::{CLIENT_CONTROL, poll, response, wire_connect};
use hatate_connection::Server;
use hatate_connection::{
    ConnectionConfig, ConnectionCore, ConnectionHandle, Http, RequestStreamFrame,
    quic::{
        BidirectionalStream, DatagramFrameLimits, DatagramLayer, QuicLayer, ResetStreamAtLayer,
        SendDatagramError, StopSending, StreamId, StreamIdentity,
    },
    test_support::{
        MemoryLayer, MemoryReadError, MemoryReceiveStream, MemorySendStream, memory_layers,
    },
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{RunningSession, Session, SharedSession};
use hatate_wire::{Role, error_code::ErrorCode};
use nitori_call::{Receiver, family_receiver};
use nitori_driver::nitori_hetero::list::list;
use nitori_io::{
    ChunkResult, ChunkSegment, Combine, PollReadExt as _, Read, ReadChunk, ReadResult, ReadSegment,
    Skip, calls::ReadExactHostExt as _,
};

#[derive(Clone, Default, Debug, PartialEq, Eq)]
struct Marks(Vec<u8>);

impl Combine for Marks {
    fn combine(mut self, next: Self) -> Self {
        self.0.extend(next.0);
        self
    }
}

// The original is deliberately not Clone. The shared type is different.
struct Original;
#[derive(Clone)]
struct SharedEnd;
// What the layer gives a host that does not choose the share requirement.
#[derive(Clone)]
struct SendEnd;
#[derive(Clone)]
struct Marked<K = Original>(MemoryReceiveStream, core::marker::PhantomData<fn() -> K>);

impl Marked {
    fn new(stream: MemoryReceiveStream) -> Self {
        Self(stream, core::marker::PhantomData)
    }
}
impl IntoShared<SendShare> for Marked {
    type Shared = Marked<SendEnd>;
    fn into_shared(self) -> Self::Shared {
        Marked(self.0, core::marker::PhantomData)
    }
}
impl IntoShared<LocalShare> for Marked {
    type Shared = Marked<SharedEnd>;
    fn into_shared(self) -> Self::Shared {
        Marked(self.0, core::marker::PhantomData)
    }
}
family_receiver!(impl [K] for Marked<K>);

// Only the shared reader knows whether a byte or EOF is available.
impl nitori_io::AtEnd for Marked<SharedEnd> {
    type RemainderError = MemoryReadError;

    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        let view = Pin::new(&mut host.get_pin_mut().get_mut().0).view();
        <MemoryReceiveStream as nitori_io::AtEnd>::poll_at_end(pin!(view), cx)
    }
}

std::thread_local! {
    /// Runs once, inside the next read of a marked end on this thread.
    static DURING_READ: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

impl<K> Read for Marked<K> {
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
        if let Some(run) = DURING_READ.take() {
            run();
        }
        let mut byte = [0u8; 1];
        Pin::new(&mut host.get_pin_mut().get_mut().0)
            .poll_read(cx, &mut &mut byte[..])
            .map_ok(|segment| {
                segment.map(|read| {
                    out.put_slice(&byte);
                    ReadSegment {
                        count: read.count,
                        metadata: Marks(byte.to_vec()),
                    }
                })
            })
    }
}

impl<K> ReadChunk for Marked<K> {
    type Chunk = Bytes;
    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        _: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        let mut view = Pin::new(&mut host.get_pin_mut().get_mut().0).view();
        <MemoryReceiveStream as ReadChunk>::poll_read_chunk(
            Pin::new(&mut view),
            cx,
            NonZeroUsize::MIN,
        )
        .map_ok(|part| {
            part.map(|segment| ChunkSegment {
                metadata: Marks(segment.chunk.to_vec()),
                chunk: segment.chunk,
            })
        })
    }
}

impl IsExclusive for Marked {
    fn is_exclusive(&self) -> bool {
        self.0.is_exclusive()
    }
}
impl IsExclusive for Tracked {
    fn is_exclusive(&self) -> bool {
        self.0.is_exclusive()
    }
}

impl<K> Skip for Marked<K> {
    fn poll_skip<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: usize,
    ) -> Poll<Result<Option<usize>, MemoryReadError>>
    where
        Self: 'v,
    {
        let mut view = Pin::new(&mut host.get_pin_mut().get_mut().0).view();
        <MemoryReceiveStream as Skip>::poll_skip(Pin::new(&mut view), cx, maximum)
    }
}

impl<K> StreamIdentity for Marked<K> {
    fn stream_id(&self) -> StreamId {
        self.0.stream_id()
    }
}

impl<K> StopSending for Marked<K> {
    fn stop_sending(&mut self, code: ErrorCode) {
        self.0.stop_sending(code)
    }
}

impl<K> AbortReading for Marked<K> {
    fn abort_reading(&mut self, code: ErrorCode) {
        self.0.abort_reading(code)
    }

    fn reading_ended(&self) -> bool {
        self.0.reading_ended()
    }
}

#[derive(Clone)]
struct MarkedLayer(MemoryLayer);

use hatate_connection::quic::{
    AbortReading, Committed, CommittedEnd, FinishSending, LargestReceivedOffset, LocalFinalSize,
    PeerFinalSize, PeerResetCode, PeerStopCode, PeerTermination, ResetReceived, ResetStream,
    ResetStreamAt,
};
use hatate_connection::test_support::{MemoryResetError, MemoryWriteError};
use nitori_io::{Write, WriteResult, WriteSegment};
use nitori_sync::{IntoShared, LocalShare, SendShare};
use sakuya_var_int::VarInt;

#[derive(Default, Debug, Eq, PartialEq)]
struct Written {
    bytes: usize,
    calls: usize,
}

impl Combine for Written {
    fn combine(self, extra: Self) -> Self {
        Self {
            bytes: self.bytes + extra.bytes,
            calls: self.calls + extra.calls,
        }
    }
}

#[derive(Clone)]
struct Tracked<K = Original>(MemorySendStream, core::marker::PhantomData<fn() -> K>);
impl Tracked {
    fn new(stream: MemorySendStream) -> Self {
        Self(stream, core::marker::PhantomData)
    }
}
family_receiver!(impl [K] for Tracked<K>);

impl<K> Write<()> for Tracked<K> {
    type Error = MemoryWriteError;
    type Report = Written;
    fn poll_write<'v, B: bytes::Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        opt: &(),
    ) -> Poll<WriteResult<Self, ()>>
    where
        Self: 'v,
    {
        let mut view = Pin::new(&mut host.get_pin_mut().get_mut().0).view();
        MemorySendStream::poll_write(Pin::new(&mut view), cx, input, opt).map_ok(|part| {
            part.map(|s| WriteSegment {
                count: s.count,
                report: Written {
                    bytes: s.count.get(),
                    calls: 1,
                },
            })
        })
    }
}
impl<K> StreamIdentity for Tracked<K> {
    fn stream_id(&self) -> StreamId {
        self.0.stream_id()
    }
}

impl<K> FinishSending for Tracked<K> {
    type Error = MemoryWriteError;

    fn finish(&mut self) -> Result<(), MemoryWriteError> {
        self.0.finish()
    }
}

impl<K> ResetStream for Tracked<K> {
    fn reset(&mut self, code: ErrorCode) {
        self.0.reset(code)
    }
}
impl IntoShared<SendShare> for Tracked {
    type Shared = Tracked<SendEnd>;
    fn into_shared(self) -> Self::Shared {
        Tracked(self.0, core::marker::PhantomData)
    }
}
impl IntoShared<LocalShare> for Tracked {
    type Shared = Tracked<SharedEnd>;
    fn into_shared(self) -> Self::Shared {
        Tracked(self.0, core::marker::PhantomData)
    }
}
impl<K> ResetStreamAt for Tracked<K> {
    type ResetError = MemoryResetError;
    fn reset_stream_at(&mut self, code: ErrorCode, offset: VarInt) -> Result<(), MemoryResetError> {
        self.0.reset_stream_at(code, offset)
    }
}
impl Committed for Tracked<SharedEnd> {
    type Error = MemoryWriteError;
    fn poll_committed(&mut self, cx: &mut Context<'_>) -> Poll<Result<CommittedEnd, Self::Error>> {
        self.0.poll_committed(cx)
    }
}
impl LocalFinalSize for Tracked<SharedEnd> {
    type Error = MemoryWriteError;
    fn poll_final_size(&mut self, cx: &mut Context<'_>) -> Poll<Result<VarInt, Self::Error>> {
        self.0.poll_final_size(cx)
    }
}
impl PeerFinalSize for Marked<SharedEnd> {
    type Error = MemoryReadError;
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<PeerTermination>,
    ) -> Poll<Result<PeerTermination, Self::Error>> {
        self.0.poll_final_size(cx, known)
    }
}
impl LargestReceivedOffset for Marked<SharedEnd> {
    type Error = MemoryReadError;
    fn largest_received_offset(&self) -> Result<VarInt, Self::Error> {
        self.0.largest_received_offset()
    }
    fn poll_received_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, Self::Error>> {
        self.0.poll_received_beyond(cx, offset)
    }
}
type Bidi = BidirectionalStream<Marked, Tracked>;

impl QuicLayer for MarkedLayer {
    type Error = <MemoryLayer as QuicLayer>::Error;
    type DefaultShare = SendShare;
    type SendStream = Tracked;
    type ReceiveStream = Marked;
    type AcceptUnidirectional<'a> = impl Future<Output = Result<Marked, Self::Error>> + 'a;
    type OpenUnidirectional<'a> = impl Future<Output = Result<Tracked, Self::Error>> + 'a;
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
        async {
            QuicLayer::open_unidirectional(&self.0)
                .await
                .map(Tracked::new)
        }
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        async {
            let stream = QuicLayer::accept_bidirectional(&self.0).await?;
            Ok(Bidi {
                receive: Marked::new(stream.receive),
                send: Tracked::new(stream.send),
            })
        }
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        async {
            let stream = QuicLayer::open_bidirectional(&self.0).await?;
            Ok(Bidi {
                receive: Marked::new(stream.receive),
                send: Tracked::new(stream.send),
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

use hatate_connection::quic::{StreamCredit, StreamDirection};
impl StreamCredit for MarkedLayer {
    type WaitForCredit<'a> = <MemoryLayer as StreamCredit>::WaitForCredit<'a>;
    fn can_open(&self, direction: StreamDirection) -> Result<bool, Self::Error> {
        self.0.can_open(direction)
    }
    fn wait_for_credit(&self, direction: StreamDirection) -> Self::WaitForCredit<'_> {
        self.0.wait_for_credit(direction)
    }
}
use hatate_connection::quic::RequirePrefix;

// The header need not use the options or report type of the payload.
// This option deliberately does not implement Clone.
#[derive(Default)]
struct HeaderOptions {
    accepted: Option<Rc<RefCell<Vec<Vec<u8>>>>>,
}

impl RequirePrefix for Tracked {
    type PrefixOptions = HeaderOptions;
    type PrefixError = <MemorySendStream as RequirePrefix>::PrefixError;

    fn require_prefix(&mut self, end: VarInt) -> Result<(), Self::PrefixError> {
        self.0.require_prefix(end)
    }
}
impl<K> Write<HeaderOptions> for Tracked<K> {
    type Error = MemoryWriteError;
    type Report = ();
    fn poll_write<'v, B: bytes::Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &HeaderOptions,
    ) -> Poll<WriteResult<Self, HeaderOptions>>
    where
        Self: 'v,
    {
        let first = input.chunk().to_vec();
        let mut view = Pin::new(&mut host.get_pin_mut().get_mut().0).view();
        let polled = MemorySendStream::poll_write(Pin::new(&mut view), cx, input, &());
        if let (Poll::Ready(Ok(Some(segment))), Some(accepted)) = (&polled, &options.accepted) {
            accepted
                .borrow_mut()
                .push(first[..segment.count.get()].to_vec());
        }
        polled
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
impl<K> ResetReceived for Marked<K> {
    type Error = MemoryReadError;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<MemoryReadError> {
        self.0.poll_reset_received(cx)
    }
}
impl<K> PeerResetCode<MemoryReadError> for Marked<K> {
    fn reset_code(error: &MemoryReadError) -> Option<ErrorCode> {
        <MemoryReceiveStream as PeerResetCode<_>>::reset_code(error)
    }
}
impl<K> PeerStopCode<MemoryWriteError> for Tracked<K> {
    fn stop_code(error: &MemoryWriteError) -> Option<ErrorCode> {
        <MemorySendStream as PeerStopCode<_>>::stop_code(error)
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

/// The host chooses the share requirement: with the default of the layer the
/// tests would not find `AtEnd` and `Committed`, which only the ends shared on
/// one thread have here.
struct OnOneThread;
impl hatate_connection::ConnectionChoices for OnOneThread {
    type Layer = MarkedLayer;
    type StreamShare = LocalShare;
}

struct MarkedWt;
hatate_connection::composition!(
    impl for MarkedWt: OnOneThread,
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
    local: MemoryLayer,
    peer: MemoryLayer,
    streams: SharedSession<Shared>,
    running: RunningSession<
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
                MarkedLayer(layer.clone()),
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
        stream.send.write(&wire_connect());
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
        let running = crate::common::running(
            complete(&driver, session.write_response(response(200))).unwrap(),
        );
        let streams = running.session.clone();
        Self {
            local: layer,
            peer,
            streams,
            running,
            driver,
        }
    }
}

#[test]
fn opening_takes_one_option_per_header_and_uses_defaults_otherwise() {
    let rig = Rig::new();
    let h = &rig.streams;
    let accepted = Rc::new(RefCell::new(Vec::new()));
    let options = || HeaderOptions {
        accepted: Some(accepted.clone()),
    };
    while rig.peer.accept_unidirectional().is_some() {}
    rig.local.limit_next_write(0);
    let _send = complete(&rig.driver, h.open_unidirectional_with(options())).unwrap();
    let uni = rig.peer.accept_unidirectional().unwrap();
    assert!(uni.read_available().is_empty());
    let _both = complete(&rig.driver, h.open_bidirectional_with(options())).unwrap();
    let bi = rig.peer.accept_bidirectional().unwrap();
    assert_eq!(bi.receive.read_available(), [0x40, 0x41, 0]);
    uni.grant_write(2);
    assert!(poll(Pin::new(&mut *rig.driver.driver())).is_pending());
    uni.grant_write(1);
    assert!(poll(Pin::new(&mut *rig.driver.driver())).is_pending());
    assert_eq!(uni.read_available(), [0x40, 0x54, 0]);
    let _default_send = complete(&rig.driver, h.open_unidirectional()).unwrap();
    let _default_pair = complete(&rig.driver, h.open_bidirectional()).unwrap();
    assert_eq!(
        rig.peer.accept_unidirectional().unwrap().read_available(),
        [0x40, 0x54, 0]
    );
    assert_eq!(
        rig.peer
            .accept_bidirectional()
            .unwrap()
            .receive
            .read_available(),
        [0x40, 0x41, 0]
    );
    assert_eq!(
        accepted.borrow().as_slice(),
        &[vec![0x40, 0x41, 0], vec![0x40, 0x54], vec![0]]
    );
}

#[test]
fn the_original_writer_need_not_clone_and_the_shared_report_counts_only_payload() {
    use hatate_connection_web_transport::Commitment;
    use nitori_io::calls::WriteAllHostExt as _;
    let rig = Rig::new();
    let h = rig.streams.clone();
    rig.local.limit_next_write(5);
    let mut local = complete(&rig.driver, h.open_bidirectional()).unwrap();
    let peer = rig.peer.accept_bidirectional().unwrap();
    assert_eq!(local.send.id(), peer.receive.stream_id());
    {
        let mut write = pin!(Pin::new(&mut local.send).write_all(b"abcdef".as_slice(), ()));
        assert!(poll(write.as_mut()).is_pending());
        assert_eq!(peer.receive.read_available(), [0x40, 0x41, 0, b'a', b'b']);
        peer.receive.grant_write(4);
        assert_eq!(
            complete(&rig.driver, write).unwrap(),
            Written { bytes: 6, calls: 2 }
        );
    }
    local
        .send
        .reset_at(StreamErrorCode::new(61), VarInt::from_u32(3))
        .unwrap();
    assert_eq!(peer.receive.read_available(), b"c");
    assert_eq!(peer.receive.final_size(), Some(VarInt::from_u32(9)));
    assert_eq!(peer.receive.reliable_size(), Some(VarInt::from_u32(6)));
    assert!(peer.receive.acknowledge_reset(VarInt::from_u32(6)));
    assert!(
        matches!(complete(&rig.driver,local.send.all_data_committed()),Ok(Commitment::Reset{offset,code}) if code.get()==61 && offset.get()==3)
    );
    assert_eq!(peer.receive.sending_handles(), 1);
}

#[path = "application_io/caller.rs"]
mod caller;
#[path = "application_io/ending.rs"]
mod ending;
#[path = "application_io/lending.rs"]
mod lending;
#[path = "application_io/options.rs"]
mod options;
#[path = "application_io/transfer.rs"]
mod transfer;
