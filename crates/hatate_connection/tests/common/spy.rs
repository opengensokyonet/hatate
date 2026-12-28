//! In-memory `QuicLayer` wrapper that records unidirectional and bidirectional
//! stream writes, and can simulate QPACK stream flow-control blocking or
//! `SETTINGS_QPACK_BLOCKED_STREAMS = 0`.
use std::{
    cell::RefCell,
    collections::BTreeMap,
    future::Future,
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use hatate_connection::{
    ConnectionConfig, ConnectionDriver, ConnectionHandle, DynamicTablePolicy, Headers,
    LayerChoices, NameListPolicy, PseudoHeaders, ReceiveEnd, RequestPseudoHeaders,
    RequestStreamFrame, RequestStreamRole, SharedConnectionDriver,
    error::ConnectionEnd,
    protocol::StreamSide,
    quic::{
        AbortReading, BidirectionalStream, FinishSending, LayerEnd, PeerResetCode, QuicLayer,
        ResetReceived, ResetStream, StopSending, StreamId, StreamIdentity,
    },
    test_support::{
        MemoryBidirectionalStream, MemoryLayer, MemoryLayerError, MemoryLayerFuture,
        MemoryReadError, MemoryReceiveStream, MemorySendStream, MemoryWriteError, memory_layers,
    },
};
use hatate_qpack::{
    decoder_instruction::{DecoderInstruction, DecoderStream, DecoderStreamLimits},
    encoder_instruction::{EncoderInstruction, EncoderStream, EncoderStreamLimits},
    field_line::{FieldLine as WireFieldLine, read_field_line},
    section::SectionPrefix,
    string_literal::{LiteralBytes, StringLiteral},
};
use hatate_wire::{Role, error_code::ErrorCode, frame::Http3FrameType};
use iku_semantics::{
    field::{FieldIndexing, FieldLine as HttpFieldLine, FieldName, FieldSection, FieldValue},
    method::Method,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_call::{OnReceiver, Receiver, family_receiver};
use nitori_codec::host::DecodeHostExt as _;
use nitori_io::{
    ChunkResult, ChunkSegment, Min, Read, ReadChunk, ReadResult, ReadSegment, Skip, Write,
    WriteSegment,
};
use sakuya_var_int::{VarInt, VarIntField};

struct WriteLimit {
    bytes: usize,
    waiting: Option<Waker>,
}

#[derive(Default)]
struct SpyState {
    shared_ends: Vec<(StreamId, StreamSide)>,
    shared_stream_io: bool,
    uni_order: Vec<StreamId>,
    uni_writes: BTreeMap<StreamId, Vec<u8>>,
    uni_write_counts: BTreeMap<StreamId, usize>,
    bidi_writes: BTreeMap<StreamId, Vec<u8>>,
    block_second_uni_after_writes: Option<usize>,
    blocked_write_waker: Option<Waker>,
    encoder_limit: Option<WriteLimit>,
    decoder_limit: Option<WriteLimit>,
    override_blocked_streams_zero: bool,
    delay_encoder_read: bool,
    delayed_read_wakers: Vec<Waker>,
}

impl SpyState {
    fn record_io(shared: &Arc<Mutex<Self>>, stream: StreamId) {
        let mut state = Self::lock(shared);
        if state.shared_ends.iter().any(|&(id, _)| id == stream) {
            state.shared_stream_io = true;
        }
    }

    fn lock(shared: &Arc<Mutex<Self>>) -> std::sync::MutexGuard<'_, Self> {
        shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Clone)]
pub struct SpyLayer {
    inner: MemoryLayer,
    state: Arc<Mutex<SpyState>>,
}

impl SpyLayer {
    pub fn new(inner: MemoryLayer) -> Self {
        Self {
            inner,
            state: Arc::new(Mutex::new(SpyState::default())),
        }
    }

    /// Mark an end before the connection takes it from the layer.
    pub fn mark_shared(&self, stream: StreamId, side: StreamSide) {
        SpyState::lock(&self.state).shared_ends.push((stream, side));
    }

    /// A read, skip, write or FIN on either end of any marked stream.
    /// STOP_SENDING and RESET_STREAM are observed separately at the peer.
    pub fn shared_stream_io(&self) -> bool {
        SpyState::lock(&self.state).shared_stream_io
    }

    pub fn encoder_bytes(&self) -> Vec<u8> {
        let state = SpyState::lock(&self.state);
        state
            .uni_order
            .get(1)
            .and_then(|id| state.uni_writes.get(id))
            .cloned()
            .unwrap_or_default()
    }

    pub fn decoder_bytes(&self) -> Vec<u8> {
        let state = SpyState::lock(&self.state);
        state
            .uni_order
            .get(2)
            .and_then(|id| state.uni_writes.get(id))
            .cloned()
            .unwrap_or_default()
    }

    pub fn bidi_bytes(&self, id: StreamId) -> Vec<u8> {
        SpyState::lock(&self.state)
            .bidi_writes
            .get(&id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn block_encoder_after_writes(&self, writes: Option<usize>) {
        let waker = {
            let mut state = SpyState::lock(&self.state);
            state.block_second_uni_after_writes = writes;
            if writes.is_none() {
                state.blocked_write_waker.take()
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub fn limit_qpack_writes(&self, encoder: usize, decoder: usize) {
        let mut state = SpyState::lock(&self.state);
        state.encoder_limit = Some(WriteLimit {
            bytes: encoder,
            waiting: None,
        });
        state.decoder_limit = Some(WriteLimit {
            bytes: decoder,
            waiting: None,
        });
    }

    pub fn resume_encoder(&self) {
        let limit = SpyState::lock(&self.state).encoder_limit.take().unwrap();
        limit.waiting.expect("encoder did not block").wake();
    }

    pub fn decoder_write_pending(&self) -> bool {
        SpyState::lock(&self.state)
            .decoder_limit
            .as_ref()
            .is_some_and(|limit| limit.waiting.is_some())
    }

    pub fn resume_decoder(&self) {
        let limit = SpyState::lock(&self.state).decoder_limit.take().unwrap();
        limit.waiting.expect("decoder did not block").wake();
    }

    pub fn set_override_blocked_streams_zero(&self) {
        SpyState::lock(&self.state).override_blocked_streams_zero = true;
    }

    pub fn set_delay_encoder_read(&self, delay: bool) {
        let wakers = {
            let mut state = SpyState::lock(&self.state);
            state.delay_encoder_read = delay;
            if !delay {
                core::mem::take(&mut state.delayed_read_wakers)
            } else {
                Vec::new()
            }
        };
        for waker in wakers {
            waker.wake();
        }
    }
}

pub struct SpySendStream {
    inner: MemorySendStream,
    is_uni: bool,
    state: Arc<Mutex<SpyState>>,
}

family_receiver!(impl [] for SpySendStream);

impl Write<()> for SpySendStream {
    type Error = MemoryWriteError;
    type Report = ();

    fn poll_write<'visit, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        input: &mut B,
        metadata: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, MemoryWriteError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let id = this.inner.stream_id();
        SpyState::record_io(&this.state, id);
        let mut available = input.remaining();
        if this.is_uni {
            let mut state = SpyState::lock(&this.state);
            let is_second_uni = state.uni_order.get(1) == Some(&id);
            let completed = state.uni_write_counts.get(&id).copied().unwrap_or(0);
            if is_second_uni
                && let Some(limit) = state.block_second_uni_after_writes
                && completed >= limit
            {
                state.blocked_write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let written = state.uni_writes.get(&id).map_or(0, Vec::len);
            let limit = if is_second_uni {
                state.encoder_limit.as_mut()
            } else if state.uni_order.get(2) == Some(&id) {
                state.decoder_limit.as_mut()
            } else {
                None
            };
            if let Some(limit) = limit {
                available = core::cmp::min(available, limit.bytes.saturating_sub(written));
                if available == 0 && input.has_remaining() {
                    limit.waiting = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            let is_first_uni = state.uni_order.first() == Some(&id);
            let override_zero =
                state.override_blocked_streams_zero && is_first_uni && completed == 0;
            drop(state);

            if override_zero {
                let raw = input.copy_to_bytes(input.remaining());
                let mut patched = raw.to_vec();
                // The settings of HTTP/3 come first, the last of them
                // SETTINGS_QPACK_BLOCKED_STREAMS as 16.
                assert_eq!(patched[11..13], [0x07, 0x10]);
                patched[12] = 0x00;
                let mut cursor = Bytes::from(patched.clone());
                let mut view = Pin::new(&mut this.inner).view();
                let polled =
                    MemorySendStream::poll_write(Pin::new(&mut view), cx, &mut cursor, metadata);
                if matches!(polled, Poll::Ready(Ok(Some(_)))) {
                    let mut state = SpyState::lock(&this.state);
                    *state.uni_write_counts.entry(id).or_insert(0) += 1;
                    state
                        .uni_writes
                        .entry(id)
                        .or_default()
                        .extend_from_slice(&patched);
                }
                return polled;
            }
        }

        let mut input = input.take(available);
        let mut buf = Vec::with_capacity(input.remaining());
        while input.has_remaining() {
            let chunk = input.chunk();
            buf.extend_from_slice(chunk);
            let len = chunk.len();
            input.advance(len);
        }
        let mut cursor = buf.as_slice();
        let mut view = Pin::new(&mut this.inner).view();
        let polled = MemorySendStream::poll_write(Pin::new(&mut view), cx, &mut cursor, metadata);
        if let Poll::Ready(Ok(Some(ref seg))) = polled {
            let written = seg.count.get();
            let mut state = SpyState::lock(&this.state);
            let taken = &buf[..written];
            if this.is_uni {
                *state.uni_write_counts.entry(id).or_insert(0) += 1;
                state
                    .uni_writes
                    .entry(id)
                    .or_default()
                    .extend_from_slice(taken);
            } else {
                state
                    .bidi_writes
                    .entry(id)
                    .or_default()
                    .extend_from_slice(taken);
            }
        }
        polled
    }
}

impl nitori_sync::IsExclusive for SpySendStream {
    fn is_exclusive(&self) -> bool {
        !SpyState::lock(&self.state)
            .shared_ends
            .contains(&(self.stream_id(), StreamSide::Send))
            && nitori_sync::IsExclusive::is_exclusive(&self.inner)
    }
}

impl StreamIdentity for SpySendStream {
    fn stream_id(&self) -> StreamId {
        self.inner.stream_id()
    }
}

impl FinishSending for SpySendStream {
    type Error = MemoryWriteError;

    fn finish(&mut self) -> Result<(), MemoryWriteError> {
        SpyState::record_io(&self.state, self.stream_id());
        self.inner.finish()
    }
}

impl ResetStream for SpySendStream {
    fn reset(&mut self, code: ErrorCode) {
        self.inner.reset(code);
    }
}

pub struct SpyReceiveStream {
    inner: MemoryReceiveStream,
    is_uni: bool,
    is_encoder: Option<bool>,
    state: Arc<Mutex<SpyState>>,
}

family_receiver!(impl [] for SpyReceiveStream);

impl SpyReceiveStream {
    fn should_delay(&self, cx: &Context<'_>) -> bool {
        SpyState::record_io(&self.state, self.stream_id());
        if !self.is_uni || self.is_encoder != Some(true) {
            return false;
        }
        let mut state = SpyState::lock(&self.state);
        if state.delay_encoder_read {
            if !state
                .delayed_read_wakers
                .iter()
                .any(|w| w.will_wake(cx.waker()))
            {
                state.delayed_read_wakers.push(cx.waker().clone());
            }
            return true;
        }
        false
    }
}

impl Read for SpyReceiveStream {
    type Error = MemoryReadError;
    type Metadata = ();

    fn poll_read<'visit, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        if this.should_delay(cx) {
            return Poll::Pending;
        }
        if this.is_uni && this.is_encoder.is_none() && destination.has_remaining_mut() {
            let mut first = [0u8; 1];
            let mut dst = first.as_mut_slice();
            let mut view = Pin::new(&mut this.inner).view();
            let polled = MemoryReceiveStream::poll_read(Pin::new(&mut view), cx, &mut dst);
            if let Poll::Ready(Ok(Some(ReadSegment { count, .. }))) = polled
                && count.get() == 1
            {
                destination.put_u8(first[0]);
                this.is_encoder = Some(first[0] == 0x02);
            }
            return polled;
        }
        let mut view = Pin::new(&mut this.inner).view();
        MemoryReceiveStream::poll_read(Pin::new(&mut view), cx, destination)
    }
}

impl ReadChunk for SpyReceiveStream {
    type Chunk = Bytes;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        if this.should_delay(cx) {
            return Poll::Pending;
        }
        let mut view = Pin::new(&mut this.inner).view();
        let polled = MemoryReceiveStream::poll_read_chunk(Pin::new(&mut view), cx, maximum);
        if this.is_uni
            && this.is_encoder.is_none()
            && let Poll::Ready(Ok(Some(ChunkSegment { ref chunk, .. }))) = polled
            && let Some(&first) = chunk.first()
        {
            this.is_encoder = Some(first == 0x02);
        }
        polled
    }
}

impl Skip for SpyReceiveStream {
    type Count = usize;

    fn poll_skip<'visit, M: Min<usize, Output = usize> + Clone>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<usize>, MemoryReadError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        if this.should_delay(cx) {
            return Poll::Pending;
        }
        let mut view = Pin::new(&mut this.inner).view();
        MemoryReceiveStream::poll_skip(Pin::new(&mut view), cx, maximum)
    }
}

impl nitori_sync::IsExclusive for SpyReceiveStream {
    fn is_exclusive(&self) -> bool {
        !SpyState::lock(&self.state)
            .shared_ends
            .contains(&(self.stream_id(), StreamSide::Receive))
            && nitori_sync::IsExclusive::is_exclusive(&self.inner)
    }
}

impl StreamIdentity for SpyReceiveStream {
    fn stream_id(&self) -> StreamId {
        self.inner.stream_id()
    }
}

impl StopSending for SpyReceiveStream {
    fn stop_sending(&mut self, code: ErrorCode) {
        self.inner.stop_sending(code);
    }
}

impl AbortReading for SpyReceiveStream {
    fn abort_reading(&mut self, code: ErrorCode) {
        self.inner.abort_reading(code);
    }

    fn reading_ended(&self) -> bool {
        self.inner.reading_ended()
    }
}

impl ResetReceived for SpyReceiveStream {
    type Error = MemoryReadError;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<MemoryReadError> {
        self.inner.poll_reset_received(cx)
    }
}

impl PeerResetCode<MemoryReadError> for SpyReceiveStream {
    fn reset_code(error: &MemoryReadError) -> Option<ErrorCode> {
        <MemoryReceiveStream as PeerResetCode<_>>::reset_code(error)
    }
}

pub struct MapFuture<F, M> {
    future: F,
    map: Option<M>,
}

impl<F: Unpin, M: Unpin> Unpin for MapFuture<F, M> {}

impl<F, M, T, U> Future for MapFuture<F, M>
where
    F: Future<Output = T> + Unpin,
    M: FnOnce(T) -> U + Unpin,
{
    type Output = U;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<U> {
        match Pin::new(&mut self.future).poll(cx) {
            Poll::Ready(out) => {
                let map = self.map.take().expect("polled after completion");
                Poll::Ready(map(out))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl QuicLayer for SpyLayer {
    type Error = MemoryLayerError;
    type DefaultShare = nitori_sync::LocalShare;
    type ReceiveStream = SpyReceiveStream;
    type SendStream = SpySendStream;

    type AcceptUnidirectional<'a> = MapFuture<
        MemoryLayerFuture<'a, Result<MemoryReceiveStream, MemoryLayerError>>,
        Box<
            dyn FnOnce(
                    Result<MemoryReceiveStream, MemoryLayerError>,
                ) -> Result<SpyReceiveStream, MemoryLayerError>
                + 'a,
        >,
    >;
    type OpenUnidirectional<'a> = MapFuture<
        MemoryLayerFuture<'a, Result<MemorySendStream, MemoryLayerError>>,
        Box<
            dyn FnOnce(
                    Result<MemorySendStream, MemoryLayerError>,
                ) -> Result<SpySendStream, MemoryLayerError>
                + 'a,
        >,
    >;
    type AcceptBidirectional<'a> = MapFuture<
        MemoryLayerFuture<'a, Result<MemoryBidirectionalStream, MemoryLayerError>>,
        Box<
            dyn FnOnce(
                    Result<MemoryBidirectionalStream, MemoryLayerError>,
                ) -> Result<
                    BidirectionalStream<SpyReceiveStream, SpySendStream>,
                    MemoryLayerError,
                > + 'a,
        >,
    >;
    type OpenBidirectional<'a> = MapFuture<
        MemoryLayerFuture<'a, Result<MemoryBidirectionalStream, MemoryLayerError>>,
        Box<
            dyn FnOnce(
                    Result<MemoryBidirectionalStream, MemoryLayerError>,
                ) -> Result<
                    BidirectionalStream<SpyReceiveStream, SpySendStream>,
                    MemoryLayerError,
                > + 'a,
        >,
    >;
    type Ended<'a> = MemoryLayerFuture<'a, LayerEnd>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        let state = self.state.clone();
        MapFuture {
            future: QuicLayer::accept_unidirectional(&self.inner),
            map: Some(Box::new(move |res| {
                res.map(|inner| SpyReceiveStream {
                    inner,
                    is_uni: true,
                    is_encoder: None,
                    state,
                })
            })),
        }
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        let state = self.state.clone();
        MapFuture {
            future: QuicLayer::open_unidirectional(&self.inner),
            map: Some(Box::new(move |res| {
                res.map(|inner| {
                    SpyState::lock(&state).uni_order.push(inner.stream_id());
                    SpySendStream {
                        inner,
                        is_uni: true,
                        state,
                    }
                })
            })),
        }
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        let state = self.state.clone();
        MapFuture {
            future: QuicLayer::accept_bidirectional(&self.inner),
            map: Some(Box::new(move |res| {
                res.map(|b| BidirectionalStream {
                    receive: SpyReceiveStream {
                        inner: b.receive,
                        is_uni: false,
                        is_encoder: None,
                        state: state.clone(),
                    },
                    send: SpySendStream {
                        inner: b.send,
                        is_uni: false,
                        state,
                    },
                })
            })),
        }
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        let state = self.state.clone();
        MapFuture {
            future: QuicLayer::open_bidirectional(&self.inner),
            map: Some(Box::new(move |res| {
                res.map(|b| BidirectionalStream {
                    receive: SpyReceiveStream {
                        inner: b.receive,
                        is_uni: false,
                        is_encoder: None,
                        state: state.clone(),
                    },
                    send: SpySendStream {
                        inner: b.send,
                        is_uni: false,
                        state,
                    },
                })
            })),
        }
    }

    fn close(&self, code: ErrorCode) {
        self.inner.close(code);
    }

    fn ended(&self) -> Self::Ended<'_> {
        self.inner.ended()
    }
}

pub type SpyShared<P> = Rc<RefCell<ConnectionDriver<LayerChoices<SpyLayer, P>>>>;

pub struct SpyConn<P: DynamicTablePolicy + 'static> {
    pub handle: ConnectionHandle<SpyShared<P>>,
    driver: SharedConnectionDriver<SpyShared<P>>,
    pub end: Option<ConnectionEnd>,
}

impl<P: DynamicTablePolicy + 'static> SpyConn<P> {
    pub fn new(
        layer: SpyLayer,
        role: Role,
        config: ConnectionConfig<LayerChoices<SpyLayer, P>>,
    ) -> Self {
        let shared = Rc::new(RefCell::new(ConnectionDriver::with_config(
            layer, role, config,
        )));
        Self {
            handle: ConnectionHandle::new(shared.clone()),
            driver: SharedConnectionDriver::new(shared),
            end: None,
        }
    }

    pub fn poll_step(&mut self) {
        self.poll_step_with(Waker::noop());
    }

    pub fn poll_step_with(&mut self, waker: &Waker) {
        if self.end.is_none()
            && let Poll::Ready(end) =
                Pin::new(&mut self.driver).poll(&mut Context::from_waker(waker))
        {
            self.end = Some(end);
        }
    }
}

pub type SpyTask<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

pub fn run_spy<P1: DynamicTablePolicy + 'static, P2: DynamicTablePolicy + 'static>(
    c1: &mut SpyConn<P1>,
    c2: &mut SpyConn<P2>,
    mut tasks: Vec<SpyTask<'_>>,
) {
    for _ in 0..400 {
        c1.poll_step();
        c2.poll_step();
        tasks.retain_mut(|task| {
            Pin::new(task)
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        });
        if tasks.is_empty() {
            return;
        }
    }
    panic!("{} spy tasks stuck", tasks.len());
}

pub fn settle_spy<P1: DynamicTablePolicy + 'static, P2: DynamicTablePolicy + 'static>(
    c1: &mut SpyConn<P1>,
    c2: &mut SpyConn<P2>,
) {
    for _ in 0..30 {
        c1.poll_step();
        c2.poll_step();
    }
}

pub fn spy_pair() -> (
    SpyLayer,
    SpyLayer,
    SpyConn<NameListPolicy>,
    SpyConn<NameListPolicy>,
) {
    let (cl, sl) = memory_layers();
    let cs = SpyLayer::new(cl);
    let ss = SpyLayer::new(sl);
    let cc = SpyConn::new(cs.clone(), Role::Client, ConnectionConfig::default());
    let sc = SpyConn::new(ss.clone(), Role::Server, ConnectionConfig::default());
    (cs, ss, cc, sc)
}

pub async fn read_spy_head<P: DynamicTablePolicy + 'static, R: RequestStreamRole>(
    reader: &mut ReceiveEnd<SpyShared<P>, R>,
) -> Headers {
    match reader
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
        .unwrap()
    {
        Some(RequestStreamFrame::Headers(Ok(h))) => h,
        other => panic!("expected HEADERS, got {other:?}"),
    }
}

pub async fn read_spy_end<P: DynamicTablePolicy + 'static, R: RequestStreamRole>(
    reader: &mut ReceiveEnd<SpyShared<P>, R>,
) {
    assert!(
        reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
            .is_none()
    );
}

pub fn make_req(
    path: &'static str,
    extra: &[(&'static str, &'static str, FieldIndexing)],
) -> Headers {
    let mut fields = FieldSection::new();
    for &(name, value, indexing) in extra {
        fields.append(HttpFieldLine {
            name: FieldName::from_static(name).unwrap(),
            value: FieldValue::from_static(value).unwrap(),
            indexing,
        });
    }
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: super::marked(Method::GET),
            scheme: super::marked(Scheme::HTTPS),
            authority: Some(super::marked(Authority::new(b"example.com").unwrap())),
            path: super::marked(PathAndQuery::from_static(path).unwrap()),
        }),
        fields,
    }
}

pub fn first_headers_prefix_and_lines(
    wire: &[u8],
) -> (SectionPrefix, Vec<WireFieldLine<Bytes, Vec<u8>>>) {
    let mut buf = Bytes::copy_from_slice(wire);
    let ty = buf.sync_decode_unpin::<VarIntField<VarInt>>().unwrap();
    assert_eq!(ty.get(), Http3FrameType::Headers.value());
    let len = buf.sync_decode_unpin::<VarIntField<VarInt>>().unwrap();
    let payload = buf.split_to(usize::try_from(len.get().get()).unwrap());
    let mut rest = payload;
    let prefix = rest.sync_decode_unpin::<SectionPrefix>().unwrap();
    let mut lines = Vec::new();
    let mut line_bytes = rest.as_ref();
    while !line_bytes.is_empty() {
        let parsed = read_field_line::<_, Vec<u8>>(&mut line_bytes, usize::MAX).unwrap();
        lines.push(to_owned_line(parsed));
    }
    (prefix, lines)
}

fn to_owned_lit(lit: StringLiteral<&[u8], Vec<u8>>) -> StringLiteral<Bytes, Vec<u8>> {
    let bytes = match lit.bytes() {
        LiteralBytes::Raw(r) => Bytes::copy_from_slice(r),
        LiteralBytes::Huffman(h) => Bytes::copy_from_slice(h),
    };
    StringLiteral::raw(bytes).unwrap()
}

fn to_owned_line(line: WireFieldLine<&[u8], Vec<u8>>) -> WireFieldLine<Bytes, Vec<u8>> {
    match line {
        WireFieldLine::Indexed { index } => WireFieldLine::Indexed { index },
        WireFieldLine::LiteralWithNameReference {
            never_index,
            name,
            value,
        } => WireFieldLine::LiteralWithNameReference {
            never_index,
            name,
            value: to_owned_lit(value),
        },
        WireFieldLine::LiteralWithLiteralName {
            never_index,
            name,
            value,
        } => WireFieldLine::LiteralWithLiteralName {
            never_index,
            name: to_owned_lit(name),
            value: to_owned_lit(value),
        },
    }
}

pub fn decode_encoder_instructions(
    raw: &[u8],
    max_cap: VarInt,
) -> Vec<EncoderInstruction<BytesMut, Vec<u8>, ()>> {
    let mut bytes = Bytes::copy_from_slice(raw);
    let mut stream =
        EncoderStream::new(&mut bytes, EncoderStreamLimits::for_table_capacity(max_cap));
    let mut out = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        let Poll::Ready(res) =
            pin!(stream.next_instruction::<BytesMut, Vec<u8>, (), OnReceiver>()).poll(&mut cx)
        else {
            panic!("in-memory Bytes must be ready");
        };
        match res.unwrap() {
            Some(instr) => out.push(instr),
            None => return out,
        }
    }
}

pub fn decode_decoder_instructions(raw: &[u8]) -> Vec<DecoderInstruction<()>> {
    let mut bytes = Bytes::copy_from_slice(raw);
    let mut stream = DecoderStream::new(&mut bytes, DecoderStreamLimits::default());
    let mut out = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        let Poll::Ready(res) = pin!(stream.next_instruction::<(), OnReceiver>()).poll(&mut cx)
        else {
            panic!("in-memory Bytes must be ready");
        };
        match res.unwrap() {
            Some(instr) => out.push(instr),
            None => return out,
        }
    }
}
