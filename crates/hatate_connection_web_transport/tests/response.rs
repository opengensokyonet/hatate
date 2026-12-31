//! A server accepts CONNECT only when the whole successful HEADERS frame
//! has reached its QUIC sending end.
#![feature(impl_trait_in_assoc_type)]
mod common;
mod response {
    mod application_write;
    pub(super) mod prefixed;
    mod release;
    mod send_and_stop;
    mod teardown;
    mod unanswered;
    pub(super) mod unwritten;
}

use nitori_sync::IsExclusive;
use std::{
    cell::RefCell,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll, Waker},
};

use bytes::{Buf, Bytes};
use common::{CLIENT_CONTROL, poll, receive, response, wire_connect};
use hatate_connection::{
    ConnectionConfig, ConnectionCore, ConnectionHandle, Http, LayerChoices, RequestStreamFrame,
    quic::{
        BidirectionalStream, DatagramFrameLimits, DatagramLayer, FinishSending, QuicLayer,
        ResetStream, ResetStreamAtLayer, SendDatagramError, StopSending as _, StreamId,
        StreamIdentity,
    },
    test_support::{
        MemoryLayer, MemoryReceiveStream, MemorySendStream, MemoryWriteError, memory_layers,
    },
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::Session;
use hatate_wire::{Role, error_code::ErrorCode};
use nitori_call::{Receiver, family_receiver};
use nitori_driver::nitori_hetero::list::list;
use nitori_io::{Write, WriteSegment};

#[derive(Default)]
struct Credit {
    opened: response::prefixed::Held,
    remaining: usize,
    waiting: Option<Waker>,
}

type Window = Rc<RefCell<Credit>>;

#[derive(Clone)]
struct LimitedSend {
    inner: MemorySendStream,
    window: Option<Window>,
    script: Option<Rc<RefCell<response::unwritten::Script>>>,
}

family_receiver!(impl [] for LimitedSend);

/// Options of a stream header, which run something when they are dropped.
#[derive(Default)]
struct OnDrop(Option<Box<dyn FnOnce()>>);

impl Drop for OnDrop {
    fn drop(&mut self) {
        if let Some(run) = self.0.take() {
            run();
        }
    }
}

impl Write<OnDrop> for LimitedSend {
    type Error = MemoryWriteError;
    type Report = ();

    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        _options: &OnDrop,
    ) -> Poll<Result<Option<WriteSegment<()>>, Self::Error>>
    where
        Self: 'v,
    {
        <Self as Write<()>>::poll_write(host, cx, input, &())
    }
}

impl Write<()> for LimitedSend {
    type Error = MemoryWriteError;
    type Report = ();

    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Self::Error>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        if let Some(script) = &this.script
            && let Some(result) = script.borrow_mut().poll_write(cx, input.has_remaining())
        {
            return result;
        }
        let mut view = Pin::new(&mut this.inner).view();
        let Some(window) = &this.window else {
            return MemorySendStream::poll_write(Pin::new(&mut view), cx, input, options);
        };
        let remaining = window.borrow().remaining;
        if remaining == 0 && input.has_remaining() {
            window.borrow_mut().waiting = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mut prefix = Buf::take(input, remaining);
        let result = MemorySendStream::poll_write(Pin::new(&mut view), cx, &mut prefix, options);
        if let Poll::Ready(Ok(Some(segment))) = &result {
            window.borrow_mut().remaining -= segment.count.get();
        }
        result
    }
}

impl IsExclusive for LimitedSend {
    fn is_exclusive(&self) -> bool {
        self.inner.is_exclusive()
    }
}

impl StreamIdentity for LimitedSend {
    fn stream_id(&self) -> StreamId {
        self.inner.stream_id()
    }
}

impl FinishSending for LimitedSend {
    type Error = MemoryWriteError;

    fn finish(&mut self) -> Result<(), MemoryWriteError> {
        self.inner.finish()
    }
}

impl ResetStream for LimitedSend {
    fn reset(&mut self, code: ErrorCode) {
        self.inner.reset(code);
    }
}

#[derive(Clone)]
struct LimitedLayer {
    inner: MemoryLayer,
    target: StreamId,
    window: Window,
}

type Bidi = BidirectionalStream<MemoryReceiveStream, LimitedSend>;

impl LimitedLayer {
    fn wrap(&self, inner: MemorySendStream) -> LimitedSend {
        let window = (inner.stream_id() == self.target).then(|| self.window.clone());
        LimitedSend {
            inner,
            window,
            script: None,
        }
    }
}

impl QuicLayer for LimitedLayer {
    type Error = <MemoryLayer as QuicLayer>::Error;
    type DefaultShare = nitori_sync::LocalShare;
    type SendStream = LimitedSend;
    type ReceiveStream = MemoryReceiveStream;
    type AcceptUnidirectional<'a> = <MemoryLayer as QuicLayer>::AcceptUnidirectional<'a>;
    type OpenUnidirectional<'a> = impl Future<Output = Result<LimitedSend, Self::Error>> + 'a;
    type AcceptBidirectional<'a> = impl Future<Output = Result<Bidi, Self::Error>> + 'a;
    type OpenBidirectional<'a> = impl Future<Output = Result<Bidi, Self::Error>> + 'a;
    type Ended<'a> = <MemoryLayer as QuicLayer>::Ended<'a>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        QuicLayer::accept_unidirectional(&self.inner)
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        async {
            let mut stream = QuicLayer::open_unidirectional(&self.inner).await?;
            let held = &mut self.window.borrow_mut().opened;
            if held.ended {
                stream.finish().expect("a new stream");
            }
            held.send = held.write.then(|| stream.clone());
            let mut stream = self.wrap(stream);
            stream.script = held.script.clone();
            Ok(stream)
        }
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        async {
            let stream = QuicLayer::accept_bidirectional(&self.inner).await?;
            Ok(Bidi {
                receive: stream.receive,
                send: self.wrap(stream.send),
            })
        }
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        async {
            let mut stream = QuicLayer::open_bidirectional(&self.inner).await?;
            let held = &mut self.window.borrow_mut().opened;
            if held.ended {
                stream.send.finish().expect("a new stream");
            }
            held.receive = held.read.then(|| stream.receive.clone());
            held.send = held.write.then(|| stream.send.clone());
            Ok(Bidi {
                receive: stream.receive,
                send: self.wrap(stream.send),
            })
        }
    }

    fn close(&self, code: ErrorCode) {
        self.inner.close(code)
    }
    fn ended(&self) -> Self::Ended<'_> {
        self.inner.ended()
    }
}

impl hatate_connection::quic::PeerStreamLimit for LimitedLayer {
    fn peer_limit(
        &self,
        direction: hatate_connection::quic::StreamDirection,
    ) -> Result<sakuya_var_int::VarInt, Self::Error> {
        self.inner.peer_limit(direction)
    }
}

impl DatagramLayer for LimitedLayer {
    type DatagramMetadata = ();
    type ReceiveDatagram<'a> = <MemoryLayer as DatagramLayer>::ReceiveDatagram<'a>;
    fn local_advertises_datagrams(&self) -> Result<bool, Self::Error> {
        self.inner.local_advertises_datagrams()
    }
    fn datagram_frame_limits(&self) -> Result<Option<DatagramFrameLimits>, Self::Error> {
        self.inner.datagram_frame_limits()
    }
    fn send_datagram(&self, payload: Bytes) -> Result<(), SendDatagramError<Self::Error>> {
        self.inner.send_datagram(payload)
    }
    fn receive_datagram(&self) -> Self::ReceiveDatagram<'_> {
        self.inner.receive_datagram()
    }
}
impl ResetStreamAtLayer for LimitedLayer {
    fn local_advertises_reset_stream_at(&self) -> Result<bool, Self::Error> {
        self.inner.local_advertises_reset_stream_at()
    }
    fn peer_advertises_reset_stream_at(&self) -> Result<bool, Self::Error> {
        self.inner.peer_advertises_reset_stream_at()
    }
}

struct LimitedWt;
hatate_connection::composition!(
    impl for LimitedWt: LayerChoices<LimitedLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        hatate_connection_web_transport::Part,
    ]
);

type Shared = Rc<hatate_connection::test_support::Driven<LimitedWt>>;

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

type Active = Rig<
    hatate_connection_web_transport::RunningSession<
        Shared,
        hatate_connection::Server,
        hatate_connection_web_transport::LocalSession<Shared, hatate_connection::Server>,
    >,
>;
struct Rig<T = Session<Shared, hatate_connection::Server>> {
    session: T,
    driver: Shared,
    peer: MemoryLayer,
    request: MemorySendStream,
    received: MemoryReceiveStream,
    window: Window,
}

impl Rig {
    fn establish(self) -> Active {
        let Self {
            session,
            driver,
            peer,
            request,
            received,
            window,
        } = self;
        window.borrow_mut().remaining = SUCCESS.len();
        let Poll::Ready(Ok(hatate_connection_web_transport::Handshake::Established(session))) =
            poll(pin!(session.write_response(response(200))))
        else {
            panic!("expected establishment")
        };
        Rig {
            session: session.run_local(),
            driver,
            peer,
            request,
            received,
            window,
        }
    }

    fn declared() -> Self {
        let (peer, inner) = memory_layers();
        let stream = peer.open_bidirectional();
        let window = Window::default();
        let layer = LimitedLayer {
            inner,
            target: stream.send.stream_id(),
            window: window.clone(),
        };
        let driver = Rc::new(hatate_connection::test_support::Driven::new(
            ConnectionCore::<LimitedWt>::with_settings(
                layer,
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
        Self {
            session: Session::declare(request).unwrap(),
            driver,
            peer,
            request: stream.send,
            received: stream.receive,
            window,
        }
    }
}

// With no peer dynamic table, the field section is the two zero prefix
// bytes followed by the static index of :status 200.
const SUCCESS: &[u8] = &[1, 3, 0, 0, 0xd9];

fn cancel_response(status: u16, accepted: usize) {
    let rig = Rig::declared();
    rig.window.borrow_mut().remaining = accepted;
    let signal = std::sync::Arc::new(common::Signal::default());
    {
        let mut write = pin!(rig.session.write_response(response(status)));
        assert!(signal.poll(write.as_mut()).is_pending());
        assert!(rig.window.borrow().waiting.is_some());
        // The rejected response differs only in the last byte, still pending.
        assert_eq!(rig.received.read_available(), &SUCCESS[..accepted]);
    }
    assert_eq!(std::sync::Arc::strong_count(&signal), 1);
    rig.window.borrow_mut().waiting.take().unwrap().wake();
    assert!(!signal.take());
    assert_eq!(rig.request.stopped(), Some(ErrorCode::H3_NO_ERROR));
    assert_eq!(
        rig.received.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
}

#[test]
fn cancelling_before_any_byte_or_inside_successful_headers_abandons_connect() {
    for accepted in 0..SUCCESS.len() {
        cancel_response(200, accepted);
    }
}

#[test]
fn rejection_takes_effect_even_before_the_first_write_completes() {
    for accepted in [0, SUCCESS.len() - 1] {
        cancel_response(404, accepted);
    }
}

#[test]
fn the_last_byte_of_successful_headers_establishes_the_session() {
    let rig = Rig::declared();
    rig.peer
        .send_datagram(Bytes::from_static(b"\x00early"))
        .unwrap();
    assert!(poll(Pin::new(&mut *rig.driver.driver())).is_pending());
    let mut receiver = rig.session.datagram_receiver().clone();
    let mut incoming = pin!(receive(&mut receiver));
    assert!(poll(incoming.as_mut()).is_pending());
    {
        let mut write = pin!(rig.session.write_response(response(200)));
        assert!(poll(write.as_mut()).is_pending());
        assert!(rig.received.read_available().is_empty());
        for (i, &byte) in SUCCESS.iter().enumerate() {
            let waker = {
                let mut credit = rig.window.borrow_mut();
                credit.remaining = 1;
                credit.waiting.take().expect("waiting for write credit")
            };
            waker.wake();
            let progress = poll(write.as_mut());
            assert_eq!(rig.received.read_available(), [byte]);
            if i + 1 == SUCCESS.len() {
                assert!(matches!(
                    progress,
                    Poll::Ready(Ok(hatate_connection_web_transport::Handshake::Established(
                        _
                    )))
                ));
                let Poll::Ready(Ok(Some(payload))) = poll(incoming.as_mut()) else {
                    panic!("expected receipt as soon as the response was complete")
                };
                assert_eq!(payload, Bytes::from_static(b"early"));
            } else {
                assert!(progress.is_pending());
                assert!(poll(incoming.as_mut()).is_pending());
            }
        }
    }
}

#[test]
fn a_failed_successful_response_keeps_its_original_error_without_establishing() {
    use hatate_connection::WriteRequestStreamError;
    use hatate_connection_web_transport::WriteResponseError;

    let mut rig = Rig::declared();
    let code = ErrorCode::H3_REQUEST_CANCELLED;
    rig.window.borrow_mut().remaining = 2;
    {
        let mut write = pin!(rig.session.write_response(response(200)));
        assert!(poll(write.as_mut()).is_pending());
        assert_eq!(rig.received.read_available(), &SUCCESS[..2]);
        rig.received.stop_sending(code);
        grant(&rig.window, SUCCESS.len() - 2);
        let Poll::Ready(Err(hatate_connection_web_transport::ResponseError::FinishOnly {
            session,
            source:
                WriteResponseError::Write {
                    source: WriteRequestStreamError::Stream { source },
                },
        })) = poll(write.as_mut())
        else {
            panic!("the peer stopped the response")
        };
        assert_eq!(source.source, MemoryWriteError::Stopped { code });
        session.abort(code).unwrap();
    }
}

fn grant(window: &Window, bytes: usize) {
    let waker = {
        let mut credit = window.borrow_mut();
        assert_eq!(credit.remaining, 0);
        credit.remaining = bytes;
        credit
            .waiting
            .take()
            .expect("a write is waiting for credit")
    };
    waker.wake();
}

impl hatate_connection::quic::PeerStopCode<MemoryWriteError> for LimitedSend {
    fn stop_code(error: &MemoryWriteError) -> Option<ErrorCode> {
        <MemorySendStream as hatate_connection::quic::PeerStopCode<_>>::stop_code(error)
    }
}

impl nitori_sync::IntoShared<nitori_sync::LocalShare> for LimitedSend {
    type Shared = Self;
    fn into_shared(self) -> Self {
        self
    }
}
impl hatate_connection::quic::ResetStreamAt for LimitedSend {
    type ResetError = <MemorySendStream as hatate_connection::quic::ResetStreamAt>::ResetError;
    fn reset_stream_at(
        &mut self,
        code: ErrorCode,
        size: sakuya_var_int::VarInt,
    ) -> Result<(), Self::ResetError> {
        if let Some(script) = &self.script {
            script.borrow_mut().resets.push(size);
        }
        self.inner.reset_stream_at(code, size)
    }
}
impl hatate_connection::quic::Committed for LimitedSend {
    type Error = MemoryWriteError;
    fn poll_committed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<hatate_connection::quic::CommittedEnd, Self::Error>> {
        self.inner.poll_committed(cx)
    }
}
impl hatate_connection::quic::LocalFinalSize for LimitedSend {
    type Error = MemoryWriteError;
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<sakuya_var_int::VarInt, Self::Error>> {
        self.inner.poll_final_size(cx)
    }
}
