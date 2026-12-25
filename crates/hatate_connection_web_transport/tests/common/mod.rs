//! Helpers for the tests: a client and a server that both list
//! WebTransport on the in-memory layer, driven by hand, and what a bare peer
//! writes.
#![allow(dead_code, reason = "each test file uses some of the helpers")]
use std::{
    cell::{Cell, RefCell},
    future::Future,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::{Buf, Bytes};
use hatate_connection::{
    Client, ConnectionComposition, ConnectionConfig, ConnectionDriver, ConnectionHandle,
    HeadersFrame, Http, LayerChoices, LookupBy, PseudoHeaders, ReadRequestStreamError, ReceiveEnd,
    RequestPseudoHeaders, RequestSendStream, RequestStreamFrame, RequestStreamReader,
    RequestStreamRole, RequestStreamWriter, SendEnd, Server, SharedConnection,
    error::StreamReadError,
    protocol::PartLocals,
    quic::BidirectionalStream,
    test_support::{MemoryLayer, MemoryReadError, MemoryWriteError, memory_layers},
};
use hatate_connection_datagram::{
    Config as DatagramConfig, DatagramReceiveTag, DatagramReceiver, DatagramSendTag,
    DatagramSender, HttpDatagramReceiveComponent as _, HttpDatagramSendComponent as _,
    NoDatagramSemanticsError, SendHttpDatagramError,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{Session, Settings};
use hatate_qpack::{
    field_line::FieldLine as WireFieldLine,
    integer::{PrefixedField, PrefixedInt},
    section::{FieldSectionPayload, SectionPrefix},
    string_literal::StringLiteral,
};
use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{Frame, HeadersFrameType},
};
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldLine, FieldName, FieldSection, FieldValue, WithIndexing},
    method::Method,
    protocol::Protocol,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_call::Receiver;
use nitori_codec::{EncodeInto as _, host::EncodeHostExt as _};
use nitori_driver::nitori_hetero::{list::list, sum::Sum2};
use nitori_io::{
    AtEnd, ReceiveItem, SendItem,
    calls::{SendError, WriteAllError},
    prelude::*,
};

/// HTTP/3 with extended CONNECT, HTTP Datagrams and WebTransport.
pub struct Wt;
hatate_connection::composition!(
    impl for Wt: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        hatate_connection_web_transport::Part,
    ]
);

/// HTTP/3 with extended CONNECT and HTTP Datagrams, without WebTransport.
pub struct NoWt;
hatate_connection::composition!(
    impl for NoWt: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
    ]
);

pub type Shared<T> = Rc<RefCell<ConnectionDriver<T>>>;

/// A session of [`Wt`].
pub type WtSession<R> = Session<Shared<Wt>, R>;
pub type Sync = nitori_sync::RefCellSynchronization;

/// Poll the session and the application task in the same context. The
/// driver may finish before the application consumes its final event.
pub async fn drive<D: Future + Unpin, F: Future>(driver: &mut D, future: F) -> F::Output {
    let mut task = std::pin::pin!(future);
    let mut ended = false;
    std::future::poll_fn(|cx| {
        if !ended {
            ended = Pin::new(&mut *driver).poll(cx).is_ready();
        }
        task.as_mut().poll(cx)
    })
    .await
}

/// One end of a connection: its driver, a handle on it, and its layer.
pub struct End<T: ConnectionComposition> {
    pub shared: Shared<T>,
    pub handle: ConnectionHandle<Shared<T>>,
    pub layer: MemoryLayer,
    /// Whether the driver completed, after which it is not polled.
    ended: Cell<bool>,
}

impl<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>> End<T> {
    pub fn new(layer: MemoryLayer, role: Role, locals: PartLocals<T>) -> Self {
        let shared = Rc::new(RefCell::new(ConnectionDriver::<T>::with_settings(
            layer.clone(),
            role,
            ConnectionConfig::default(),
            locals,
        )));
        Self {
            handle: ConnectionHandle::new(shared.clone()),
            shared,
            layer,
            ended: Cell::new(false),
        }
    }

    pub fn poll_driver(&self) {
        if self.ended.get() {
            return;
        }
        let polled =
            Pin::new(&mut *self.shared.borrow_mut()).poll(&mut Context::from_waker(Waker::noop()));
        self.ended.set(polled.is_ready());
    }
}

/// The parameters of the parts of [`Wt`].
#[derive(Default)]
pub struct Locals {
    pub datagram: DatagramConfig,
    pub web_transport: Settings,
}

impl Locals {
    pub fn list(self) -> PartLocals<Wt> {
        list![
            (),
            hatate_connection_extended_connect::Settings::default(),
            self.datagram,
            hatate_connection_web_transport::Config {
                settings: self.web_transport,
                ..Default::default()
            },
        ]
    }
}

/// A client and a server of [`Wt`], with the parameters of their parts.
pub fn pair(client: Locals, server: Locals) -> (End<Wt>, End<Wt>) {
    let (client_layer, server_layer) = memory_layers();
    (
        End::new(client_layer, Role::Client, client.list()),
        End::new(server_layer, Role::Server, server.list()),
    )
}

pub fn default_pair() -> (End<Wt>, End<Wt>) {
    pair(Locals::default(), Locals::default())
}

/// Polls the drivers of `client` and `server` a few times.
pub fn settle<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>>(
    client: &End<T>,
    server: &End<T>,
) {
    for _ in 0..20 {
        client.poll_driver();
        server.poll_driver();
    }
}

pub fn poll<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

pub async fn at_end<R: nitori_call::Receiver + Unpin>(
    host: &mut R,
) -> Result<bool, <R::Family as AtEnd>::RemainderError>
where
    R::Family: AtEnd,
{
    std::future::poll_fn(|cx| {
        let view = Pin::new(&mut *host).view();
        <R::Family as AtEnd>::poll_at_end(pin!(view), cx)
    })
    .await
}

/// Polls `future` with the drivers of `ends` until it completes.
pub fn complete<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>, F: Future>(
    ends: &[&End<T>],
    future: F,
) -> F::Output {
    let mut future = pin!(future);
    for _ in 0..50 {
        if let Poll::Ready(output) = poll(future.as_mut()) {
            return output;
        }
        for end in ends {
            end.poll_driver();
        }
    }
    panic!("the operation did not complete");
}

/// Polls `future` with the drivers of `ends` a few times, and checks that it
/// does not complete.
pub fn stays_pending<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>, F: Future>(
    ends: &[&End<T>],
    future: Pin<&mut F>,
) {
    let mut future = future;
    for _ in 0..20 {
        assert!(
            poll(future.as_mut()).is_pending(),
            "the operation completed"
        );
        for end in ends {
            end.poll_driver();
        }
    }
}

pub fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// An extended CONNECT request for a WebTransport session at `path`.
pub fn connect(path: &'static str) -> Headers {
    connect_with_scheme(Scheme::HTTPS, path)
}

/// As [`connect`], with a Host field and no `:authority`.
pub fn connect_with_host(path: &'static str) -> Headers {
    let mut headers = connect(path);
    let PseudoHeaders::Request(Sum2::V1(pseudo)) = &mut headers.pseudo else {
        unreachable!("an extended CONNECT request")
    };
    pseudo.authority = None;
    headers.fields.append(FieldLine::with_default_indexing(
        FieldName::HOST,
        FieldValue::from_static("example.com").unwrap(),
    ));
    headers
}

/// As [`connect`], for `protocol` in `:protocol`.
pub fn connect_for(protocol: &'static str, path: &'static str) -> Headers {
    let mut headers = connect(path);
    let PseudoHeaders::Request(Sum2::V1(pseudo)) = &mut headers.pseudo else {
        unreachable!("an extended CONNECT request")
    };
    pseudo.protocol = allow(Protocol::from_static(protocol).unwrap());
    headers
}

/// As [`connect`], with `scheme` in `:scheme`.
pub fn connect_with_scheme(scheme: Scheme, path: &'static str) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Protocol::from_static("webtransport-h3").unwrap()),
            scheme: allow(scheme),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::from_static(path).unwrap()),
        })),
        fields: FieldSection::new(),
    }
}

/// `GET https://example.com/`.
pub fn get() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V0(RequestPseudoHeaders::Standard {
            method: allow(Method::GET),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::ROOT),
        })),
        fields: FieldSection::new(),
    }
}

/// A response with `status`.
pub fn response(status: u16) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(allow(StatusCode::new(status).unwrap())),
        fields: FieldSection::new(),
    }
}

/// Reads a request stream at an endpoint in the role `R`.
pub type Reader<T, R> = RequestStreamReader<ReceiveEnd<Shared<T>, R>>;
/// Writes a request stream at an endpoint in the role `R`.
pub type Writer<T, R> = RequestStreamWriter<SendEnd<Shared<T>, R>>;
pub type Request<T, R> = BidirectionalStream<Reader<T, R>, Writer<T, R>>;

/// The two ends of a request stream at a client and a server.
pub struct Streams<T: ConnectionComposition> {
    pub client: Request<T, Client>,
    pub server: Request<T, Server>,
}

/// The client opens a request stream and writes `request`, and the server
/// accepts it and reads its head.
pub fn request_streams(client: &End<Wt>, server: &End<Wt>, request: Headers) -> Streams<Wt> {
    let (streams, head) = request_streams_with_head(client, server, request);
    assert!(head.is_some());
    streams
}

/// The client opens a request stream and writes `request`, and the server
/// accepts it and reads its head, which it gives.
pub fn request_streams_with_head(
    client: &End<Wt>,
    server: &End<Wt>,
    request: Headers,
) -> (Streams<Wt>, Option<Headers>) {
    settle(client, server);
    let mut client_request = complete(&[client, server], client.handle.open_request()).unwrap();
    complete(
        &[client, server],
        HeadersFrame(request).encode_into(&mut client_request.send),
    )
    .unwrap();
    let mut server_request = complete(&[client, server], server.handle.accept_request()).unwrap();
    let head = complete(
        &[client, server],
        server_request.receive.next_frame::<Headers>(),
    )
    .unwrap();
    let head = match head {
        Some(RequestStreamFrame::Headers(received)) => {
            let Ok(headers) = received.headers;
            Some(headers)
        }
        _ => None,
    };
    (
        Streams {
            client: client_request,
            server: server_request,
        },
        head,
    )
}

/// The two ends of a request, out of its reader and its writer.
pub type Ends<R> = BidirectionalStream<ReceiveEnd<Shared<Wt>, R>, SendEnd<Shared<Wt>, R>>;

/// The ends of `request`, which the application uses for its datagrams.
pub fn into_ends<R: RequestStreamRole>(request: Request<Wt, R>) -> Ends<R> {
    BidirectionalStream {
        receive: request.receive.into_end(),
        send: request.send.into_end(),
    }
}

/// The request of `ends`, to read and write its frames or to declare a session.
pub fn from_ends<R: RequestStreamRole>(ends: Ends<R>) -> Request<Wt, R> {
    BidirectionalStream {
        receive: RequestStreamReader::new(ends.receive),
        send: RequestStreamWriter::new(ends.send),
    }
}

/// A receiver of the datagrams of `end`.
pub fn receiver_of<R: RequestStreamRole>(
    end: &mut ReceiveEnd<Shared<Wt>, R>,
) -> DatagramReceiver<Shared<Wt>> {
    LookupBy::<DatagramReceiveTag, _>::get_by_mut(end).share_receiver()
}

/// A sender of the datagrams of `end`.
pub fn sender_of<R: RequestStreamRole>(
    end: &mut SendEnd<Shared<Wt>, R>,
) -> DatagramSender<Shared<Wt>> {
    LookupBy::<DatagramSendTag, _>::get_by_mut(end).share_sender()
}

/// A receiver of the datagrams of the request that `reader` reads, and the
/// reader.
pub fn share_receiver<R: RequestStreamRole>(
    reader: Reader<Wt, R>,
) -> (DatagramReceiver<Shared<Wt>>, Reader<Wt, R>) {
    let mut end = reader.into_end();
    let receiver = receiver_of(&mut end);
    (receiver, RequestStreamReader::new(end))
}

/// A sender of the datagrams of the request that `writer` writes, and the
/// writer.
pub fn share_sender<R: RequestStreamRole>(
    writer: Writer<Wt, R>,
) -> (DatagramSender<Shared<Wt>>, Writer<Wt, R>) {
    let mut end = writer.into_end();
    let sender = sender_of(&mut end);
    (sender, RequestStreamWriter::new(end))
}

/// Receives the payload of a datagram of a request or a session.
pub async fn receive<D>(receiver: &mut D) -> Result<Option<Bytes>, NoDatagramSemanticsError>
where
    D: Receiver<Family: ReceiveItem<Item = Bytes, Error = NoDatagramSemanticsError>> + Unpin,
{
    let received = receiver.receive_item_unpin().await?;
    Ok(received.map(|datagram| datagram.value))
}

/// Sends a datagram of a request or a session, which does not wait.
pub fn send<D, E>(sender: &mut D, payload: Bytes) -> Result<(), SendHttpDatagramError<E>>
where
    D: Receiver<Family: SendItem<Bytes, (), Report = (), Error = SendHttpDatagramError<E>>> + Unpin,
{
    match sender.sync_send_unpin(payload, ()) {
        Ok(()) => Ok(()),
        Err(SendError::Receiver { source }) => Err(source),
        Err(_) => panic!("a sender takes a datagram at once"),
    }
}

/// The bytes of `payload`.
pub fn bytes(mut payload: impl Buf) -> Vec<u8> {
    payload.copy_to_bytes(payload.remaining()).to_vec()
}

/// The code of the reset that a read failed with.
pub fn reset_code<E: core::fmt::Debug>(
    read: Result<E, ReadRequestStreamError<MemoryReadError>>,
) -> ErrorCode {
    match read {
        Err(ReadRequestStreamError::Stream {
            source:
                StreamReadError {
                    source: MemoryReadError::Reset { code },
                },
        }) => code,
        other => panic!("expected a reset stream, got {other:?}"),
    }
}

/// Reads one response head, including an informational one.
pub fn read_response_head(
    ends: &[&End<Wt>],
    session: &mut WtSession<Client>,
) -> hatate_connection_extended_connect::ResponseHead {
    complete(
        ends,
        session.read_response::<hatate_connection_web_transport::ResponseHeaders>(),
    )
    .unwrap()
}

/// Reads one response and gives its status.
pub fn read_response(client: &End<Wt>, server: &End<Wt>, session: &mut WtSession<Client>) -> u16 {
    read_response_head(&[client, server], session)
        .status()
        .get()
}

/// Writes one response head through the server session.
pub fn write_response(ends: &[&End<Wt>], session: &mut WtSession<Server>, head: Headers) {
    complete(ends, session.write_response(head)).unwrap();
}

/// A client and a server whose sessions on a request at `path` were
/// established by a 200 response.
pub struct EstablishedPair {
    pub client: End<Wt>,
    pub server: End<Wt>,
    pub client_session: WtSession<Client>,
    pub server_session: WtSession<Server>,
}

impl EstablishedPair {
    pub fn new() -> Self {
        let (client, server) = default_pair();
        let Sessions {
            client_session,
            server_session,
        } = establish(&client, &server, "/session");
        Self {
            client,
            server,
            client_session,
            server_session,
        }
    }
}

/// The established sessions on either end of one CONNECT stream.
pub struct Sessions {
    pub client_session: WtSession<Client>,
    pub server_session: WtSession<Server>,
}

/// Declares sessions on a new request at `path` at `client` and `server`,
/// and establishes them with a 200 response.
pub fn establish(client: &End<Wt>, server: &End<Wt>, path: &'static str) -> Sessions {
    let streams = request_streams(client, server, connect(path));
    let mut server_session = Session::declare(streams.server).unwrap();
    let mut client_session = Session::declare(streams.client).unwrap();
    write_response(&[client, server], &mut server_session, response(200));
    assert_eq!(read_response(client, server, &mut client_session), 200);
    Sessions {
        client_session,
        server_session,
    }
}

/// A HEADERS frame with `lines` as literal field lines, in the static mode.
pub fn wire_headers(lines: &[(&[u8], &[u8])]) -> Vec<u8> {
    let zero = PrefixedField::shortest(PrefixedInt::from(0u8));
    let prefix = SectionPrefix::new(zero, false, zero).unwrap();
    let lines = lines
        .iter()
        .map(|&(name, value)| WireFieldLine::LiteralWithLiteralName {
            never_index: false,
            name: StringLiteral::<_, &[u8]>::raw(name).unwrap(),
            value: StringLiteral::<_, &[u8]>::raw(value).unwrap(),
        });
    let payload = FieldSectionPayload::new(prefix, lines).unwrap();
    let frame = Frame::new(HeadersFrameType, payload).unwrap();
    let mut wire = Vec::new();
    wire.sync_encode_unpin(frame).unwrap();
    wire
}

/// The head of an extended CONNECT request for a WebTransport session, as a
/// bare client writes it.
pub fn wire_connect() -> Vec<u8> {
    wire_headers(&[
        (b":method", b"CONNECT"),
        (b":protocol", b"webtransport-h3"),
        (b":scheme", b"https"),
        (b":path", b"/session"),
        (b":authority", b"example.com"),
    ])
}

/// The control stream of a bare client: SETTINGS_H3_DATAGRAM (0x33) = 1 and
/// SETTINGS_WT_ENABLED (0x20b8933b) = 1.
pub const CLIENT_CONTROL: [u8; 10] = [0x00, 0x04, 0x07, 0x33, 0x01, 0xa0, 0xb8, 0x93, 0x3b, 0x01];

/// The control stream of a bare server: SETTINGS_ENABLE_CONNECT_PROTOCOL
/// (0x08) = 1, SETTINGS_H3_DATAGRAM (0x33) = 1 and SETTINGS_WT_ENABLED
/// (0x20b8933b) = 1.
pub const SERVER_CONTROL: [u8; 12] = [
    0x00, 0x04, 0x09, 0x08, 0x01, 0x33, 0x01, 0xa0, 0xb8, 0x93, 0x3b, 0x01,
];

/// `value` as a variable-length integer, in its shortest encoding.
pub fn var_int(value: u64) -> Vec<u8> {
    match value {
        0..0x40 => vec![value as u8],
        0x40..0x4000 => (0x4000 | value as u16).to_be_bytes().to_vec(),
        0x4000..0x4000_0000 => (0x8000_0000 | value as u32).to_be_bytes().to_vec(),
        _ => (0xc000_0000_0000_0000 | value).to_be_bytes().to_vec(),
    }
}

/// A capsule of `capsule_type` with `value`.
pub fn capsule(capsule_type: u64, value: &[u8]) -> Vec<u8> {
    let mut wire = var_int(capsule_type);
    wire.extend(var_int(value.len() as u64));
    wire.extend(value);
    wire
}

/// A WT_CLOSE_SESSION capsule with `code` and `message`.
pub fn close_capsule(code: u32, message: &[u8]) -> Vec<u8> {
    let mut value = code.to_be_bytes().to_vec();
    value.extend(message);
    capsule(0x2843, &value)
}

/// The WT_DRAIN_SESSION capsule.
pub fn drain_capsule() -> Vec<u8> {
    capsule(0x78ae, &[])
}

/// A DATA frame with `payload`.
pub fn data_frame(payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![0x00];
    wire.extend(var_int(payload.len() as u64));
    wire.extend(payload);
    wire
}

/// Reads a variable-length integer from the front of `bytes`.
fn take_var_int(bytes: &mut &[u8]) -> u64 {
    let length = 1 << (bytes[0] >> 6);
    let mut value = u64::from(bytes[0] & 0x3f);
    for byte in &bytes[1..length] {
        value = value << 8 | u64::from(*byte);
    }
    *bytes = &bytes[length..];
    value
}

/// The frames of `bytes`, whole: their types and payloads.
pub fn frames(mut bytes: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        let frame_type = take_var_int(&mut bytes);
        let length = take_var_int(&mut bytes) as usize;
        frames.push((frame_type, bytes[..length].to_vec()));
        bytes = &bytes[length..];
    }
    frames
}

/// The response head is not read; this is what a bare peer reads after it.
pub fn data_after_head(bytes: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let frames = frames(bytes);
    assert_eq!(frames[0].0, 0x01, "expected the head first");
    frames[1..].to_vec()
}

#[derive(Default)]
pub struct Signal(AtomicBool);
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}
impl Signal {
    pub fn take(&self) -> bool {
        self.0.swap(false, Ordering::Relaxed)
    }
    pub fn poll<F: Future>(self: &Arc<Self>, task: Pin<&mut F>) -> Poll<F::Output> {
        task.poll(&mut Context::from_waker(&Waker::from(self.clone())))
    }
}

/// Writes `bytes` at once to the stream of a writer that gave it up.
pub fn write_raw<S: SharedConnection<Choices = LayerChoices<MemoryLayer>>>(
    stream: &mut RequestSendStream<S>,
    bytes: &'static [u8],
) {
    let written = poll(pin!(stream.write_all_unpin(bytes, ())));
    assert!(matches!(written, Poll::Ready(Ok(_))));
}

/// The code with which the peer stopped `stream`, if it did.
pub fn stop_code<S: SharedConnection<Choices = LayerChoices<MemoryLayer>>>(
    stream: &mut RequestSendStream<S>,
) -> Option<ErrorCode> {
    match poll(pin!(stream.write_all_unpin(&[0][..], ()))) {
        Poll::Ready(Err(WriteAllError::Receiver {
            source: MemoryWriteError::Stopped { code },
            ..
        })) => Some(code),
        _ => None,
    }
}
