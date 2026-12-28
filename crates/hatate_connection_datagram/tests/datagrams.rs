//! HTTP datagrams between a client and a server that both list HTTP
//! Datagrams, on the in-memory layer: what the application sends and
//! receives on its request streams, and the requests the connection aborts
//! for datagrams without semantics (RFC 9297 §2).
//!
//! Most requests here are an extended CONNECT for a protocol that no
//! configuration lists: whether they have datagram semantics is open until the
//! application uses or forbids their datagrams.
#[path = "datagrams/conversion.rs"]
mod conversion;
#[path = "datagrams/decisions.rs"]
mod decisions;
#[path = "datagrams/framing.rs"]
mod framing;
#[path = "datagrams/limits.rs"]
mod limits;
#[path = "datagrams/semantics.rs"]
mod semantics;
#[path = "datagrams/split.rs"]
mod split;
#[path = "datagrams/untouched.rs"]
mod untouched;

use std::{
    cell::{Cell, RefCell},
    fmt::Debug,
    future::Future,
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::{Buf, Bytes};
use hatate_connection::{
    Client, ConnectionComposition, ConnectionConfig, ConnectionDriver, ConnectionHandle, Data,
    HeadersFrame, Http, LayerChoices, PseudoHeaders, ReadRequestStreamError, ReceiveEnd, Removed,
    RequestPseudoHeaders, RequestStreamFrame, RequestStreamRole, SendEnd, Server,
    WriteRequestStreamError,
    error::ConnectionEndedError,
    protocol::PartLocals,
    quic::{BidirectionalStream, DatagramFrameLimits, DatagramLayer as _, SendDatagramError},
    test_support::{
        MemoryLayer, MemoryLayerError, MemoryReadError, MemoryWriteError, memory_layers,
    },
};
use hatate_connection_datagram::{
    Config, DatagramConnection, DatagramLimits, DatagramLimitsAccess as _, DatagramReceive,
    DatagramReceiver, DatagramSend, HttpDatagramControl as _, NoDatagramSemanticsError, Part,
    QueueBounds, SendHttpDatagramError,
};
use hatate_connection_extended_connect::Headers;
use hatate_wire::{Role, error_code::ErrorCode};
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
    protocol::Protocol,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_call::{DirectAccess, Receiver};
use nitori_codec::EncodeInto as _;
use nitori_driver::nitori_hetero::{list::list, sum::Sum2};
use nitori_io::{SendItem, calls::SendError, prelude::*};

/// HTTP/3 with HTTP Datagrams.
struct Plain;
hatate_connection::composition!(impl for Plain: LayerChoices<MemoryLayer>, [Http, Part]);

/// HTTP/3 with extended CONNECT and HTTP Datagrams.
struct Datagrams;
hatate_connection::composition!(
    impl for Datagrams: LayerChoices<MemoryLayer>,
    [Http, hatate_connection_extended_connect::Part, Part]
);

type Shared<T> = Rc<RefCell<ConnectionDriver<T>>>;

/// One end of a connection: its driver, a handle on it, and its layer.
struct End<T: ConnectionComposition> {
    shared: Shared<T>,
    handle: ConnectionHandle<Shared<T>>,
    layer: MemoryLayer,
    /// Whether the driver completed, after which it is not polled.
    ended: Cell<bool>,
}

impl<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>> End<T> {
    fn new(layer: MemoryLayer, role: Role, locals: PartLocals<T>) -> Self {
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

    fn poll_driver(&self) {
        if self.ended.get() {
            return;
        }
        let polled =
            Pin::new(&mut *self.shared.borrow_mut()).poll(&mut Context::from_waker(Waker::noop()));
        self.ended.set(polled.is_ready());
    }
}

/// A client and a server of the composition `T`, with the parameters of
/// their parts.
fn pair<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>>(
    client: PartLocals<T>,
    server: PartLocals<T>,
) -> (End<T>, End<T>) {
    let (client_layer, server_layer) = memory_layers();
    (
        End::new(client_layer, Role::Client, client),
        End::new(server_layer, Role::Server, server),
    )
}

/// A client and a server of [`Datagrams`] with the default parameters.
fn default_pair() -> (End<Datagrams>, End<Datagrams>) {
    configured_pair(Config::default(), Config::default())
}

/// A client and a server of [`Datagrams`] with parameters for HTTP Datagrams.
fn configured_pair(client: Config, server: Config) -> (End<Datagrams>, End<Datagrams>) {
    pair(
        hatate_connection::protocol::PartLocals(list![(), Default::default(), client]),
        hatate_connection::protocol::PartLocals(list![(), Default::default(), server]),
    )
}

/// Polls the drivers of `client` and `server` a few times.
fn settle<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>>(
    client: &End<T>,
    server: &End<T>,
) {
    for _ in 0..20 {
        client.poll_driver();
        server.poll_driver();
    }
}

fn poll<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// A waker that counts how many times it was woken.
struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl CountingWaker {
    /// A counter at 0, and a waker that counts on it.
    fn new() -> (Arc<Self>, Waker) {
        let counter = Arc::new(Self(AtomicUsize::new(0)));
        (counter.clone(), Waker::from(counter))
    }

    fn woken(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

fn poll_with<F: Future + ?Sized>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

/// Polls `future` with the drivers of `client` and `server` until it
/// completes.
fn complete<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>, F: Future>(
    client: &End<T>,
    server: &End<T>,
    future: F,
) -> F::Output {
    let mut future = pin!(future);
    for _ in 0..50 {
        if let Poll::Ready(output) = poll(future.as_mut()) {
            return output;
        }
        client.poll_driver();
        server.poll_driver();
    }
    panic!("the operation did not complete");
}

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// An extended CONNECT for a protocol that no configuration lists.
fn request() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Protocol::from_static("unlisted").unwrap()),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::ROOT),
        })),
        fields: FieldSection::new(),
    }
}

/// A response with `status`.
fn response(status: u16) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(allow(StatusCode::new(status).unwrap())),
        fields: FieldSection::new(),
    }
}

/// The receiving end of a request stream.
type Receive<R> = ReceiveEnd<Shared<Datagrams>, R>;
/// The sending end of a request stream.
type Send<R> = SendEnd<Shared<Datagrams>, R>;

/// The ends of a request stream at a client and a server.
struct Streams {
    client_receive: Receive<Client>,
    client_send: Send<Client>,
    server_receive: Receive<Server>,
    server_send: Send<Server>,
}

/// The client opens a request stream.
fn open(client: &End<Datagrams>, server: &End<Datagrams>) -> (Receive<Client>, Send<Client>) {
    let BidirectionalStream { receive, send } =
        complete(client, server, client.handle.open_request()).unwrap();
    (receive, send)
}

/// The server accepts a request stream.
fn accept(client: &End<Datagrams>, server: &End<Datagrams>) -> (Receive<Server>, Send<Server>) {
    let BidirectionalStream { receive, send } =
        complete(client, server, server.handle.accept_request()).unwrap();
    (receive, send)
}

/// The client opens a request stream and writes [`request`], and the server
/// accepts it.
fn request_streams(client: &End<Datagrams>, server: &End<Datagrams>) -> Streams {
    settle(client, server);
    let (client_receive, mut client_send) = open(client, server);
    write_head(client, server, &mut client_send, request()).unwrap();
    let (server_receive, server_send) = accept(client, server);
    Streams {
        client_receive,
        client_send,
        server_receive,
        server_send,
    }
}

type WriteFailure = WriteRequestStreamError<MemoryWriteError>;
type ReadFailure = ReadRequestStreamError<MemoryReadError>;

fn write_head<R: RequestStreamRole>(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    end: &mut Send<R>,
    head: Headers,
) -> Result<(), WriteFailure> {
    let mut writer = end.part_mut::<hatate_connection::Http>();
    complete(client, server, HeadersFrame(head).encode_into(&mut writer))
}

/// Writes a DATA frame.
fn write_body<R: RequestStreamRole>(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    end: &mut Send<R>,
    body: &'static [u8],
) -> Result<(), WriteRequestStreamError<MemoryWriteError, impl Debug, impl Debug>> {
    let mut writer = end.part_mut::<hatate_connection::Http>();
    let body = Data(DirectAccess(Bytes::from_static(body)));
    complete(client, server, body.encode_into(&mut writer))
}

/// Reads a frame, and gives whether it is a HEADERS frame, or `None` at the
/// end of the stream.
fn read_frame<R: RequestStreamRole>(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    end: &mut Receive<R>,
) -> Result<Option<Frame>, ReadFailure> {
    let reader = end.part_mut::<hatate_connection::Http>();
    Ok(
        complete(client, server, reader.next_frame::<Headers>())?.map(|frame| match frame {
            RequestStreamFrame::Headers(_) => Frame::Headers,
            RequestStreamFrame::Data(_) => Frame::Data,
        }),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Frame {
    Headers,
    Data,
}

/// Reads `end` to the end of its stream, which closes the receiving side.
fn read_to_end<R: RequestStreamRole>(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    end: &mut Receive<R>,
) {
    while read_frame(client, server, end)
        .expect("the stream is read to its end")
        .is_some()
    {}
}

/// Finishes the stream, and drops its end.
fn finish<R: RequestStreamRole>(end: Send<R>) {
    end.take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
}

type SendFailure = SendHttpDatagramError<MemoryLayerError>;

/// Sends `payload` from a component, a copy of it, or a complete end.
fn send<T>(sender: &mut T, payload: impl Into<Bytes>) -> Result<(), SendFailure>
where
    T: Receiver<Family: SendItem<Bytes, (), Report = (), Error = SendFailure>> + Unpin,
{
    match sender.sync_send_unpin(payload.into(), ()) {
        Ok(()) => Ok(()),
        Err(SendError::Receiver { source }) => Err(source),
        Err(other) => panic!("a sender does not wait: {other:?}"),
    }
}

/// Receives the payload of a datagram.
async fn receive<S: DatagramConnection>(
    receiver: &mut DatagramReceiver<S>,
) -> Result<Option<Bytes>, NoDatagramSemanticsError> {
    let received = receiver.receive_item_unpin().await?;
    Ok(received.map(|datagram| datagram.value))
}

/// The bytes of `payload`.
fn bytes(mut payload: impl Buf) -> Vec<u8> {
    payload.copy_to_bytes(payload.remaining()).to_vec()
}

/// The components of the datagrams of a request at a client and a server.
struct Components<T: ConnectionComposition>
where
    Shared<T>: DatagramConnection,
{
    client_receive: DatagramReceive<Shared<T>>,
    client_send: DatagramSend<Shared<T>>,
    server_receive: DatagramReceive<Shared<T>>,
    server_send: DatagramSend<Shared<T>>,
}

/// Each end receives what the other sends.
fn send_and_receive_both_ways<T>(client: &End<T>, server: &End<T>, components: Components<T>)
where
    T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>,
    Shared<T>: DatagramConnection,
{
    let Components {
        mut client_receive,
        mut client_send,
        mut server_receive,
        mut server_send,
    } = components;
    let mut server_receiver = server_receive.share_receiver();
    let mut client_receiver = client_receive.share_receiver();
    client_send
        .sync_send_unpin(Bytes::from_static(b"ping"), ())
        .unwrap();
    let received = complete(client, server, receive(&mut server_receiver)).unwrap();
    assert_eq!(received.unwrap(), b"ping"[..]);
    server_send
        .sync_send_unpin(Bytes::from_static(b"pong"), ())
        .unwrap();
    server_send.sync_send_unpin(Bytes::new(), ()).unwrap();
    let received = complete(client, server, receive(&mut client_receiver)).unwrap();
    assert_eq!(received.unwrap(), b"pong"[..]);
    let received = complete(client, server, receive(&mut client_receiver)).unwrap();
    assert_eq!(received.unwrap(), b""[..]);

    // The Quarter Stream ID of the stream 0 takes one byte.
    let DatagramFrameLimits { guaranteed, peer } =
        client.layer.datagram_frame_limits().unwrap().unwrap();
    assert_eq!(
        client_send.limits().ok().flatten(),
        Some(DatagramLimits {
            guaranteed: guaranteed - 1,
            peer: peer - 1,
        })
    );
}

/// An ordinary request carries datagrams when both applications say so
/// before its head is written or read.
#[test]
fn both_roles_send_and_receive() {
    let (client, server) = pair::<Plain>(
        hatate_connection::protocol::PartLocals(list![(), Config::default()]),
        hatate_connection::protocol::PartLocals(list![(), Config::default()]),
    );
    settle(&client, &server);
    let opened = complete(&client, &server, client.handle.open_request()).unwrap();
    let Removed {
        value: client_receive,
        rest: _client_reading,
    } = opened.receive.take::<hatate_connection_datagram::Part>();
    let Removed {
        value: client_send,
        rest,
    } = opened.send.take::<hatate_connection_datagram::Part>();
    client_send.disable_fallback().unwrap();
    let mut writer = rest.into_only();
    let head: hatate_connection::Headers = hatate_connection::Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: allow(Method::GET),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::ROOT),
        }),
        fields: FieldSection::new(),
    };
    complete(
        &client,
        &server,
        HeadersFrame(head).encode_into(&mut writer),
    )
    .unwrap();

    let accepted = complete(&client, &server, server.handle.accept_request()).unwrap();
    let Removed {
        value: server_receive,
        rest,
    } = accepted.receive.take::<hatate_connection_datagram::Part>();
    let Removed {
        value: server_send,
        rest: _server_writing,
    } = accepted.send.take::<hatate_connection_datagram::Part>();
    server_receive.disable_fallback().unwrap();
    let mut reader = rest.into_only();
    let head = complete(
        &client,
        &server,
        reader.next_frame::<hatate_connection::Headers>(),
    );
    assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
    let components = Components {
        client_receive,
        client_send,
        server_receive,
        server_send,
    };
    send_and_receive_both_ways(&client, &server, components);
}

#[test]
fn both_roles_send_and_receive_after_extended_connect() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server);
    let client_receive = streams
        .client_receive
        .take::<hatate_connection_datagram::Part>();
    let client_send = streams
        .client_send
        .take::<hatate_connection_datagram::Part>();
    let server_receive = streams
        .server_receive
        .take::<hatate_connection_datagram::Part>();
    let server_send = streams
        .server_send
        .take::<hatate_connection_datagram::Part>();
    let components = Components {
        client_receive: client_receive.value,
        client_send: client_send.value,
        server_receive: server_receive.value,
        server_send: server_send.value,
    };
    send_and_receive_both_ways(&client, &server, components);
}

#[test]
fn an_early_datagram_waits_for_acceptance_and_a_receiver() {
    let (client, server) = default_pair();
    settle(&client, &server);
    let (_client_receive, mut client_send) = open(&client, &server);
    // The datagram leaves before the request does.
    let mut sender = client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    send(&mut sender, Bytes::from_static(b"early")).unwrap();
    settle(&client, &server);
    write_head(&client, &server, &mut client_send, request()).unwrap();
    let (mut server_receive, _server_send) = accept(&client, &server);
    let mut receiver = server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let Poll::Ready(Ok(Some(received))) = poll(pin!(receive(&mut receiver))) else {
        panic!("the early datagram waits for the stream");
    };
    assert_eq!(bytes(received), b"early");
}

#[test]
fn a_full_stream_queue_drops_the_datagram_that_comes() {
    let two = Config {
        stream_queue: QueueBounds {
            datagrams: NonZeroUsize::new(2).unwrap(),
            bytes: 64 * 1024,
        },
        ..Config::default()
    };
    let (client, server) = configured_pair(Config::default(), two);
    let mut streams = request_streams(&client, &server);
    streams
        .server_receive
        .part::<hatate_connection_datagram::Part>()
        .move_to_stream_queue()
        .unwrap();
    let mut receiver = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    for payload in [&b"one"[..], b"two", b"three"] {
        send(&mut sender, Bytes::from_static(payload)).unwrap();
    }
    settle(&client, &server);
    for expected in [&b"one"[..], b"two"] {
        let Poll::Ready(Ok(Some(received))) = poll(pin!(receive(&mut receiver))) else {
            panic!("a datagram is queued");
        };
        assert_eq!(bytes(received), expected);
    }
    assert!(poll(pin!(receive(&mut receiver))).is_pending());
}

#[test]
fn a_receiver_gives_none_once_the_receiving_side_closed_and_its_queue_is_empty() {
    let (client, server) = default_pair();
    let Streams {
        client_receive: _client_receive,
        mut client_send,
        mut server_receive,
        server_send: _server_send,
    } = request_streams(&client, &server);
    let mut receiver = server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut clone = receiver.clone();
    send(
        &mut client_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"last"),
    )
    .unwrap();
    settle(&client, &server);
    finish(client_send);
    // The server reads the request to its end, which closes the receiving
    // side.
    let head = read_frame(&client, &server, &mut server_receive);
    assert!(matches!(head, Ok(Some(Frame::Headers))));
    let end = read_frame(&client, &server, &mut server_receive);
    assert!(matches!(end, Ok(None)));
    let Poll::Ready(Ok(Some(received))) = poll(pin!(receive(&mut clone))) else {
        panic!("the queue is still received");
    };
    assert_eq!(bytes(received), b"last");
    assert!(matches!(
        poll(pin!(receive(&mut receiver))),
        Poll::Ready(Ok(None))
    ));
    assert!(matches!(
        poll(pin!(receive(&mut clone))),
        Poll::Ready(Ok(None))
    ));
}

#[test]
fn clones_of_a_receiver_take_from_one_queue() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut first = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut second = first.clone();
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    send(&mut sender.clone(), Bytes::from_static(b"one")).unwrap();
    send(&mut sender, Bytes::from_static(b"two")).unwrap();
    settle(&client, &server);
    let Poll::Ready(Ok(Some(one))) = poll(pin!(receive(&mut second))) else {
        panic!("a datagram is queued");
    };
    let Poll::Ready(Ok(Some(two))) = poll(pin!(receive(&mut first))) else {
        panic!("a datagram is queued");
    };
    assert_eq!((bytes(one), bytes(two)), (b"one".to_vec(), b"two".to_vec()));
    assert!(poll(pin!(receive(&mut first))).is_pending());
}

#[test]
fn a_sender_whose_writer_finished_has_its_sending_side_closed() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    finish(streams.client_send);
    assert_eq!(
        send(&mut sender, Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
    assert_eq!(
        send(&mut sender.clone(), Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
}

#[test]
fn neither_end_sends_when_one_did_not_enable_datagrams() {
    let none = Config {
        h3_datagram: None,
        ..Config::default()
    };
    let (client, server) = configured_pair(Config::default(), none);
    let mut streams = request_streams(&client, &server);
    assert_eq!(
        send(
            &mut streams
                .client_send
                .part_mut::<hatate_connection_datagram::Part>()
                .share_sender(),
            Bytes::from_static(b"x")
        ),
        Err(SendHttpDatagramError::NotNegotiated)
    );
    assert_eq!(
        send(
            &mut streams
                .server_send
                .part_mut::<hatate_connection_datagram::Part>()
                .share_sender(),
            Bytes::from_static(b"x")
        ),
        Err(SendHttpDatagramError::NotNegotiated)
    );
}

#[test]
fn nothing_is_sent_before_the_peer_settings_arrive() {
    let (client, _server) = default_pair();
    let Poll::Ready(Ok(BidirectionalStream {
        receive: _reader,
        send: writer,
    })) = poll(pin!(client.handle.open_request()))
    else {
        panic!("the request stream is opened");
    };
    let mut client_send = writer;
    assert_eq!(
        send(
            &mut client_send
                .part_mut::<hatate_connection_datagram::Part>()
                .share_sender(),
            Bytes::from_static(b"x")
        ),
        Err(SendHttpDatagramError::SettingsPending)
    );
}

#[test]
fn a_datagram_the_layer_does_not_take_is_reported() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    client.layer.set_datagram_send_queue_full(true);
    assert_eq!(
        send(
            &mut streams
                .client_send
                .part_mut::<hatate_connection_datagram::Part>()
                .share_sender(),
            Bytes::from_static(b"x")
        ),
        Err(SendHttpDatagramError::Layer {
            source: SendDatagramError::QueueFull,
        })
    );
}

#[test]
fn once_the_connection_ended_nothing_is_sent_and_the_queue_is_received_to_none() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut receiver = streams
        .client_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    send(
        &mut streams
            .server_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"kept"),
    )
    .unwrap();
    settle(&client, &server);
    let Poll::Ready(Ok(Some(kept))) = poll(pin!(receive(&mut receiver))) else {
        panic!("the datagram is queued");
    };
    assert_eq!(bytes(kept), b"kept");
    let mut waiting = pin!(receive(&mut receiver));
    assert!(poll(waiting.as_mut()).is_pending());

    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    assert!(client.ended.get());
    assert!(matches!(poll(waiting.as_mut()), Poll::Ready(Ok(None))));
    assert!(matches!(
        send(&mut sender, Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::ConnectionEnded {
            source: ConnectionEndedError { .. },
        })
    ));
}

#[test]
fn a_datagram_of_a_request_waiting_to_be_accepted_waits_for_it() {
    let (client, server) = default_pair();
    settle(&client, &server);
    let (_first_receive, mut first) = open(&client, &server);
    let (_second_receive, mut second) = open(&client, &server);
    // The later stream reaches the queue of requests first, and is accepted
    // first.
    write_head(&client, &server, &mut second, request()).unwrap();
    settle(&client, &server);
    write_head(&client, &server, &mut first, request()).unwrap();
    settle(&client, &server);
    let (accepted, _accepted_send) = accept(&client, &server);
    assert_eq!(accepted.id(), second.id());
    send(
        &mut first
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"waiting"),
    )
    .unwrap();
    settle(&client, &server);
    let (mut accepted, _accepted_send) = accept(&client, &server);
    assert_eq!(accepted.id(), first.id());
    let mut receiver = accepted
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let Poll::Ready(Ok(Some(received))) = poll(pin!(receive(&mut receiver))) else {
        panic!("the datagram waited for the stream");
    };
    assert_eq!(bytes(received), b"waiting");
}

#[test]
fn a_waiting_receiver_and_its_clone_are_woken_when_a_datagram_comes() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut first = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut second = first.clone();
    let (first_woken, first_waker) = CountingWaker::new();
    let (second_woken, second_waker) = CountingWaker::new();
    let mut first_waiting = pin!(receive(&mut first));
    let mut second_waiting = pin!(receive(&mut second));
    assert!(poll_with(first_waiting.as_mut(), &first_waker).is_pending());
    assert!(poll_with(second_waiting.as_mut(), &second_waker).is_pending());
    send(
        &mut streams
            .client_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"one"),
    )
    .unwrap();
    settle(&client, &server);
    assert_eq!((first_woken.woken(), second_woken.woken()), (1, 1));
    let Poll::Ready(Ok(Some(received))) = poll_with(first_waiting.as_mut(), &first_waker) else {
        panic!("the datagram is queued");
    };
    assert_eq!(bytes(received), b"one");
    assert!(poll_with(second_waiting.as_mut(), &second_waker).is_pending());
}

#[test]
fn a_waiting_receiver_is_woken_when_the_receiving_side_closes() {
    let (client, server) = default_pair();
    let Streams {
        client_receive: _client_receive,
        client_send,
        mut server_receive,
        server_send: _server_send,
    } = request_streams(&client, &server);
    let mut receiver = server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let (woken, waker) = CountingWaker::new();
    let mut waiting = pin!(receive(&mut receiver));
    assert!(poll_with(waiting.as_mut(), &waker).is_pending());
    finish(client_send);
    read_to_end(&client, &server, &mut server_receive);
    assert_eq!(woken.woken(), 1);
    assert!(matches!(
        poll_with(waiting.as_mut(), &waker),
        Poll::Ready(Ok(None))
    ));
}

#[test]
fn a_waiting_receiver_is_woken_when_the_connection_ends() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut receiver = streams
        .client_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let (woken, waker) = CountingWaker::new();
    let mut waiting = pin!(receive(&mut receiver));
    assert!(poll_with(waiting.as_mut(), &waker).is_pending());
    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    assert!(client.ended.get());
    assert_eq!(woken.woken(), 1);
    assert!(matches!(
        poll_with(waiting.as_mut(), &waker),
        Poll::Ready(Ok(None))
    ));
}

#[test]
fn a_sender_whose_writer_was_reset_given_up_or_dropped_has_its_sending_side_closed() {
    let (client, server) = default_pair();
    type Release = fn(Send<Client>);
    let ways: [Release; 3] = [
        |writer| {
            writer
                .take::<hatate_connection::Http>()
                .value
                .reset(ErrorCode::H3_REQUEST_CANCELLED)
        },
        |writer| {
            let _given_up = writer.take::<hatate_connection::Http>().value.into_stream();
        },
        drop,
    ];
    for give_up in ways {
        let mut streams = request_streams(&client, &server);
        let mut sender = streams
            .client_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender();
        give_up(streams.client_send);
        assert_eq!(
            send(&mut sender, Bytes::from_static(b"late")),
            Err(SendHttpDatagramError::SendSideClosed)
        );
    }
}

#[test]
fn the_error_code_of_datagrams_is_known_with_their_part() {
    let (client, _server) = default_pair();
    let code = hatate_wire_datagram::H3_DATAGRAM_ERROR;
    assert!(!client.handle.means_no_error(code));
    assert!(client.handle.means_no_error(ErrorCode::H3_NO_ERROR));
}
