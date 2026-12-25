//! The components on connections between a client and a server that list this
//! part, over the memory layer.
use alloc::{rc::Rc, sync::Arc, task::Wake, vec};
use core::{
    cell::{Cell, RefCell},
    future::Future,
    num::NonZeroUsize,
    pin::{Pin, pin},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    Client, ConnectionConfig, ConnectionDriver, ConnectionHandle, Http, LayerChoices,
    PseudoHeaders, ReadRequestStreamError, RequestPseudoHeaders, RequestStreamReader,
    RequestStreamRole, RequestStreamWriter, Server, SharedConnection, SharedConnectionDriver,
    WriteRequestStreamError,
    error::StreamReadError,
    protocol::PartLocals,
    quic::{BidirectionalStream, DatagramLayer as _, QuicLayer as _, StreamId},
    test_support::{MemoryLayer, MemoryReadError, memory_layers},
};
use hatate_connection_extended_connect::{Headers, RequestStreamFrame};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_datagram::H3_DATAGRAM_ERROR;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
    protocol::Protocol,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_driver::nitori_hetero::{list::list, sum::Sum2};
use nitori_io::{Value, prelude::*};

use super::{
    control::{DatagramControlError, HttpDatagramControl, StopReceivingDatagrams as _},
    receive::{DatagramReceive, DatagramReceiver},
    send::{DatagramSend, SendHttpDatagramError},
};
use crate::{Config, NoDatagramSemanticsError, QueueBounds};

mod answering;
mod composed;
mod ended;
mod letting_go;
mod numbered;
mod owner;
mod receiving;
mod sending;
mod takeover;

use numbered::Numbering;

/// HTTP/3 with extended CONNECT, HTTP Datagrams, and a protocol that uses
/// datagrams.
struct Mine;
hatate_connection::composition!(
    impl for Mine: LayerChoices<Numbering>,
    [Http, hatate_connection_extended_connect::Part, super::Part, owner::Owner]
);

/// A connection that counts how often it is borrowed.
#[derive(Clone)]
struct Counted {
    driver: Rc<RefCell<ConnectionDriver<Mine>>>,
    borrows: Rc<Cell<usize>>,
}

impl SharedConnection for Counted {
    type Choices = LayerChoices<Numbering>;
    type Composition = Mine;

    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<Mine>) -> R) -> R {
        self.borrows.set(self.borrows.get() + 1);
        op(&mut self.driver.borrow_mut())
    }
}

/// One end of a connection.
struct End {
    shared: Counted,
    handle: ConnectionHandle<Counted>,
    layer: MemoryLayer,
    /// `None` once it completed or was dropped.
    driver: RefCell<Option<SharedConnectionDriver<Counted>>>,
}

impl End {
    fn new(layer: MemoryLayer, role: Role, config: Config) -> Self {
        let locals: PartLocals<Mine> = list![(), Default::default(), config, ()];
        let shared = Counted {
            driver: Rc::new(RefCell::new(ConnectionDriver::with_settings(
                Numbering::new(layer.clone()),
                role,
                ConnectionConfig::default(),
                locals,
            ))),
            borrows: Rc::default(),
        };
        Self {
            handle: ConnectionHandle::new(shared.clone()),
            driver: RefCell::new(Some(SharedConnectionDriver::new(shared.clone()))),
            shared,
            layer,
        }
    }

    fn poll_driver(&self) {
        let mut driver = self.driver.borrow_mut();
        if driver
            .as_mut()
            .is_some_and(|driver| poll(Pin::new(driver)).is_ready())
        {
            *driver = None;
        }
    }

    /// How often `op` borrows the connection.
    fn borrows(&self, op: impl FnOnce()) -> usize {
        let before = self.shared.borrows.get();
        op();
        self.shared.borrows.get() - before
    }

    /// The components of the request stream `stream`, as its ends have them.
    fn ends<R: RequestStreamRole>(
        &self,
        stream: BidirectionalStream<
            RequestStreamReader<Counted, R>,
            RequestStreamWriter<Counted, R>,
        >,
    ) -> Ends<R> {
        let BidirectionalStream { receive, send } = stream;
        let id = receive.id();
        Ends {
            id,
            reader: receive,
            writer: send,
            receive: DatagramReceive::new(self.handle.clone(), id),
            send: DatagramSend::new(self.handle.clone(), id),
        }
    }
}

/// What an endpoint has of a request.
struct Ends<R: RequestStreamRole> {
    id: StreamId,
    reader: RequestStreamReader<Counted, R>,
    writer: RequestStreamWriter<Counted, R>,
    receive: DatagramReceive<Counted>,
    send: DatagramSend<Counted>,
}

/// A client and a server.
struct Pair {
    client: End,
    server: End,
}

impl Pair {
    fn new() -> Self {
        Self::with(Config::default(), Config::default())
    }

    fn with(client: Config, server: Config) -> Self {
        let (client_layer, server_layer) = memory_layers();
        let pair = Self {
            client: End::new(client_layer, Role::Client, client),
            server: End::new(server_layer, Role::Server, server),
        };
        pair.settle();
        pair
    }

    /// Both list the protocol "listed".
    fn listing() -> Self {
        let config = Config {
            datagram_protocols: vec![Protocol::from_static("listed").unwrap()],
            ..Config::default()
        };
        Self::with(config.clone(), config)
    }

    /// Polls both drivers a few times.
    fn settle(&self) {
        for _ in 0..20 {
            self.client.poll_driver();
            self.server.poll_driver();
        }
    }

    /// Polls `future` with both drivers until it completes.
    fn complete<F: Future>(&self, future: F) -> F::Output {
        let mut future = pin!(future);
        for _ in 0..50 {
            if let Poll::Ready(output) = poll(future.as_mut()) {
                return output;
            }
            self.client.poll_driver();
            self.server.poll_driver();
        }
        panic!("the operation did not complete");
    }

    fn open(&self) -> Ends<Client> {
        let stream = self.complete(self.client.handle.open_request()).unwrap();
        self.client.ends(stream)
    }

    fn accept(&self) -> Ends<Server> {
        let stream = self.complete(self.server.handle.accept_request()).unwrap();
        self.server.ends(stream)
    }

    /// The client sends a request with `head`, and the server accepts it and
    /// has not read the head.
    fn request(&self, head: Headers) -> (Ends<Client>, Ends<Server>) {
        let mut client = self.open();
        self.write(&mut client, head).unwrap();
        (client, self.accept())
    }

    fn write<R: RequestStreamRole>(
        &self,
        ends: &mut Ends<R>,
        headers: Headers,
    ) -> Result<(), WriteFailure> {
        match self.complete(ends.writer.write_headers(headers)) {
            Ok(()) => Ok(()),
            Err(WriteRequestStreamError::DatagramWithoutSemantics) => {
                Err(WriteFailure::DatagramWithoutSemantics)
            }
            Err(other) => panic!("the frame could not be written: {other:?}"),
        }
    }

    /// Reads a frame, which is HEADERS.
    fn read_head<R: RequestStreamRole>(&self, ends: &mut Ends<R>) {
        let frame = self
            .complete(ends.reader.next_frame::<RequestStreamFrame<_>>())
            .unwrap();
        assert!(matches!(frame, Some(RequestStreamFrame::Headers(_))));
    }

    /// The peer of the server sends `payload` for the stream with the Quarter
    /// Stream ID `quarter`, whether or not it may.
    fn datagram_to_server(&self, quarter: u8, payload: &[u8]) {
        self.client
            .layer
            .send_datagram(datagram(quarter, payload))
            .unwrap();
        self.settle();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteFailure {
    DatagramWithoutSemantics,
}

fn poll<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    poll_with(future, Waker::noop())
}

fn poll_with<F: Future + ?Sized>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

/// A task that counts how often it was woken.
#[derive(Default)]
struct Task(AtomicUsize);

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Task {
    fn woken(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

fn task() -> (Arc<Task>, Waker) {
    let task = Arc::new(Task::default());
    (task.clone(), task.into())
}

/// A datagram for the stream with the Quarter Stream ID `quarter`, below 64.
fn datagram(quarter: u8, payload: &[u8]) -> Bytes {
    let mut bytes = vec![quarter];
    bytes.extend_from_slice(payload);
    Bytes::from(bytes)
}

fn item(payload: &'static [u8]) -> Bytes {
    Bytes::from_static(payload)
}

type Received = Poll<Result<Option<Value<Bytes, u64>>, NoDatagramSemanticsError>>;

/// Polls a component or a copy once for a datagram.
macro_rules! receive_once {
    ($receiver:expr) => {
        receive_once!($receiver, core::task::Waker::noop())
    };
    ($receiver:expr, $waker:expr) => {{
        let received: Received = poll_with(pin!($receiver.receive_item_unpin()), $waker);
        received
    }};
}
use receive_once;

/// The payload of a datagram that is there.
fn payload(received: Received) -> Bytes {
    match received {
        Poll::Ready(Ok(Some(datagram))) => datagram.value,
        other => panic!("expected a datagram, got {other:?}"),
    }
}

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

fn authority() -> WithIndexing<Authority> {
    allow(Authority::new(b"example.com").unwrap())
}

fn headers(pseudo: Sum2<RequestPseudoHeaders, ExtendedConnect>) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(pseudo),
        fields: FieldSection::new(),
    }
}

/// `GET https://example.com/`.
fn get() -> Headers {
    headers(Sum2::V0(RequestPseudoHeaders::Standard {
        method: allow(Method::GET),
        scheme: allow(Scheme::HTTPS),
        authority: Some(authority()),
        path: allow(PathAndQuery::ROOT),
    }))
}

/// `CONNECT example.com:443`.
fn connect() -> Headers {
    headers(Sum2::V0(RequestPseudoHeaders::Connect {
        method_indexing: FieldIndexing::Allow,
        authority: allow(Authority::new(b"example.com:443").unwrap()),
    }))
}

/// An extended CONNECT for `protocol`. The configuration of
/// [`Pair::listing`] lists "listed", and [`owner::Owner`] implements "owned".
fn extended(protocol: &'static str) -> Headers {
    headers(Sum2::V1(ExtendedConnect {
        method_indexing: FieldIndexing::Allow,
        protocol: allow(Protocol::from_static(protocol).unwrap()),
        scheme: allow(Scheme::HTTPS),
        authority: Some(authority()),
        path: allow(PathAndQuery::ROOT),
    }))
}

fn response(status: u16) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(allow(StatusCode::new(status).unwrap())),
        fields: FieldSection::new(),
    }
}
