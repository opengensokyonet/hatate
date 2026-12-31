//! The components on connections between a client and a server that list this
//! part, over the memory layer.
use alloc::{boxed::Box, rc::Rc, sync::Arc, task::Wake, vec};
use core::{
    cell::{Cell, RefCell},
    future::Future,
    pin::{Pin, pin},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    Client, ConnectionConfig, ConnectionCore, ConnectionDriver, ConnectionHandle, HeadersFrame,
    Http, HttpReceive, HttpSend, LayerChoices, PseudoHeaders, ReadRequestStreamError, ReceiveEnd,
    Removed, RequestPseudoHeaders, RequestStreamFrame, RequestStreamRole, SendEnd, Server,
    WriteRequestStreamError,
    error::StreamReadError,
    protocol::PartLocals,
    quic::{BidirectionalStream, DatagramLayer as _, QuicLayer as _, StreamId},
    test_support::{MemoryLayer, MemoryReadError, memory_layers},
};
use hatate_connection_extended_connect::{Headers, Settings};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_datagram::H3_DATAGRAM_ERROR;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
    status::StatusCode,
    token::Token,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_codec::EncodeInto as _;
use nitori_driver::nitori_hetero::sum::Sum2;
use nitori_io::{Value, prelude::*};
use sakuya_var_int::VarInt;

use crate::{
    Config, DatagramControlError, DatagramReceive, DatagramReceiver, DatagramSend,
    HttpDatagramControl, NoDatagramSemanticsError, QueueBounds, SendHttpDatagramError,
    StopReceivingDatagrams as _,
};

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
    [Http, hatate_connection_extended_connect::Part, crate::Part, owner::Owner]
);

/// A connection that counts how often it is borrowed.
#[derive(Clone)]
struct Counted {
    driver: Rc<RefCell<ConnectionCore<Mine>>>,
    borrows: Rc<Cell<usize>>,
    /// What happens before a later borrow, as on another thread, and how many
    /// borrows come before that one.
    meanwhile: Rc<RefCell<Option<Meanwhile>>>,
}

type Meanwhile = (usize, Box<dyn FnOnce()>);

impl nitori_sync::MutState for Counted {
    type State = ConnectionCore<Mine>;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl nitori_sync::SharedState for Counted {
    fn with<R>(&self, op: impl FnOnce(&mut ConnectionCore<Mine>) -> R) -> R {
        self.borrows.set(self.borrows.get() + 1);
        let due = self.meanwhile.borrow_mut().take_if(|(left, _)| {
            let due = *left == 0;
            *left = left.saturating_sub(1);
            due
        });
        if let Some((_, happens)) = due {
            happens();
        }
        op(&mut self.driver.borrow_mut())
    }
}

/// One end of a connection.
struct End {
    shared: Counted,
    handle: ConnectionHandle<Counted>,
    layer: MemoryLayer,
    /// `None` once it completed or was dropped.
    driver: RefCell<Option<ConnectionDriver<Counted>>>,
}

impl End {
    fn new(layer: MemoryLayer, role: Role, extended: Settings, config: Config) -> Self {
        let mut locals: PartLocals<Mine> = ConnectionCore::<Mine>::default_locals();
        *locals.part_mut::<hatate_connection_extended_connect::Part, _>() = extended;
        *locals.part_mut::<crate::Part, _>() = config;
        let shared = Counted {
            driver: Rc::new(RefCell::new(
                ConnectionCore::with_settings(
                    Numbering::new(layer.clone()),
                    role,
                    ConnectionConfig::default(),
                    locals,
                )
                .unwrap(),
            )),
            borrows: Rc::default(),
            meanwhile: Rc::default(),
        };
        Self {
            driver: RefCell::new(Some(ConnectionDriver::new(shared.clone()).unwrap())),
            handle: ConnectionHandle::new(shared.clone()).unwrap(),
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

    /// The ends of the request stream `stream`, with the components of its
    /// datagrams taken out of them.
    fn ends<R: RequestStreamRole>(&self, stream: Stream<R>) -> Ends<R> {
        let BidirectionalStream { receive, send } = stream;
        let Removed {
            value: receive,
            rest: reading,
        } = receive.take::<crate::Part>();
        let Removed {
            value: send,
            rest: writing,
        } = send.take::<crate::Part>();
        Ends {
            id: receive.stream(),
            reader: reading.into_only(),
            writer: writing.into_only(),
            receive,
            send,
        }
    }
}

/// A request stream as the connection gives it.
type Stream<R> = BidirectionalStream<ReceiveEnd<Counted, R>, SendEnd<Counted, R>>;

/// What reads the frames of a request once its datagrams were taken out.
type Reader<R> = HttpReceive<Counted, R>;
type Writer<R> = HttpSend<Counted, R>;
/// What an endpoint has of a request.
struct Ends<R: RequestStreamRole> {
    id: StreamId,
    reader: Reader<R>,
    writer: Writer<R>,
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
        Self::with(Config::enabled(), Config::enabled())
    }

    fn with(client: Config, server: Config) -> Self {
        Self::with_settings(client, server, Settings::enabled())
    }

    /// The server does not send SETTINGS_ENABLE_CONNECT_PROTOCOL.
    fn without_extended_connect() -> Self {
        let none = Settings {
            enable_connect_protocol: None,
        };
        Self::with_settings(Config::enabled(), Config::enabled(), none)
    }

    fn with_settings(client: Config, server: Config, extended: Settings) -> Self {
        let (client_layer, server_layer) = memory_layers();
        let pair = Self {
            client: End::new(client_layer, Role::Client, Settings::default(), client),
            server: End::new(server_layer, Role::Server, extended, server),
        };
        pair.settle();
        pair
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

    fn open_stream(&self) -> Stream<Client> {
        self.complete(self.client.handle.open_request()).unwrap()
    }

    fn open(&self) -> Ends<Client> {
        self.client.ends(self.open_stream())
    }

    fn accept_stream(&self) -> Stream<Server> {
        self.complete(self.server.handle.accept_request()).unwrap()
    }

    fn accept(&self) -> Ends<Server> {
        self.server.ends(self.accept_stream())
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
        match self.complete(HeadersFrame(headers).encode_into(&mut ends.writer)) {
            Ok(()) => Ok(()),
            Err(WriteRequestStreamError::RequestAborted {
                source:
                    hatate_connection::RequestAbortedError {
                        reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics,
                    },
            }) => Err(WriteFailure::DatagramWithoutSemantics),
            Err(other) => panic!("the frame could not be written: {other:?}"),
        }
    }

    /// Reads a frame, which is HEADERS. Gives the status, if it is a response.
    fn read_head<R: RequestStreamRole>(&self, ends: &mut Ends<R>) -> Option<u16> {
        let frame = self.complete(ends.reader.next_frame::<Headers>()).unwrap();
        let Some(RequestStreamFrame::Headers(head)) = frame else {
            panic!("a head comes");
        };
        let Ok(head) = head;
        match head.pseudo {
            PseudoHeaders::Response(status) => Some(status.value.get()),
            _ => None,
        }
    }

    /// How many datagrams of the first request wait at the server.
    fn waiting_at_server(&self) -> usize {
        crate::connection::with_store(&self.server.handle, |store, _| {
            let queued = store.queued(StreamId::new(VarInt::from_u32(0)));
            queued.unwrap().0 + store.unclaimed().0.len()
        })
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

    /// The same for the client.
    fn datagram_to_client(&self, quarter: u8, payload: &[u8]) {
        self.server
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

/// An extended CONNECT.
fn extended() -> Headers {
    headers(Sum2::V1(ExtendedConnect {
        method_indexing: FieldIndexing::Allow,
        protocol: allow(Token::from_static("example").unwrap()),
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

#[test]
fn configuring_one_part_keeps_other_parts_at_their_defaults() {
    use hatate_connection_extended_connect::Part as Extended;
    let mut locals = ConnectionCore::<Mine>::default_locals();
    let datagrams = locals.part_mut::<crate::Part, _>();
    assert_eq!(*datagrams, Config::default());
    *datagrams = Config::enabled();
    assert_eq!(*locals.part_mut::<Extended, _>(), Settings::default());
    *locals.part_mut::<Extended, _>() = Settings::enabled();
    assert_eq!(*locals.part_mut::<crate::Part, _>(), Config::enabled());
    assert_eq!(
        locals.part_mut::<crate::Part, _>().stream_queue,
        Config::default().stream_queue
    );
}
