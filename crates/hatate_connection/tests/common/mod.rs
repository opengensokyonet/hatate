//! Helpers for the tests: driving connections by hand and writing what a
//! peer sends.
#![allow(dead_code, reason = "each test file uses some of the helpers")]
pub mod qpack;
pub mod spy;
use nitori_codec::EncodeInto as _;
use std::{
    cell::RefCell,
    future::Future,
    num::NonZeroUsize,
    ops::Deref,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::{Buf, Bytes};
use hatate_connection::{
    Client, ConnectionDriver, ConnectionHandle, Data, Headers, LayerChoices,
    ReadRequestStreamError, ReceiveEnd, ReceivedHeaders, RequestHead, RequestStreamFrame,
    RequestStreamReader, RequestStreamRole, RequestStreamWriter, ResponseHead, SendEnd, Server,
    SharedConnectionDriver,
    error::ConnectionEnd,
    quic::BidirectionalStream,
    test_support::{MemoryLayer, MemoryReadError, MemorySendStream, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::{
    field::{FieldIndexing, WithIndexing},
    head::{ConnectRequests, IndexedHttpRequestControl, StandardRequests},
};
use nitori_io::ReadChunkExt as _;

/// The failure of a read of a request stream on the in-memory layer.
pub type ReadError = ReadRequestStreamError<MemoryReadError>;

/// Polls a future once with a waker that does nothing: the connections
/// are woken by the streams they wait on, and the tests poll again.
pub fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// The driver of a connection, shared by the future that drives it and the
/// handle on it.
pub type Shared = Rc<RefCell<ConnectionDriver<LayerChoices<MemoryLayer>>>>;

/// A connection on one thread: the future that drives it, and a handle on
/// it, which the connection derefs to.
pub struct Connection {
    handle: ConnectionHandle<Shared>,
    driver: SharedConnectionDriver<Shared>,
    end: Option<ConnectionEnd>,
}

impl Connection {
    pub fn new(layer: MemoryLayer, role: Role) -> Self {
        let shared = Rc::new(RefCell::new(ConnectionDriver::new(layer, role)));
        Self {
            handle: ConnectionHandle::new(shared.clone()),
            driver: SharedConnectionDriver::new(shared),
            end: None,
        }
    }

    /// Another handle on the connection.
    pub fn handle(&self) -> ConnectionHandle<Shared> {
        self.handle.clone()
    }
}

/// Completes with how the connection ended, as often as it is polled after
/// that.
impl Future for Connection {
    type Output = ConnectionEnd;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ConnectionEnd> {
        if let Some(end) = &self.end {
            return Poll::Ready(end.clone());
        }
        let polled = Pin::new(&mut self.driver).poll(cx);
        if let Poll::Ready(end) = &polled {
            self.end = Some(end.clone());
        }
        polled
    }
}

/// A task of a test, which waits for the connections.
pub type Task<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

/// Polls the connections and the tasks in turn, until all the tasks are done:
/// they are woken by nothing but this loop. A connection that ended is not
/// polled again.
///
/// # Panics
///
/// When the tasks are not done after many rounds: they wait for what does
/// not come.
pub fn run(connections: &mut [&mut Connection], mut tasks: Vec<Task<'_>>) {
    for _ in 0..300 {
        for connection in connections.iter_mut() {
            let _ = poll_once(*connection);
        }
        tasks.retain_mut(|task| poll_once(task).is_pending());
        if tasks.is_empty() {
            return;
        }
    }
    panic!("{} tasks are stuck", tasks.len());
}

impl Deref for Connection {
    type Target = ConnectionHandle<Shared>;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

/// Polls the connections in turn until nothing changes any more, and says
/// how each of them ended, if it did.
pub fn settle(drivers: &mut [&mut Connection]) -> Vec<Option<ConnectionEnd>> {
    let mut ended = vec![None; drivers.len()];
    for _ in 0..30 {
        for (driver, ended) in drivers.iter_mut().zip(&mut ended) {
            if ended.is_none()
                && let Poll::Ready(end) = poll_once(*driver)
            {
                *ended = Some(end);
            }
        }
    }
    ended
}

/// A connection of an endpoint in `role`, whose peer is played by the
/// test through the other layer, and a handle on its own layer.
pub struct Played {
    pub driver: Connection,
    /// How the connection ended, once it did.
    pub end: Option<ConnectionEnd>,
    /// The layer of the connection, to see how the connection closed.
    pub observer: MemoryLayer,
    /// The layer of the peer.
    pub peer: MemoryLayer,
}

pub fn played(role: Role) -> Played {
    let (client, server) = memory_layers();
    let (own, peer) = match role {
        Role::Client => (client, server),
        Role::Server => (server, client),
    };
    Played {
        driver: Connection::new(own.clone(), role),
        end: None,
        observer: own,
        peer,
    }
}

impl Played {
    /// Polls the connection until nothing changes any more: whether it
    /// ended. A connection that ended is not polled again.
    pub fn settle(&mut self) -> bool {
        if self.end.is_none() {
            self.end = settle(&mut [&mut self.driver]).remove(0);
        }
        self.end.is_some()
    }

    /// The code the connection closed its layer with, if it did.
    pub fn closed_with(&self) -> Option<ErrorCode> {
        self.observer.closed().map(|(by_this_end, code)| {
            assert!(by_this_end, "the connection closed it, not the peer");
            code
        })
    }

    /// Opens a stream as the peer, with `bytes` written to it.
    pub fn peer_stream(&self, bytes: &[u8]) -> MemorySendStream {
        let stream = self.peer.open_unidirectional();
        stream.write(bytes);
        stream
    }
}

/// The start of a control stream of the peer: its type and an empty
/// SETTINGS frame.
pub const CONTROL_WITH_SETTINGS: [u8; 3] = [0x00, 0x04, 0x00];

/// A typed field with permission to use the dynamic table.
pub fn marked<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// A field section of the fields given, in order.
pub fn fields(list: &[(&'static str, &'static str)]) -> iku_semantics::field::FieldSection {
    use iku_semantics::field::{FieldLine, FieldName, FieldSection, FieldValue};
    let mut section = FieldSection::new();
    for &(name, value) in list {
        section.append(FieldLine::with_default_indexing(
            FieldName::from_static(name).unwrap(),
            FieldValue::from_static(value).unwrap(),
        ));
    }
    section
}

/// The head of a request for `https://example.com{path}` with `method`.
pub fn request(
    method: iku_semantics::method::Method,
    path: &'static str,
    list: &[(&'static str, &'static str)],
) -> RequestHead {
    use iku_semantics::target::TargetUri;
    use iku_uri::{Authority, PathAndQuery, Scheme};
    let target = TargetUri::new(
        Scheme::from_static("https").unwrap(),
        Some(Authority::new(b"example.com").unwrap()),
        PathAndQuery::from_static(path).unwrap(),
    )
    .unwrap();
    RequestHead {
        control: IndexedHttpRequestControl::standard(method, target).unwrap(),
        fields: fields(list),
    }
}

/// The head of a CONNECT request for `example.com:443`.
pub fn connect_head() -> RequestHead {
    let authority = iku_uri::Authority::new(b"example.com:443").unwrap();
    RequestHead {
        control: IndexedHttpRequestControl::connect(authority).unwrap(),
        fields: Default::default(),
    }
}

/// The head of a response with `status`.
pub fn response(status: u16, list: &[(&'static str, &'static str)]) -> ResponseHead {
    ResponseHead {
        control: marked(iku_semantics::status::StatusCode::new(status).unwrap()),
        fields: fields(list),
    }
}

/// A future that is pending once, which lets the other tasks and the
/// connections run: the loop of `run` polls it again.
pub async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|_| {
        if std::mem::replace(&mut yielded, true) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// The handle on a connection that `Connection` makes.
pub type Handle = ConnectionHandle<Shared>;
/// The ends of a request stream on such a connection.
pub type Reader<R> = RequestStreamReader<ReceiveEnd<Shared, R>>;
pub type Writer<R> = RequestStreamWriter<SendEnd<Shared, R>>;

/// A client and a server on a pair of layers, with their connections.
pub struct Pair {
    pub client: Connection,
    pub server: Connection,
    pub client_layer: MemoryLayer,
}

pub fn pair() -> Pair {
    let (client_layer, server_layer) = memory_layers();
    Pair {
        client: Connection::new(client_layer.clone(), Role::Client),
        server: Connection::new(server_layer, Role::Server),
        client_layer,
    }
}

impl Pair {
    pub fn run(&mut self, tasks: Vec<Task<'_>>) {
        run(&mut [&mut self.client, &mut self.server], tasks);
    }

    pub fn settle(&mut self) {
        settle(&mut [&mut self.client, &mut self.server]);
    }
}

/// Opens a request stream as the client `handle` does.
///
/// # Panics
///
/// When the stream cannot be opened.
pub async fn open(handle: &Handle) -> (Reader<Client>, Writer<Client>) {
    let BidirectionalStream { receive, send } = handle.open_request().await.unwrap();
    (receive, send)
}

/// Accepts a request stream as the server `handle` does.
///
/// # Panics
///
/// When the connection cannot give one.
pub async fn accept(handle: &Handle) -> (Reader<Server>, Writer<Server>) {
    let BidirectionalStream { receive, send } = handle.accept_request().await.unwrap();
    (receive, send)
}

/// A frame as a reader gave it, with the payload of a DATA frame read.
#[derive(Debug, PartialEq)]
#[expect(
    clippy::large_enum_variant,
    reason = "the test compares complete frames without boxing the headers"
)]
pub enum Seen {
    Headers(Headers),
    Data(Vec<u8>),
    End,
}

/// Reads the next frame, a DATA frame to its end.
pub async fn read_frame<R: RequestStreamRole>(reader: &mut Reader<R>) -> Result<Seen, ReadError> {
    match reader.next_frame::<Headers>().await? {
        Some(RequestStreamFrame::Headers(ReceivedHeaders {
            headers: Ok(headers),
            ..
        })) => Ok(Seen::Headers(headers)),
        Some(RequestStreamFrame::Data(mut payload)) => {
            let mut data = Vec::new();
            while let Some(segment) = payload
                .read_chunk(NonZeroUsize::new(64).unwrap())
                .await
                .expect("the payload is read")
            {
                let mut chunk = segment.chunk;
                data.extend(chunk.copy_to_bytes(chunk.remaining()));
            }
            Ok(Seen::Data(data))
        }
        Some(other) => panic!("a frame this test does not know: {other:?}"),
        None => Ok(Seen::End),
    }
}

/// Reads the frames to the end of the stream, or to the first error, which
/// is given with what was read before it.
pub async fn read_all<R: RequestStreamRole>(
    reader: &mut Reader<R>,
) -> (Vec<Seen>, Result<(), ReadError>) {
    let mut seen = Vec::new();
    loop {
        match read_frame(reader).await {
            Ok(Seen::End) => return (seen, Ok(())),
            Ok(frame) => seen.push(frame),
            Err(error) => return (seen, Err(error)),
        }
    }
}

/// Reads the next frame, which is a HEADERS frame.
///
/// # Panics
///
/// When it is not.
pub async fn read_head<R: RequestStreamRole>(reader: &mut Reader<R>) -> Headers {
    match read_frame(reader).await {
        Ok(Seen::Headers(headers)) => headers,
        other => panic!("expected a HEADERS frame, got {other:?}"),
    }
}

/// The octets of the DATA frames among `seen`, in order.
pub fn content(seen: &[Seen]) -> Vec<u8> {
    seen.iter()
        .filter_map(|frame| match frame {
            Seen::Data(data) => Some(data.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

/// The lengths of the DATA frames among `seen`, in order.
pub fn data_lengths(seen: &[Seen]) -> Vec<usize> {
    seen.iter()
        .filter_map(|frame| match frame {
            Seen::Data(data) => Some(data.len()),
            _ => None,
        })
        .collect()
}

/// Writes a DATA frame of `bytes`.
///
/// # Panics
///
/// When it cannot be written.
pub async fn write_data<R: RequestStreamRole>(writer: &mut Writer<R>, bytes: &'static [u8]) {
    Data(nitori_call::DirectAccess(Bytes::from_static(bytes)))
        .encode_into(&mut *writer)
        .await
        .unwrap();
}

/// The headers that write a request for `https://example.com{path}`.
pub fn request_headers(
    method: iku_semantics::method::Method,
    path: &'static str,
    list: &[(&'static str, &'static str)],
) -> Headers {
    Headers::from(&request(method, path, list))
}

/// The headers that write a response with `status`.
pub fn response_headers(status: u16, list: &[(&'static str, &'static str)]) -> Headers {
    Headers::from(&response(status, list))
}

/// The trailers with the fields `list`.
pub fn trailers(list: &[(&'static str, &'static str)]) -> Headers {
    Headers {
        pseudo: hatate_connection::PseudoHeaders::Trailers,
        fields: fields(list),
    }
}

/// The head of a request that the headers of a reader make.
///
/// # Panics
///
/// When they are not those of a request.
pub fn request_of(headers: Headers) -> RequestHead {
    RequestHead::try_from(headers).unwrap()
}

/// The status of the response that the headers of a reader make.
///
/// # Panics
///
/// When they are not those of a response.
pub fn status_of(headers: Headers) -> u16 {
    ResponseHead::try_from(headers).unwrap().status().get()
}

/// The first value of the field `name`.
pub fn field(fields: &iku_semantics::field::FieldSection, name: &'static str) -> Option<Vec<u8>> {
    let name = iku_semantics::field::FieldName::from_static(name).unwrap();
    fields
        .get_all(&name)
        .next()
        .map(|value| value.as_bytes().to_vec())
}

/// A waker that counts how often it is woken.
pub struct Counting(AtomicUsize);

impl Wake for Counting {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub fn counting() -> (Arc<Counting>, Waker) {
    let counter = Arc::new(Counting(AtomicUsize::new(0)));
    (counter.clone(), Waker::from(counter))
}

pub fn woken(counter: &Counting) -> usize {
    counter.0.load(Ordering::SeqCst)
}
