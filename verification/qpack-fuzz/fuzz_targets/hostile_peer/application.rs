//! The application of the endpoint: it serves every kind of request, or sends
//! them, and also holds, drops and aborts what it was given, as its script
//! says.
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::{pending, poll_fn},
    num::NonZeroUsize,
    pin::Pin,
    rc::Rc,
    task::{Poll, Waker},
};

use bytes::{Buf, Bytes};
use hatate_connection::{
    Client, ConnectionChoices, ConnectionHandle, Data, HeadersFrame, Http, PseudoHeaders,
    ReceiveEnd, RequestPseudoHeaders, RequestStreamFrame, RequestStreamRole, SendEnd, Server,
    quic::BidirectionalStream, test_support::MemoryLayer,
};
use hatate_connection_datagram::HttpDatagramControl as _;
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    Handshake, Receive, ResponseHeaders, RunningSession, Send, Session, SessionEvent,
    SessionReader, SessionWriter, SharedSession,
};
use hatate_wire::error_code::ErrorCode;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldLine, FieldName, FieldSection, FieldValue, WithIndexing},
    method::Method,
    status::StatusCode,
    token::Token,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use iku_web_transport::{ApplicationErrorMessage, CloseSession};
use nitori_codec::EncodeInto as _;
use nitori_hetero::sum::Sum2;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _, prelude::*};
use sakuya_var_int::VarInt;

use crate::hostile::{Shared, Spawner, dropped};

/// Without reserved settings, which differ from connection to connection of the
/// process, so that an input always does the same.
pub struct Choices;

impl ConnectionChoices for Choices {
    type Layer = MemoryLayer;
    type ReservedValuePolicy = ();
}

pub struct Selected;
hatate_connection::composition!(
    impl for Selected: Choices,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        hatate_connection_web_transport::Part,
    ]
);

pub type Connection = Shared<Selected>;

type Reader<R> = ReceiveEnd<Connection, R>;
type Request<R> = BidirectionalStream<Reader<R>, SendEnd<Connection, R>>;

/// The code with which the application gives a stream up.
pub const GIVEN_UP: ErrorCode = ErrorCode::new(VarInt::from_u32(0x5a5a));

/// The most octets the application takes at once.
const CHUNK: NonZeroUsize = NonZeroUsize::new(500).unwrap();

pub enum Writer {
    Server(
        SessionWriter<
            Connection,
            Server,
            hatate_connection_web_transport::LocalSession<Connection, Server>,
        >,
    ),
    Client(
        SessionWriter<
            Connection,
            Client,
            hatate_connection_web_transport::LocalSession<Connection, Client>,
        >,
    ),
}

/// What the application and the target share.
#[derive(Default)]
pub struct Common {
    pub spawner: Spawner,
    pub script: RefCell<VecDeque<u8>>,
    /// How many tasks hold what they have, for ever.
    pub holding: Cell<usize>,
    /// How many requests were exchanged to their end.
    pub exchanged: Cell<usize>,
    pub writer: RefCell<Option<Writer>>,
    /// The session that was declared last.
    pub session: RefCell<Option<SharedSession<Connection>>>,
    /// Whether requests and streams wait, as nobody accepts them.
    pub paused: Cell<bool>,
    pub accepting: RefCell<Vec<Waker>>,
}

impl Common {
    fn script(&self) -> u8 {
        self.script.borrow_mut().pop_front().unwrap_or(0)
    }

    /// Stops accepting, after one more of each kind, or goes on.
    pub fn pause(&self, paused: bool) {
        self.paused.set(paused);
        if !paused {
            self.accepting.take().into_iter().for_each(Waker::wake);
        }
    }

    async fn unpaused(&self) {
        poll_fn(|cx| {
            if self.paused.get() {
                self.accepting.borrow_mut().push(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(())
        })
        .await;
    }

    /// Lets go of what the target can ask for.
    pub fn clear(&self) {
        self.script.borrow_mut().clear();
        *self.writer.borrow_mut() = None;
        *self.session.borrow_mut() = None;
    }
}

struct Holding<'a>(&'a Cell<usize>);

impl Drop for Holding<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// Keeps `held`, and does nothing with it.
async fn hold<T>(held: T, common: &Common) {
    common.holding.set(common.holding.get() + 1);
    let _holding = Holding(&common.holding);
    let _held = held;
    pending::<()>().await;
}

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// Fields that the encoder inserts into its table, a few of them often.
fn fields(choice: u8) -> FieldSection {
    let value = |text: String| FieldValue::new(Bytes::from(text)).unwrap();
    [("server", choice & 7), ("vary", choice >> 3)]
        .into_iter()
        .map(|(name, number)| {
            FieldLine::with_default_indexing(
                FieldName::from_static(name).unwrap(),
                value(format!("value-{number}")),
            )
        })
        .collect()
}

fn response(status: u16, choice: u8) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(allow(StatusCode::new(status).unwrap())),
        fields: fields(choice),
    }
}

/// The next octets of a payload.
macro_rules! octets {
    ($read:expr) => {
        match $read {
            Ok(Some(segment)) => {
                let mut chunk = segment.chunk;
                Some(chunk.copy_to_bytes(chunk.remaining()))
            }
            Ok(None) | Err(_) => None,
        }
    };
}

/// Accepts requests, and answers each in a task of its own.
pub async fn serve(handle: ConnectionHandle<Connection>, common: Rc<Common>) {
    while let Ok(request) = handle.accept_request().await {
        common.spawner.spawn(answer(request, common.clone()));
        common.unpaused().await;
    }
}

/// The application answers for the datagrams of the request, and leaves those
/// that come for it alone.
fn answer_for_datagrams<R: RequestStreamRole>(reader: &Reader<R>) {
    let end = reader.part::<hatate_connection_datagram::Part>();
    end.disable_fallback().expect("the head is not known");
}

async fn answer(request: Request<Server>, common: Rc<Common>) {
    let choice = common.script();
    if choice & 7 == 1 {
        return hold(request, &common).await;
    }
    let BidirectionalStream { mut receive, send } = request;
    if choice & 0x08 == 0 {
        // Otherwise a datagram aborts a request that has none.
        answer_for_datagrams(&receive);
    }
    if choice & 7 == 2 {
        receive.take::<Http>().value.stop_sending(GIVEN_UP);
        send.take::<Http>().value.reset(GIVEN_UP);
        return;
    }
    if choice & 0x80 != 0 {
        // A wait that is dropped can take a part of the head with it.
        let head = dropped(receive.part_mut::<Http>().next_frame::<Headers>(), 1).await;
        if head.is_some() {
            return;
        }
    }
    let head = receive.part_mut::<Http>().next_frame::<Headers>().await;
    let Ok(Some(RequestStreamFrame::Headers(head))) = head else {
        return;
    };
    let Ok(head) = head;
    if choice & 7 == 3 {
        return hold((receive, send), &common).await;
    }
    let PseudoHeaders::Request(head) = head.pseudo else {
        unreachable!("the head of a request comes first");
    };
    let request = BidirectionalStream { receive, send };
    match head {
        Sum2::V1(head) if head.protocol.value == Token::from_static("webtransport-h3").unwrap() => {
            serve_session(request, choice, common).await;
        }
        Sum2::V1(_) => tunnel(request, choice, &common).await,
        _ => exchange(request, choice, &common).await,
    }
}

/// Answers a request that has no datagrams.
async fn exchange(request: Request<Server>, choice: u8, common: &Common) {
    let BidirectionalStream {
        mut receive,
        mut send,
    } = request;
    if choice & 0x08 != 0 {
        // The connection knows it from the head already.
        let _ = send
            .part::<hatate_connection_datagram::Part>()
            .forbid_datagrams();
    }
    let whole = choice & 0x10 != 0 || read_to_end(&mut receive, choice).await;
    let head = HeadersFrame(response(200, choice));
    if head.encode_into(send.part_mut::<Http>()).await.is_err() {
        return;
    }
    let content = Data(Bytes::from_static(b"content"));
    if content.encode_into(send.part_mut::<Http>()).await.is_ok()
        && send.take::<Http>().value.finish().is_ok()
        && whole
    {
        common.exchanged.set(common.exchanged.get() + 1);
    }
}

/// Reads a message, or gives a payload up. Whether it came to its end.
async fn read_to_end<R: RequestStreamRole>(reader: &mut Reader<R>, choice: u8) -> bool {
    loop {
        match reader.part_mut::<Http>().next_frame::<Headers>().await {
            Ok(Some(RequestStreamFrame::Data(mut payload))) => {
                while choice & 0x20 == 0 && octets!(payload.read_chunk(CHUNK).await).is_some() {}
            }
            Ok(Some(_)) => {}
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

/// Sends back what comes on the stream, and in datagrams.
async fn tunnel<R: RequestStreamRole>(mut request: Request<R>, choice: u8, common: &Common)
where
    Request<R>: Respond,
{
    let mut receiver = request
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut sender = request
        .send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let queued = request
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .move_to_stream_queue();
    if queued.is_err() || !request.respond(choice).await {
        return;
    }
    if choice & 0x18 == 0x18 {
        // The tunnel goes on without them.
        let _ = request
            .receive
            .part_mut::<hatate_connection_datagram::Part>()
            .close_datagrams();
    }
    // Without a task that takes them, datagrams stay in the queue.
    if choice & 0x20 == 0 {
        common.spawner.spawn(async move {
            while let Ok(Some(datagram)) = receiver.receive_item_unpin().await {
                let _ = sender.sync_send_unpin(datagram.value, ());
            }
        });
    }
    let BidirectionalStream {
        mut receive,
        mut send,
    } = request;
    loop {
        match receive.part_mut::<Http>().next_frame::<Headers>().await {
            Ok(Some(RequestStreamFrame::Data(mut payload))) => {
                while let Some(octets) = octets!(payload.read_chunk(CHUNK).await) {
                    if Data(octets)
                        .encode_into(send.part_mut::<Http>())
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                let _ = send.take::<Http>().value.finish();
                return;
            }
            Err(_) => return,
        }
    }
}

/// A side of the handshake of a tunnel.
pub trait Respond {
    /// Whether the tunnel is open.
    async fn respond(&mut self, choice: u8) -> bool;
}

impl Respond for Request<Server> {
    async fn respond(&mut self, choice: u8) -> bool {
        let head = HeadersFrame(response(200, choice));
        head.encode_into(self.send.part_mut::<Http>()).await.is_ok()
    }
}

impl Respond for Request<Client> {
    async fn respond(&mut self, _: u8) -> bool {
        loop {
            match self
                .receive
                .part_mut::<Http>()
                .next_frame::<Headers>()
                .await
            {
                Ok(Some(RequestStreamFrame::Headers(head))) => {
                    let Ok(head) = head;
                    let PseudoHeaders::Response(status) = head.pseudo else {
                        return false;
                    };
                    match status.value.get() {
                        100..=199 => {}
                        status => return (200..300).contains(&status),
                    }
                }
                _ => return false,
            }
        }
    }
}

/// The kinds of requests of a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Get,
    Tunnel,
    Session,
}

/// Sends a request, and reads what comes of it.
pub async fn request(handle: ConnectionHandle<Connection>, kind: Kind, common: Rc<Common>) {
    let choice = common.script();
    let authority = || Some(allow(Authority::new(b"a").unwrap()));
    let extended = |protocol| {
        Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Token::from_static(protocol).unwrap()),
            scheme: allow(Scheme::HTTPS),
            authority: authority(),
            path: allow(PathAndQuery::ROOT),
        })
    };
    let pseudo = match kind {
        Kind::Get => Sum2::V0(RequestPseudoHeaders::Standard {
            method: allow(Method::GET),
            scheme: allow(Scheme::HTTPS),
            authority: authority(),
            path: allow(PathAndQuery::ROOT),
        }),
        Kind::Tunnel => extended("websocket"),
        Kind::Session => extended("webtransport-h3"),
    };
    let head = Headers {
        pseudo: PseudoHeaders::Request(pseudo),
        fields: fields(choice),
    };
    let Ok(mut request) = handle.open_request().await else {
        return;
    };
    if choice & 0x08 == 0 {
        answer_for_datagrams(&request.receive);
    }
    let head = HeadersFrame(head);
    if head
        .encode_into(request.send.part_mut::<Http>())
        .await
        .is_err()
    {
        return;
    }
    match choice & 7 {
        1 => return hold(request, &common).await,
        2 => {
            request.receive.take::<Http>().value.stop_sending(GIVEN_UP);
            request.send.take::<Http>().value.reset(GIVEN_UP);
            return;
        }
        _ => {}
    }
    match kind {
        Kind::Get => {
            let BidirectionalStream { mut receive, send } = request;
            if send.take::<Http>().value.finish().is_ok() && read_to_end(&mut receive, choice).await
            {
                common.exchanged.set(common.exchanged.get() + 1);
            }
        }
        Kind::Tunnel => tunnel(request, choice, &common).await,
        Kind::Session => {
            let Ok(mut session) = Session::declare(request) else {
                return;
            };
            accept(session.share(), &common);
            loop {
                let Ok(response) = session.read_response::<ResponseHeaders>().await else {
                    return;
                };
                match response.handshake {
                    Handshake::Informational(next) => session = next,
                    Handshake::Established(running) => {
                        return run(running.run_local(), common, Writer::Client).await;
                    }
                    Handshake::Rejected { session, status } => {
                        if matches!(status.get(), 204..=206) {
                            let _ =
                                session.abort(hatate_wire::error_code::ErrorCode::H3_MESSAGE_ERROR);
                        }
                        return;
                    }
                }
            }
        }
    }
}

async fn serve_session(request: Request<Server>, choice: u8, common: Rc<Common>) {
    // Another session can be open, or the request lack what it needs.
    let Ok(session) = Session::declare(request) else {
        return;
    };
    accept(session.share(), &common);
    if choice & 7 == 4 {
        return hold(session, &common).await;
    }
    let status = if choice & 0x40 == 0 { 200 } else { 404 };
    if let Ok(Handshake::Established(running)) =
        session.write_response(response(status, choice)).await
    {
        run(running.run_local(), common, Writer::Server).await;
    }
}

async fn run<R: RequestStreamRole>(
    running: RunningSession<
        Connection,
        R,
        hatate_connection_web_transport::LocalSession<Connection, R>,
    >,
    common: Rc<Common>,
    writer: fn(
        SessionWriter<Connection, R, hatate_connection_web_transport::LocalSession<Connection, R>>,
    ) -> Writer,
) {
    let RunningSession {
        session,
        driver,
        reader,
        writer: end,
    } = running;
    let mut receiver = session.datagram_receiver().clone();
    let mut sender = session.datagram_sender().clone();
    *common.writer.borrow_mut() = Some(writer(end));
    common.spawner.spawn(async {
        driver.await;
    });
    common.spawner.spawn(async move {
        while let Ok(Some(datagram)) = receiver.receive_item_unpin().await {
            let _ = sender.sync_send_unpin(datagram.value, ());
        }
    });
    read_capsules(reader, &common).await;
}

async fn read_capsules<R: RequestStreamRole>(
    mut reader: SessionReader<
        Connection,
        R,
        hatate_connection_web_transport::LocalSession<Connection, R>,
    >,
    common: &Common,
) {
    loop {
        let mut capsule = match reader.next_event().await {
            Ok(SessionEvent::UninterpretedCapsuleReceived(capsule)) => capsule,
            Ok(SessionEvent::DrainRequested(_)) => continue,
            Ok(SessionEvent::Closed(_)) | Err(_) => return,
        };
        let choice = common.script();
        let mut chunks = choice >> 2;
        while chunks != 0 && octets!(capsule.payload.read_chunk_unpin(CHUNK).await).is_some() {
            chunks -= 1;
        }
        if choice & 3 == 3 {
            return;
        }
        drop(capsule);
    }
}

/// Accepts the data streams of a session, and answers each.
fn accept(session: SharedSession<Connection>, common: &Rc<Common>) {
    *common.session.borrow_mut() = Some(session.clone());
    let (streams, shared) = (session.clone(), common.clone());
    common.spawner.spawn(async move {
        while let Ok(stream) = streams.accept_unidirectional().await {
            shared
                .spawner
                .spawn(read_stream(stream, None, shared.clone()));
            shared.unpaused().await;
        }
    });
    let shared = common.clone();
    common.spawner.spawn(async move {
        while let Ok(stream) = session.accept_bidirectional().await {
            let BidirectionalStream { receive, send } = stream;
            shared
                .spawner
                .spawn(read_stream(receive, Some(send), shared.clone()));
            shared.unpaused().await;
        }
    });
}

/// Reads a data stream to its end, and sends it back.
async fn read_stream(
    mut receive: Receive<Connection>,
    mut send: Option<Send<Connection>>,
    common: Rc<Common>,
) {
    match common.script() & 7 {
        1 => return hold((receive, send), &common).await,
        2 => return,
        _ => {}
    }
    while let Some(octets) = octets!(receive.read_chunk_unpin(CHUNK).await) {
        if let Some(stream) = &mut send
            && Pin::new(stream).write_all(octets, ()).await.is_err()
        {
            send = None;
        }
    }
    if let Some(mut stream) = send {
        let _ = stream.finish();
    }
}

/// Opens a data stream of the session, and writes on it.
pub async fn open(bidirectional: bool, common: Rc<Common>) {
    let Some(session) = common.session.borrow().clone() else {
        return;
    };
    let octets = Bytes::from_static(b"octets");
    if bidirectional {
        if let Ok(BidirectionalStream { receive, mut send }) = session.open_bidirectional().await {
            let _ = Pin::new(&mut send).write_all(octets, ()).await;
            read_stream(receive, Some(send), common).await;
        }
    } else if let Ok(mut send) = session.open_unidirectional().await {
        let _ = Pin::new(&mut send).write_all(octets, ()).await;
        let _ = send.finish();
    }
}

/// Ends the session, or asks the peer to end it.
pub async fn command<R: RequestStreamRole>(
    mut writer: SessionWriter<
        Connection,
        R,
        hatate_connection_web_transport::LocalSession<Connection, R>,
    >,
    kind: u8,
) -> SessionWriter<Connection, R, hatate_connection_web_transport::LocalSession<Connection, R>> {
    // It fails when the session is over.
    match kind & 3 {
        0 => {
            let message = ApplicationErrorMessage::new("bye".to_owned()).unwrap();
            let _ = writer.close(&CloseSession::new(7, message)).await;
        }
        1 => {
            let _ = writer.finish();
        }
        2 => {
            let _ = writer.abort(GIVEN_UP);
        }
        _ => {
            let _ = writer.request_drain().await;
        }
    }
    writer
}
