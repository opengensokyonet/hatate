//! A connection with a protocol part that is told of its requests and can
//! abort them: it keeps a share of the ends of every request.
use alloc::{boxed::Box, rc::Rc, sync::Arc, task::Wake, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
use std::{panic::panic_any, thread_local};

use hatate_wire::Role;
use iku_semantics::status::StatusCode;
use nitori_driver::{driver::ExternalAuthority, id::Numbered};

use super::*;
use crate::{
    ConnectionComposition, ConnectionDriver, Http, LayerChoices, RemainsOfPart,
    SharedConnectionDriver,
    composition::tests::bare_part::{bare_part, bare_part_entry as Tracking},
    protocol::{
        ContentField, RequestAbort, RequestAbortHandle, SettledRequestHead, StreamSide,
        TrackRequestStreams, request_ends::AbortableRequestEnds, stream_ends::PartStreamEnds,
    },
    quic::StreamId,
    shared::Operate as _,
    state::KeptRequestEnds,
    test_support::{MemoryLayer, memory_layers},
};

/// Notes what it is told of the requests.
#[derive(Numbered)]
pub(super) struct Tracking;

bare_part!(Tracking, ends = AbortableRequestEnds, keeps = Kept);

/// What the part keeps once the connection ended, with which it asks an end
/// for the handle that aborts its request.
#[derive(Default)]
pub(super) struct Kept;

impl ExternalAuthority for Kept {
    type Authority = ();
}

impl RemainsOfPart for Kept {
    type Part = Tracking;
}

impl<T: ConnectionComposition> PartStreamEnds<T> for Tracking {}

/// The method of a request, as far as the part is told of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Form {
    Ordinary,
    Connect,
    ExtendedConnect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    HeadSettled(Form),
    FinalResponse(StreamSide, StatusCode),
    SideClosed(StreamSide),
    Released(StreamSide),
    HeadGivenUp,
}

thread_local! {
    static PANICS_AT: Cell<Option<Event>> = const { Cell::new(None) };
    static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
    static ABORTED_BY_ITS_RESPONSE: RefCell<Option<RequestAbortHandle>> = const { RefCell::new(None) };
    static ABORTED_BY_ITS_HEAD: RefCell<Option<RequestAbortHandle>> = const { RefCell::new(None) };
}

/// The part aborts the sending side of the request of `record` when it is told
/// of its head.
pub(super) fn abort_with_the_head(record: &RequestRecord) {
    ABORTED_BY_ITS_HEAD.set(Some(record.abort_handle()));
}

/// The part aborts the request of `record` when it is told of its final
/// response.
pub(super) fn abort_with_the_final_response(record: &RequestRecord) {
    ABORTED_BY_ITS_RESPONSE.set(Some(record.abort_handle()));
}

/// What the part was told since this was last called.
pub(super) fn events() -> Vec<Event> {
    EVENTS.take()
}

/// The part panics when it is next told of `event`.
pub(super) fn panic_at(event: Event) {
    PANICS_AT.set(Some(event));
}

fn note(event: Event) {
    EVENTS.with_borrow_mut(|events| events.push(event));
    if PANICS_AT.get() == Some(event) {
        PANICS_AT.set(None);
        panic_any("told");
    }
}

impl<T: ConnectionComposition> TrackRequestStreams<T> for Tracking {
    const TRACKS: bool = true;

    fn request_head_settled(
        driver: &mut ConnectionDriver<T>,
        stream: StreamId,
        head: SettledRequestHead<'_>,
    ) {
        note(Event::HeadSettled(match head {
            SettledRequestHead::Ordinary => Form::Ordinary,
            SettledRequestHead::Connect => Form::Connect,
            SettledRequestHead::ExtendedConnect { .. } => Form::ExtendedConnect,
        }));
        if let Some(abort) = ABORTED_BY_ITS_HEAD.take() {
            abort.abort(StreamSide::Send, REASON);
            driver.abort_request_end(stream, StreamSide::Send, REASON);
        }
    }
    fn request_head_given_up(_: &mut ConnectionDriver<T>, _: StreamId) {
        note(Event::HeadGivenUp);
    }
    fn final_response(
        _: &mut ConnectionDriver<T>,
        _: StreamId,
        side: StreamSide,
        status: StatusCode,
        _: Option<ContentField>,
    ) {
        note(Event::FinalResponse(side, status));
        if let Some(abort) = ABORTED_BY_ITS_RESPONSE.take() {
            abort.abort(side, REASON);
        }
    }
    fn side_closed(_: &mut ConnectionDriver<T>, _: StreamId, side: StreamSide) {
        note(Event::SideClosed(side));
    }
    fn released(_: &mut ConnectionDriver<T>, _: StreamId, side: StreamSide) {
        note(Event::Released(side));
    }
}

#[expect(
    dead_code,
    reason = "the views of a driver have methods that nothing here calls"
)]
mod composed {
    use super::*;

    pub(in super::super) struct Tracked;
    crate::composition!(impl for Tracked: LayerChoices<MemoryLayer>, [Http, Tracking]);
}
pub(super) use composed::Tracked;

pub(super) type Connection = Rc<RefCell<ConnectionDriver<Tracked>>>;
pub(super) type Reader<R> =
    RequestStreamReader<ReceiveEnd<Connection, R, List2<HttpReceive<Connection, R>, (), List0>>>;
pub(super) type Writer<R> =
    RequestStreamWriter<SendEnd<Connection, R, List2<HttpSend<Connection, R>, (), List0>>>;

pub(super) const REASON: RequestAbort = RequestAbort::DatagramWithoutSemantics;

/// A connection with one request stream, of which nothing was read or
/// written. The connection keeps its share of both ends.
pub(super) struct Request<R: RequestStreamRole> {
    pub(super) driver: SharedConnectionDriver<Connection>,
    pub(super) shared: Connection,
    pub(super) record: RequestRecord,
    pub(super) id: StreamId,
    pub(super) reader: Reader<R>,
    pub(super) writer: Writer<R>,
    pub(super) peer: MemoryBidirectionalStream,
    pub(super) peer_layer: MemoryLayer,
    own: MemoryLayer,
    /// The control stream and the QPACK encoder stream of the peer.
    _peer_streams: [MemorySendStream; 2],
}

/// A request on whose stream the peer wrote `bytes`. The writer can write
/// `room` octets.
pub(super) fn request<R: RequestStreamRole>(
    role: R,
    bytes: &[u8],
    room: Option<usize>,
) -> Request<R> {
    request_with(&[0x00, 0x04, 0x00], role, bytes, room)
}

/// The same, with a peer whose control stream begins with `control_bytes`.
pub(super) fn request_with<R: RequestStreamRole>(
    control_bytes: &[u8],
    role: R,
    bytes: &[u8],
    room: Option<usize>,
) -> Request<R> {
    events();
    let (peer_layer, own) = memory_layers();
    let shared = Rc::new(RefCell::new(ConnectionDriver::<Tracked>::new(
        own.clone(),
        Role::Server,
    )));
    let control = peer_layer.open_unidirectional();
    control.write(control_bytes);
    let encoder = peer_layer.open_unidirectional();
    encoder.write(&[0x02]);
    if let Some(room) = room {
        own.limit_next_write(room);
    }
    let (reader, writer, record, peer) = deliver(&shared, &own, &peer_layer, role);
    peer.send.write(bytes);
    Request {
        driver: SharedConnectionDriver::new(shared.clone()),
        shared,
        record,
        id: peer.receive.stream_id(),
        reader,
        writer,
        peer,
        peer_layer,
        own,
        _peer_streams: [control, encoder],
    }
}

/// Opens a stream, and has the connection keep its share of the ends.
fn deliver<R: RequestStreamRole>(
    shared: &Connection,
    own: &MemoryLayer,
    peer_layer: &MemoryLayer,
    _: R,
) -> (
    Reader<R>,
    Writer<R>,
    RequestRecord,
    MemoryBidirectionalStream,
) {
    let stream = own.open_bidirectional();
    let peer = peer_layer
        .accept_bidirectional()
        .expect("the stream is opened");
    let record = RequestRecord::new();
    let id = stream.receive.stream_id();
    let (receive, send, kept) = KeptRequestEnds::share(stream.receive, stream.send);
    shared.operate(|driver| driver.request_delivered(id, kept, &record));
    let receive = HttpReceive::unread(shared.clone(), id, receive, record.clone());
    let send = HttpSend::new(shared.clone(), send, record.clone());
    (
        RequestStreamReader::new(ReceiveEnd::from_parts(List2(receive, (), List0))),
        RequestStreamWriter::new(SendEnd::from_parts(List2(send, (), List0))),
        record,
        peer,
    )
}

impl<R: RequestStreamRole> Request<R> {
    /// The writer of another request on the connection, which can write `room`
    /// octets, its record, and the stream as the peer has it.
    pub(super) fn open_another(
        &self,
        role: R,
        room: usize,
    ) -> (Writer<R>, RequestRecord, MemoryBidirectionalStream) {
        self.own.limit_next_write(room);
        let (_, writer, record, peer) = deliver(&self.shared, &self.own, &self.peer_layer, role);
        (writer, record, peer)
    }
}

/// Has the part abort `side` of the request `id`, as it does for a reason
/// that it left for the end.
pub(super) fn abort_end(shared: &Connection, id: StreamId, side: StreamSide) {
    shared.operate(|driver| driver.abort_request_end(id, side, REASON));
}

/// Polls the connection and `future` a few times.
pub(super) fn attempt<F: Future>(
    driver: &mut SharedConnectionDriver<Connection>,
    future: &mut Pin<Box<F>>,
) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..10 {
        assert!(Pin::new(&mut *driver).poll(&mut cx).is_pending());
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return Poll::Ready(output);
        }
    }
    Poll::Pending
}

pub(super) fn run<F: Future>(
    driver: &mut SharedConnectionDriver<Connection>,
    future: F,
) -> F::Output {
    match attempt(driver, &mut Box::pin(future)) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future is stuck"),
    }
}

/// Counts the times it is woken.
#[derive(Default)]
pub(super) struct Counter(AtomicUsize);

impl Counter {
    pub(super) fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}
