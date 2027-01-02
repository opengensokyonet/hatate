//! Data streams tied to one WebTransport session. The application owns
//! each end. The session retains a QUIC handle to interrupt it at close.
use alloc::collections::BTreeMap;
use bytes::{Buf, BufMut};
use core::{
    future::poll_fn,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use hatate_connection::{
    ConnectionHandle, ConnectionLoan, LayerOf, SharedConnection, StreamShareOf,
    driver_declarations::Wakes,
    quic::{
        self, AbortReading, BidirectionalStream, Committed, FinishSending, Metadata, PeerResetCode,
        PeerStopCode, PrefixOptions, QuicLayer, ReceiveStream, ResetStream, ResetStreamAt,
        SendStream, SharedRead, SharedWrite, StopSending, StreamId, StreamIdentity, WtLayer,
    },
};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{SessionId, StreamErrorCode, StreamHeader, WT_SESSION_GONE};
use nitori_call::{Receiver, family_receiver};
use nitori_io::{ChunkResult, Read, ReadChunk, ReadResult, Skip, Write, WriteResult};
use nitori_sync::IntoShared;
use sakuya_var_int::VarInt;
use snafu::Snafu;

use crate::{
    SessionState, WebTransportConnection,
    arrivals::{Registration, SessionStreams, Ticket, Waiters},
    connection::lend_sessions,
};
mod confirmed;
pub(crate) mod given_up;
mod heading;
mod lend;
use given_up::GivenUp;
use heading::{Ending, ResetKind};
pub(crate) mod opening;
mod sending;
mod stopped;
pub use stopped::StoppedError;
mod shared;
type Layer<S> = LayerOf<<S as SharedConnection>::Choices>;
type Share<S> = StreamShareOf<<S as SharedConnection>::Choices>;
type Meta<S> = Metadata<Layer<S>>;
type Reader<S> = SharedRead<Layer<S>, Share<S>>;
type Writer<S> = SharedWrite<Layer<S>, Share<S>>;

/// The session no longer admits operations on its data streams. This
/// includes a rejected CONNECT and a connection that has already ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the WebTransport session no longer owns active streams"))]
pub struct StreamsEndedError;

/// A read or write on a WebTransport data stream failed.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum StreamError<E> {
    /// The session stopped this direction.
    #[snafu(transparent)]
    Ended {
        /// Why the stream no longer belongs to a live session.
        source: StreamsEndedError,
    },
    /// The QUIC implementation failed locally or the connection ended.
    #[snafu(display("the QUIC stream failed"))]
    Stream {
        /// The error of the underlying stream operation.
        source: E,
    },
    /// The peer reset its direction or asked this endpoint to stop sending.
    #[snafu(display("the peer aborted the stream ({code})"))]
    Peer {
        /// The complete HTTP/3 error code, including unmapped codes.
        code: ErrorCode,
        /// The original QUIC stream error.
        source: E,
    },
}

impl<E> StreamError<E> {
    /// The error code received from the peer, if this operation observed one.
    pub fn peer_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Peer { code, .. } => Some(*code),
            _ => None,
        }
    }
    /// The peer's application code if its HTTP/3 code encodes one.
    pub fn application_code(&self) -> Option<StreamErrorCode> {
        self.peer_code().and_then(StreamErrorCode::of)
    }
    fn classify(source: E, peer: fn(&E) -> Option<ErrorCode>) -> Self {
        match peer(&source) {
            Some(code) => Self::Peer { code, source },
            None => Self::Stream { source },
        }
    }
}

pub use sending::{AwaitCommitError, Commitment, ResetError, Send};
use sending::{SendPhase, WriteFailure, WriteFamily, catch_up};
pub use shared::SharedSession;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamResets {
    Reliable,
    Plain,
}

impl StreamResets {
    pub(crate) fn prefix(self, length: VarInt) -> Option<VarInt> {
        (self == Self::Reliable).then_some(length)
    }
}

// A data stream refers to its session without retaining the application's
// datagram handles or the CONNECT stream.
pub(crate) struct SessionAddress<S: WebTransportConnection> {
    pub(crate) connection: ConnectionHandle<S>,
    pub(crate) session: StreamId,
    pub(crate) resets: StreamResets,
}

impl<S: WebTransportConnection> Clone for SessionAddress<S> {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            session: self.session,
            resets: self.resets,
        }
    }
}

struct End<E> {
    quic: E,
    waiting: Option<Waker>,
}

impl<E> End<E> {
    fn new(quic: E) -> Self {
        Self {
            quic,
            waiting: None,
        }
    }
    fn observe<R>(&mut self, cx: &Context<'_>, result: Poll<R>, wakes: &mut Wakes) -> Poll<R> {
        match result {
            Poll::Pending => match &mut self.waiting {
                Some(w) => wakes.replace(w, cx.waker()),
                None => self.waiting = Some(cx.waker().clone()),
            },
            Poll::Ready(_) => self.waits_no_more(wakes),
        }
        result
    }
    fn waits_no_more(&mut self, wakes: &mut Wakes) {
        if let Some(w) = self.waiting.take() {
            wakes.discard(w);
        }
    }
    fn wake(&mut self, wakes: &mut Wakes) {
        if let Some(w) = self.waiting.take() {
            wakes.wake(w);
        }
    }
}
struct Sending<W> {
    end: End<W>,
    prefix: Option<VarInt>,
    /// The transport took no more of the header. The stream is reset, or is
    /// about to be, and no reset can keep the header.
    refused: bool,
    waiting_credit: bool,
}

/// How far the header of a sending direction is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderState {
    /// The driver has the rest of it.
    Waits,
    /// The transport took all of it, or there is none.
    Whole,
    /// The transport took no more of it.
    Refused,
}

/// The session's copies of the live QUIC ends. A copy interrupts a
/// blocked application on termination without reading or writing data.
/// The connection driver writes what is left of the stream headers, and polls
/// the confirmations of previously finished writers.
pub(crate) struct ActiveStreams<Y: WtLayer<R>, R> {
    pub(crate) flow: Option<crate::flow::Flow<Y, R>>,
    credit: Waiters,
    reads: BTreeMap<StreamId, Option<End<SharedRead<Y, R>>>>,
    // A registered direction with a loan in progress leaves its slot empty
    // until the synchronous poll gives the session handle back.
    writes: BTreeMap<StreamId, Option<Sending<SharedWrite<Y, R>>>>,
    until_end: Waiters,
    // A nonexclusive unidirectional end is a local connection failure.
    // Only the driver part can request closure of the entire connection.
    shared_send: Option<StreamId>,
    driver: Option<Waker>,
    pub(crate) given_up: GivenUp<Y, R>,
    detached: confirmed::Duties<confirmed::Observer<SharedWrite<Y, R>>>,
    /// The headers that are not written yet. They outlive the session. While
    /// the application holds the writer of such a stream, its entry in
    /// `writes` stays, and what waits for the header waits there.
    headings: confirmed::Duties<heading::Heading<SharedWrite<Y, R>, PrefixOptions<Y>>>,
    pub(crate) wakes: Wakes,
}

impl<Y: WtLayer<R>, R> ActiveStreams<Y, R> {
    pub(crate) fn new(wakes: impl Fn() -> Wakes) -> Self {
        Self {
            given_up: GivenUp::default(),
            flow: None,
            credit: Waiters::new(wakes()),
            wakes: wakes(),
            reads: BTreeMap::new(),
            writes: BTreeMap::new(),
            until_end: Waiters::new(wakes()),
            shared_send: None,
            driver: None,
            detached: Default::default(),
            headings: Default::default(),
        }
    }
    fn shared_unidirectional(&mut self, stream: StreamId) {
        self.shared_send.get_or_insert(stream);
        self.wake_driver();
    }

    pub(crate) fn wake_driver(&mut self) {
        if let Some(driver) = self.driver.take() {
            self.wakes.wake(driver);
        }
    }

    /// Notes that there is something to do once nothing borrows the connection.
    pub(crate) fn note_later(&self) {
        self.wakes.note_later();
    }

    pub(crate) fn give_wakes(&mut self, wakes: &mut Wakes) {
        wakes.collect(&mut self.wakes);
        wakes.collect(self.credit.wakes_mut());
        wakes.collect(self.until_end.wakes_mut());
    }

    /// Account body bytes only. Reading never moves the offset threshold.
    pub(crate) fn consumed(&mut self, id: StreamId, n: usize, ended: bool) {
        if let Some(flow) = &mut self.flow {
            let settled = flow.accounts.read(id, n, ended);
            if flow.pending() {
                flow.notify(&mut self.wakes)
            }
            if settled {
                self.wake_driver()
            }
        }
    }
    fn remove_read(&mut self, stream: StreamId) -> bool {
        let Some(slot) = self.reads.remove(&stream) else {
            return false;
        };
        self.consumed(stream, 0, true);
        if let Some(mut end) = slot {
            end.waits_no_more(&mut self.wakes);
        }
        true
    }

    /// Takes the sending end of `stream` out, which no task waits on then.
    fn remove_write(&mut self, stream: StreamId) -> Option<Sending<SharedWrite<Y, R>>> {
        let mut sending = self.writes.remove(&stream)??;
        sending.end.waits_no_more(&mut self.wakes);
        Some(sending)
    }

    /// No task waits on the sending end of `stream` any more.
    fn waits_no_more(&mut self, stream: StreamId) {
        if let Some(Some(Sending { end, .. })) = self.writes.get_mut(&stream) {
            end.waits_no_more(&mut self.wakes);
        }
    }

    /// How far the header of `stream` is, whose writer the application holds.
    fn header_state(&mut self, stream: StreamId) -> HeaderState {
        if self.headings.get_mut(stream).is_some() {
            return HeaderState::Waits;
        }
        match self.writes.get(&stream) {
            Some(Some(Sending { refused: true, .. })) => HeaderState::Refused,
            _ => HeaderState::Whole,
        }
    }

    /// Return the offending stream to the connection on a shared send
    /// failure. Otherwise poll only newly detached or notified writers.
    pub(crate) fn poll_connection(&mut self, cx: &mut Context<'_>) -> Option<StreamId> {
        if let Some(stream) = self.shared_send.take() {
            return Some(stream);
        }
        if let Some(driver) = &mut self.driver {
            driver.clone_from(cx.waker())
        } else {
            self.driver = Some(cx.waker().clone())
        }
        self.headings.poll(cx, |id, heading| {
            let reset = heading.reset_kind();
            if let Some(sending) = self.writes.get_mut(&id).and_then(Option::as_mut) {
                sending.refused = reset == Some(ResetKind::Refused);
                sending.end.wake(&mut self.wakes);
            }
            if reset == Some(ResetKind::Refused) {
                if let Some(flow) = &mut self.flow
                    && flow.accounts.refused(id, &mut self.given_up)
                {
                    flow.refund(if id.get().get() & 2 != 0 { 0 } else { 1 });
                    self.credit.wake();
                }
            } else if let Some(flow) = &mut self.flow {
                flow.accounts.header_settled(id);
            }
            if reset == Some(ResetKind::Asked) {
                // As for a reset that finds the header whole.
                self.writes.remove(&id);
            }
            // The end comes after this turn: the observer only waits for it.
            if let Some(observer) = heading.observer() {
                self.detached.push(id, observer);
            }
            self.given_up.headed(heading);
            self.wakes.note_later();
        });
        self.detached.poll(cx, |_, observer| {
            self.given_up.confirmed(observer);
            self.wakes.note_later();
        });
        None
    }

    /// Leaves the rest of the header of a new stream to the driver.
    fn keep_heading(
        &mut self,
        id: StreamId,
        heading: heading::Heading<SharedWrite<Y, R>, PrefixOptions<Y>>,
    ) {
        self.headings.keep(id, heading);
        self.wake_driver();
    }
    pub(crate) fn credit_changed(&mut self) {
        self.credit.wake();
        for sending in self.writes.values_mut().flatten() {
            // A QUIC-blocked writer releases its entire grant on Pending.
            // Waking other QUIC waits here would make them wake one another forever.
            if core::mem::take(&mut sending.waiting_credit) {
                sending.end.wake(&mut self.wakes)
            }
        }
    }
    pub(crate) fn drive_flow(
        &mut self,
        outer: &alloc::sync::Arc<Waker>,
    ) -> Result<(), crate::FlowControlError> {
        let Some(flow) = &mut self.flow else {
            return Ok(());
        };
        let mut settled = false;
        let result = flow.drive(outer, &mut self.given_up, |_| settled = true);
        if flow.pending() {
            flow.notify(&mut self.wakes)
        }
        if settled {
            self.credit_changed()
        }
        self.wakes.note_later();
        result
    }
    pub(crate) fn established(&mut self) {
        // Until establishment only locally opened bidirectional streams
        // can have a live read half. None has polled the transport yet.
        for end in self.reads.values_mut().flatten() {
            end.wake(&mut self.wakes);
        }
    }
}

enum Operation {
    Uni,
    Bi,
    UntilEnd,
    Credit,
}
struct Waiting<'a, S: WebTransportConnection> {
    streams: &'a SessionAddress<S>,
    kind: Operation,
    key: Registration<'a>,
}

impl<'a, S: WebTransportConnection> Waiting<'a, S> {
    fn new(streams: &'a SessionAddress<S>, kind: Operation, ticket: &'a mut Ticket) -> Self {
        Self {
            streams,
            kind,
            key: Registration::new(ticket),
        }
    }
}

impl<S: WebTransportConnection> Drop for Waiting<'_, S> {
    fn drop(&mut self) {
        if let Some(n) = self.key.take() {
            let _ = self.streams.on(|b| {
                match self.kind {
                    Operation::Uni => &mut b.uni.tasks,
                    Operation::Bi => &mut b.bi.tasks,
                    Operation::Credit => &mut b.live.credit,
                    Operation::UntilEnd => &mut b.live.until_end,
                }
                .forget(Some(n));
            });
        }
    }
}

impl<S: WebTransportConnection> SessionAddress<S> {
    fn on<R>(
        &self,
        op: impl FnOnce(&mut SessionStreams<Layer<S>, Share<S>>) -> R,
    ) -> Result<R, StreamsEndedError> {
        self.with_state(|b, _| op(b))
    }
    fn with_state<R>(
        &self,
        op: impl FnOnce(&mut SessionStreams<Layer<S>, Share<S>>, bool) -> R,
    ) -> Result<R, StreamsEndedError> {
        lend_sessions(&self.connection, |loan| {
            let ConnectionLoan::Live(sessions) = loan else {
                return Err(StreamsEndedError);
            };
            let active = match sessions.state(self.session) {
                SessionState::Declared => false,
                SessionState::Established => true,
                SessionState::Rejected => return Err(StreamsEndedError),
            };
            let streams = sessions
                .streams
                .active
                .get_mut(&self.session)
                .ok_or(StreamsEndedError)?;
            Ok(op(streams, active))
        })
    }
    /// Wait for the next unidirectional stream from the peer. An early
    /// arrival waits for local establishment before it can be taken.
    /// Dropping this wait leaves the stream for another caller.
    ///
    /// # Errors
    ///
    /// [`StreamsEndedError`] if the session ended or was rejected.
    pub async fn accept_unidirectional(&self) -> Result<Receive<S>, StreamsEndedError> {
        let mut ticket = Ticket::default();
        let mut waiting = Waiting::new(self, Operation::Uni, &mut ticket);
        poll_fn(|cx| {
            let ready = self.with_state(|b, ready| {
                b.uni.accept(ready, &mut waiting.key, cx.waker()).map(|s| {
                    let header = s.header;
                    self.receive(b, s.io, Some(header))
                })
            })?;
            ready.map(Ok)
        })
        .await
    }
    /// Wait for a peer-initiated bidirectional stream. Both ends are
    /// returned together when the session is established. Cancelling
    /// the wait before delivery leaves the stream available.
    ///
    /// # Errors
    ///
    /// [`StreamsEndedError`] if the session ended or was rejected.
    pub async fn accept_bidirectional(
        &self,
    ) -> Result<BidirectionalStream<Receive<S>, Send<S>>, StreamsEndedError> {
        let mut ticket = Ticket::default();
        let mut waiting = Waiting::new(self, Operation::Bi, &mut ticket);
        poll_fn(|cx| {
            let ready = self.with_state(|b, ready| {
                b.bi.accept(ready, &mut waiting.key, cx.waker())
                    .map(|stream| {
                        let header = stream.receive.header;
                        BidirectionalStream {
                            receive: self.receive(b, stream.receive.io, Some(header)),
                            send: self.send(b, stream.send, VarInt::ZERO, false, false),
                        }
                    })
            })?;
            ready.map(Ok)
        })
        .await
    }
    fn receive(
        &self,
        b: &mut SessionStreams<Layer<S>, Share<S>>,
        io: Reader<S>,
        header: Option<StreamHeader<Meta<S>>>,
    ) -> Receive<S> {
        if header.is_none()
            && let Some(flow) = &mut b.live.flow
        {
            flow.accounts
                .receiving(io.stream_id(), io.clone(), 0, None, false);
            b.live.wake_driver();
        }
        let id = io.stream_id();
        b.live.reads.insert(id, Some(End::new(io.clone())));
        Receive {
            streams: self.clone(),
            io,
            header,
            phase: ReadPhase::Open,
        }
    }
    fn send(
        &self,
        b: &mut SessionStreams<Layer<S>, Share<S>>,
        io: Writer<S>,
        head: VarInt,
        refused: bool,
        heading_pending: bool,
    ) -> Send<S> {
        let id = io.stream_id();
        if !refused
            && head != VarInt::ZERO
            && let Some(flow) = &mut b.live.flow
        {
            flow.accounts
                .sending(id, io.clone(), head.get(), heading_pending);
            b.live.wake_driver();
        }
        b.live.writes.insert(
            id,
            Some(Sending {
                end: End::new(io.clone()),
                prefix: self.resets.prefix(head),
                refused,
                waiting_credit: false,
            }),
        );
        Send {
            streams: self.clone(),
            io,
            head: self.resets.prefix(head).unwrap_or(VarInt::ZERO),
            phase: SendPhase::Open,
            asked: None,
            awaited: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    Open,
    End,
    Failed,
}

/// The application reader of one WebTransport data stream. Reads on
/// a locally opened stream wait for local establishment. Dropping the
/// reader early requests that the peer stop sending with application code zero.
#[must_use = "dropping this end abandons the unfinished stream direction"]
pub struct Receive<S: WebTransportConnection> {
    streams: SessionAddress<S>,
    io: Reader<S>,
    header: Option<StreamHeader<Meta<S>>>,
    phase: ReadPhase,
}

impl<S: WebTransportConnection> Unpin for Receive<S> {}
family_receiver!(impl [S:WebTransportConnection] for Receive<S>);
impl<S: WebTransportConnection> Receive<S> {
    /// The QUIC stream identifier.
    pub fn id(&self) -> StreamId {
        self.io.stream_id()
    }
    /// The peer's stream header, preserving each field's encoded width and
    /// metadata. The reply to a locally opened stream starts with payload.
    pub fn header(&self) -> Option<&StreamHeader<Meta<S>>> {
        self.header.as_ref()
    }
    /// Request a stop with this application code. With session flow control,
    /// already received data remains readable. Drop the reader to abandon it.
    /// A direction that is already closed needs no further action.
    ///
    /// # Errors
    ///
    /// [`StreamsEndedError`] if the session ended before this request.
    pub fn stop_sending(&mut self, code: StreamErrorCode) -> Result<(), StreamsEndedError> {
        if self.phase != ReadPhase::Open {
            return Ok(());
        }
        let id = self.id();
        let live = self.streams.on(|b| {
            if b.live.flow.is_some() {
                return true;
            }
            self.phase = ReadPhase::End;
            b.live.remove_read(id)
        })?;
        if live {
            // Outside the connection: the layer can wake a task at once.
            self.io.stop_sending(code.http_code());
        }
        Ok(())
    }
}

impl<S: WebTransportConnection> Read for Receive<S> {
    type Metadata = Meta<S>;
    type Error = StreamError<quic::ReceiveError<Layer<S>>>;
    fn poll_read<'v, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        out: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        host.get_pin_mut().get_mut().with_read(
            cx,
            !out.has_remaining_mut(),
            |seg: &nitori_io::ReadSegment<_>| seg.count.get(),
            |io, cx| {
                let view = Pin::new(io).view();
                <<Reader<S> as Receiver>::Family as Read>::poll_read(core::pin::pin!(view), cx, out)
            },
        )
    }
}

impl<S: WebTransportConnection> nitori_io::AtEnd for Receive<S>
where
    <Reader<S> as Receiver>::Family:
        nitori_io::AtEnd<RemainderError = quic::ReceiveError<Layer<S>>>,
{
    type RemainderError = StreamError<quic::ReceiveError<Layer<S>>>;

    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        host.get_pin_mut()
            .get_mut()
            .with_read(
                cx,
                false,
                |_| 0,
                |io, cx| {
                    let view = Pin::new(io).view();
                    <<Reader<S> as Receiver>::Family as nitori_io::AtEnd>::poll_at_end(
                        core::pin::pin!(view),
                        cx,
                    )
                    .map_ok(|eof| (!eof).then_some(()))
                },
            )
            .map_ok(|ready| ready.is_none())
    }
}

impl<S: WebTransportConnection> ReadChunk for Receive<S>
where
    <Reader<S> as Receiver>::Family: ReadChunk,
{
    type Chunk = <<Reader<S> as Receiver>::Family as ReadChunk>::Chunk;
    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        max: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        host.get_pin_mut().get_mut().with_read(
            cx,
            false,
            |seg: &nitori_io::ChunkSegment<Self::Chunk, _>| seg.chunk.remaining(),
            |io, cx| {
                let view = Pin::new(io).view();
                <<Reader<S> as Receiver>::Family as ReadChunk>::poll_read_chunk(
                    core::pin::pin!(view),
                    cx,
                    max,
                )
            },
        )
    }
}

impl<S: WebTransportConnection> Skip for Receive<S> {
    fn poll_skip<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        max: usize,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'v,
    {
        host.get_pin_mut().get_mut().with_read(
            cx,
            max == 0,
            |n| *n,
            |io, cx| {
                let view = Pin::new(io).view();
                <<Reader<S> as Receiver>::Family as Skip>::poll_skip(core::pin::pin!(view), cx, max)
            },
        )
    }
}

impl<S: WebTransportConnection> Drop for Receive<S> {
    fn drop(&mut self) {
        if self.phase == ReadPhase::Open {
            let id = self.id();
            if let Ok(Some(flow)) = self
                .streams
                .on(|b| b.live.remove_read(id).then_some(b.live.flow.is_some()))
            {
                let code = StreamErrorCode::new(0).http_code();
                if flow {
                    self.io.abort_reading(code)
                } else {
                    self.io.stop_sending(code)
                }
            }
        }
    }
}

/// Cloneable ownership of a WebTransport stream end. All owners retain the
/// same direction. Resume exclusive I/O after the other owners release it.
#[must_use = "the last owner releases the stream direction"]
pub struct SharedStream<T>(alloc::sync::Arc<T>);

impl<T> core::fmt::Debug for SharedStream<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedStream")
            .field("owners", &alloc::sync::Arc::strong_count(&self.0))
            .finish_non_exhaustive()
    }
}

impl<T> Clone for SharedStream<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<T> SharedStream<T> {
    /// Borrow the stream for I/O if this is the remaining owner.
    pub fn get_mut(&mut self) -> Option<&mut T> {
        alloc::sync::Arc::get_mut(&mut self.0)
    }
    /// Recover the original stream, retaining this owner on contention.
    pub fn into_exclusive(self) -> Result<T, Self> {
        alloc::sync::Arc::try_unwrap(self.0).map_err(Self)
    }
}
impl<T: nitori_sync::IsExclusive> nitori_sync::IsExclusive for SharedStream<T> {
    fn is_exclusive(&self) -> bool {
        alloc::sync::Arc::strong_count(&self.0) == 1 && self.0.is_exclusive()
    }
}
macro_rules! share_direction {
    ($end:ident) => {
        // Admission verifies exclusive QUIC ownership. The session retains
        // only its private termination and prefix machinery. All application
        // owners of the direction share this one count and one cursor.
        impl<S: WebTransportConnection> nitori_sync::IsExclusive for $end<S> {
            fn is_exclusive(&self) -> bool {
                true
            }
        }
        impl<S: WebTransportConnection, R> IntoShared<R> for $end<S>
        where
            SharedStream<Self>: nitori_sync::SatisfiesShare<R>,
        {
            type Shared = SharedStream<Self>;
            fn into_shared(self) -> Self::Shared {
                SharedStream(alloc::sync::Arc::new(self))
            }
        }
    };
}
share_direction!(Receive);
share_direction!(Send);

#[cfg(test)]
mod tests;
