//! The components of the connection node: what is shared among its calls
//! and the nodes below it.
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    vec::Vec,
};

mod arrivals;
mod request_ends;
use core::task::{Context, Poll, Waker};

use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{GoawayId, PushId},
    settings::set::Settings,
    stream::{FrameStream, kind::RequestStreamKind},
};
use nitori_codec::staged::MapIo as _;
use nitori_driver::id::Numbered;

use crate::{
    ConnectionComposition, LayerOf,
    codeless::StoppedOnDrop,
    error::{ConnectionEnd, ConnectionError, SendGoawayError},
    origins::CounterOf,
    protocol::{SettingList, StreamSide, request_ends::RequestEnds as _, streams::Wires},
    quic::{Metadata, QuicLayer, ResetStream as _, StreamId},
    request_record::RequestRecord,
    wakes::Wakes,
};

#[derive(Numbered)]
pub struct QuicTag;

/// The layer of QUIC the connection runs on, and the role of this endpoint.
///
/// External callers cannot access the underlying QUIC layer via `Ref<Quic<Y>>`:
///
/// ```compile_fail,E0624
/// use std::{cell::RefCell, rc::Rc};
/// use hatate_connection::{
///     ConnectionDriver, ConnectionHandle, LayerChoices,
///     driver_declarations::Quic,
///     test_support::MemoryLayer,
/// };
/// use nitori_driver::need::Ref;
///
/// type Shared = Rc<RefCell<ConnectionDriver<LayerChoices<MemoryLayer>>>>;
/// fn leak(handle: &ConnectionHandle<Shared>) {
///     handle.lend_connection::<Ref<Quic<MemoryLayer>>, (), _>(|loan| {
///         if let hatate_connection::ConnectionLoan::Live(quic) = loan {
///             let _ = quic.layer();
///         }
///     });
/// }
/// ```
pub struct Quic<Y> {
    pub(crate) layer: Y,
    pub(crate) role: Role,
}

impl<Y> Numbered for Quic<Y> {
    type Number = <QuicTag as Numbered>::Number;
}

impl<Y> Quic<Y> {
    pub(crate) const fn new(layer: Y, role: Role) -> Self {
        Self { layer, role }
    }

    /// The layer of QUIC the connection runs on, for crate-internal operations.
    pub(crate) const fn layer(&self) -> &Y {
        &self.layer
    }

    /// The layer of QUIC the connection runs on, for driver-internal calls of
    /// extension parts that hold `Mut<Quic<Y>>`; not stable.
    #[doc(hidden)]
    pub const fn layer_mut(&mut self) -> &Y {
        &self.layer
    }

    /// The role of this endpoint. For the driver parts of extensions; not
    /// stable.
    #[doc(hidden)]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// The datagram frame limits of the layer, `None` if the peer takes no
    /// datagrams. For extensions; not stable.
    ///
    /// # Errors
    ///
    /// The layer has ended.
    #[doc(hidden)]
    pub fn datagram_frame_limits(
        &self,
    ) -> Result<Option<crate::quic::DatagramFrameLimits>, Y::Error>
    where
        Y: crate::quic::DatagramLayer,
    {
        self.layer.datagram_frame_limits()
    }

    /// Whether the peer advertised `reset_stream_at`. For extensions; not
    /// stable.
    ///
    /// # Errors
    ///
    /// The layer has ended.
    #[doc(hidden)]
    pub fn peer_advertises_reset_stream_at(&self) -> Result<bool, Y::Error>
    where
        Y: crate::quic::ResetStreamAtLayer,
    {
        self.layer.peer_advertises_reset_stream_at()
    }
}

/// Why the connection is closed: the failure that ended it, or the
/// application closing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CloseReason {
    /// A failure of the connection.
    Failure(ConnectionError),
    /// The application closed the connection with the code.
    Application(ErrorCode),
}

/// What ends the connection: the first reason to close it, and the call
/// waiting for one, and how the connection ended once the closing call has
/// settled it.
#[derive(Debug, Default, Numbered)]
pub struct Closing {
    pub(crate) reason: Option<CloseReason>,
    /// How the connection ended, which the driver takes to complete with.
    pub(crate) end: Option<ConnectionEnd>,
    waker: Option<Waker>,
    wakes: Wakes,
}

impl Closing {
    pub(crate) fn new(wakes: Wakes) -> Self {
        Self {
            wakes,
            ..Self::default()
        }
    }

    pub(crate) const fn wakes_mut(&mut self) -> &mut Wakes {
        &mut self.wakes
    }

    /// Records the failure that ends the connection, unless an earlier
    /// reason does, and wakes the call that closes the layer. For the driver
    /// parts of extensions; not stable.
    #[doc(hidden)]
    pub fn fail(&mut self, error: ConnectionError) {
        self.record(CloseReason::Failure(error));
    }

    /// Records that the application closes the connection with `code`,
    /// unless an earlier reason ends it, and wakes the call that closes the
    /// layer.
    pub(crate) fn close(&mut self, code: ErrorCode) {
        self.record(CloseReason::Application(code));
    }

    fn record(&mut self, reason: CloseReason) {
        if self.reason.is_none() {
            self.reason = Some(reason);
        }
        if let Some(waker) = self.waker.take() {
            self.wakes.wake_call(waker);
        }
    }

    /// Waits for a reason to close: `Ready` with it once there is one.
    pub(crate) fn poll_reason(&mut self, cx: &mut Context<'_>) -> Poll<CloseReason> {
        if let Some(reason) = &self.reason {
            return Poll::Ready(reason.clone());
        }
        self.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Numbered)]
pub struct PeerSideTag;

/// What the peer's control stream and QPACK streams have given so far.
pub struct PeerSide<T: crate::ConnectionComposition> {
    pub(crate) control: bool,
    pub(crate) qpack_encoder: bool,
    pub(crate) qpack_decoder: bool,
    pub(crate) received: PeerSummary<T>,
    /// The wakers of the tasks waiting for the peer's SETTINGS frame: one for
    /// each task, and so no more than there are tasks.
    settings_wakers: Vec<Waker>,
    wakes: Wakes,
}

impl<T: crate::ConnectionComposition> Numbered for PeerSide<T> {
    type Number = <PeerSideTag as Numbered>::Number;
}

impl<T: crate::ConnectionComposition> PeerSide<T> {
    /// The settings in the peer's SETTINGS frame, or `None` until the frame
    /// has arrived. For the driver parts of extensions; not stable.
    #[doc(hidden)]
    pub const fn settings(&self) -> Option<&Settings<SettingList<T>>> {
        self.received.settings()
    }

    pub(crate) fn new(wakes: Wakes) -> Self {
        Self {
            wakes,
            control: false,
            qpack_encoder: false,
            qpack_decoder: false,
            received: PeerSummary::empty(),
            settings_wakers: Vec::new(),
        }
    }

    /// Borrows the peer's recorded settings and identifiers as a [`PeerView`].
    pub(crate) fn view(&self) -> PeerView<'_, T> {
        self.received.view()
    }

    pub(crate) const fn wakes_mut(&mut self) -> &mut Wakes {
        &mut self.wakes
    }

    /// Extracts the peer's settings and identifiers to keep outside the tree
    /// after it ends.
    pub(crate) fn take_summary(&mut self) -> PeerSummary<T> {
        core::mem::replace(&mut self.received, PeerSummary::empty())
    }

    /// Notes that the task of `waker` waits for the peer's SETTINGS frame,
    /// unless it is noted already.
    pub(crate) fn keep_settings_waker(&mut self, waker: &Waker) {
        if !self
            .settings_wakers
            .iter()
            .any(|kept| kept.will_wake(waker))
        {
            self.settings_wakers.push(waker.clone());
        }
    }

    /// Wakes the tasks waiting for the peer's SETTINGS frame, to look again:
    /// the frame arrived or the connection ended. Each wake costs as much as
    /// there are tasks waiting, which no more than the tasks of the
    /// application are; a task that dropped its wait leaves its waker until
    /// the next wake.
    pub(crate) fn wake_settings_waiters(&mut self) {
        self.wakes.wake_all(self.settings_wakers.drain(..));
    }
}

impl<T: crate::ConnectionComposition> Drop for PeerSide<T> {
    fn drop(&mut self) {
        self.wake_settings_waiters();
    }
}

type Marks<T> = Metadata<Layer<T>>;

/// The peer's latest validated control frames, borrowed together.
pub struct PeerControl<'a, M> {
    /// Original header and recognized setting parameters.
    pub settings: Option<&'a ReceivedSettings<M>>,
    /// Most recent valid GOAWAY.
    pub goaway: Option<&'a ReceivedControlId<hatate_wire::frame::GoawayFrameType, GoawayId, M>>,
    /// Most recent valid MAX_PUSH_ID.
    pub max_push_id:
        Option<&'a ReceivedControlId<hatate_wire::frame::MaxPushIdFrameType, PushId, M>>,
}

/// The accepted SETTINGS frame, excluding ignored parameters.
pub struct ReceivedSettings<M> {
    /// The original frame header.
    pub header: crate::FrameHeader<hatate_wire::frame::SettingsFrameType, M>,
    /// Only recognized settings, in arrival order.
    pub parameters: Vec<hatate_wire::settings::codec::SettingParameter<M>>,
}

/// One identifier carried in a control frame.
pub struct ReceivedControlId<T, I, M> {
    /// The original frame header.
    pub header: crate::FrameHeader<T, M>,
    /// The identifier with its original encoding width and metadata.
    pub id: nitori_io::Value<sakuya_var_int::VarIntField<I>, M>,
}

pub(crate) struct AcceptedSettings<T: ConnectionComposition> {
    pub(crate) values: Settings<SettingList<T>>,
    pub(crate) original: ReceivedSettings<Marks<T>>,
    pub(crate) goaway:
        Option<ReceivedControlId<hatate_wire::frame::GoawayFrameType, GoawayId, Marks<T>>>,
    pub(crate) max_push_id:
        Option<ReceivedControlId<hatate_wire::frame::MaxPushIdFrameType, PushId, Marks<T>>>,
}

pub(crate) struct PeerView<'a, T: ConnectionComposition> {
    pub(crate) settings: Option<&'a Settings<SettingList<T>>>,
    pub(crate) goaway: Option<GoawayId>,
    pub(crate) max_push_id: Option<PushId>,
    pub(crate) control: PeerControl<'a, Marks<T>>,
}

pub(crate) struct PeerSummary<T: ConnectionComposition> {
    pub(crate) settings: Option<Box<AcceptedSettings<T>>>,
}

impl<T: ConnectionComposition> PeerSummary<T> {
    pub(crate) const fn empty() -> Self {
        Self { settings: None }
    }

    pub(crate) const fn settings(&self) -> Option<&Settings<SettingList<T>>> {
        match self.settings.as_ref() {
            Some(s) => Some(&s.values),
            None => None,
        }
    }

    pub(crate) fn after_settings(&mut self) -> &mut AcceptedSettings<T> {
        self.settings
            .as_deref_mut()
            .expect("a control stream starts with SETTINGS")
    }

    pub(crate) fn view(&self) -> PeerView<'_, T> {
        let accepted = self.settings.as_deref();
        let goaway = accepted.and_then(|v| v.goaway.as_ref());
        let max_push_id = accepted.and_then(|v| v.max_push_id.as_ref());
        PeerView {
            settings: self.settings(),
            goaway: goaway.map(|v| v.id.value.get()),
            max_push_id: max_push_id.map(|v| v.id.value.get()),
            control: PeerControl {
                settings: accepted.map(|v| &v.original),
                goaway,
                max_push_id,
            },
        }
    }
}

/// Which of this endpoint's local unidirectional critical streams have been
/// opened so far, enforcing the strict opening order: control stream, then
/// QPACK encoder stream, then QPACK decoder stream.
#[derive(Debug)]
enum LocalStreamStage {
    /// The control stream is yet to be opened; the encoder and decoder stream
    /// tasks wait if polled.
    OpeningControl {
        encoder_waker: Option<Waker>,
        decoder_waker: Option<Waker>,
    },
    /// The control stream is open; the QPACK encoder stream is yet to be
    /// opened, and the decoder stream task waits.
    OpeningEncoder { decoder_waker: Option<Waker> },
    /// The control stream and the QPACK encoder stream are open; the QPACK
    /// decoder stream may be opened.
    Opened,
}

impl Default for LocalStreamStage {
    fn default() -> Self {
        Self::OpeningControl {
            encoder_waker: None,
            decoder_waker: None,
        }
    }
}

/// What this endpoint is asked to send on its control stream after its
/// SETTINGS: the GOAWAY frame asked for last, which is the only one that is
/// sent, since an identifier only ever lowers. It also orders the opening of
/// this endpoint's unidirectional streams: control stream first, then QPACK
/// encoder stream, then QPACK decoder stream.
#[derive(Debug, Default, Numbered)]
pub struct LocalSide {
    /// The identifier asked for last.
    requested: Option<GoawayId>,
    /// Whether the frame for `requested` is yet to be sent.
    unsent: bool,
    waker: Option<Waker>,
    /// Opening progress of local unidirectional critical streams.
    stream_stage: LocalStreamStage,
    wakes: Wakes,
}

impl LocalSide {
    pub(crate) fn new(wakes: Wakes) -> Self {
        Self {
            wakes,
            ..Self::default()
        }
    }

    pub(crate) const fn wakes_mut(&mut self) -> &mut Wakes {
        &mut self.wakes
    }

    /// Whether this endpoint's SETTINGS frame was sent: its control stream
    /// is open, and the frame is the first written to it. For the driver
    /// parts of extensions; not stable.
    #[doc(hidden)]
    pub const fn settings_sent(&self) -> bool {
        !matches!(self.stream_stage, LocalStreamStage::OpeningControl { .. })
    }

    /// Asks for a GOAWAY frame with `id` ([RFC 9114 §5.2]), by an endpoint
    /// in `role`. A frame asked for before the previous one was sent
    /// replaces it.
    ///
    /// # Errors
    ///
    /// [`SendGoawayError::NotRequestStream`] for a server naming a stream
    /// that is not a client-initiated bidirectional one,
    /// [`SendGoawayError::Increased`] for an identifier above the one asked
    /// for before, [`SendGoawayError::Accepted`] for one that does not lie
    /// above the stream of a request that was dispatched to the application,
    /// `accepted` being the highest such stream.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn request_goaway(
        &mut self,
        id: GoawayId,
        role: Role,
        accepted: Option<StreamId>,
    ) -> Result<(), SendGoawayError> {
        if role == Role::Server && id.get().get() % 4 != 0 {
            return Err(SendGoawayError::NotRequestStream { id });
        }
        if let Some(previous) = self.requested
            && id.get().get() > previous.get().get()
        {
            return Err(SendGoawayError::Increased {
                previous,
                requested: id,
            });
        }
        if let Some(accepted) = accepted
            && id.get().get() <= accepted.get().get()
        {
            return Err(SendGoawayError::Accepted { id, accepted });
        }
        self.requested = Some(id);
        self.unsent = true;
        if let Some(waker) = self.waker.take() {
            self.wakes.wake_call(waker);
        }
        Ok(())
    }

    /// The GOAWAY frame to send next, waiting for one.
    pub(crate) fn poll_goaway(&mut self, cx: &mut Context<'_>) -> Poll<GoawayId> {
        match self.requested {
            Some(id) if self.unsent => {
                self.unsent = false;
                Poll::Ready(id)
            }
            _ => {
                self.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl LocalSide {
    /// Records that the control stream is open and wakes the task that opens
    /// the QPACK encoder stream.
    pub(crate) fn open_control_stream(&mut self) {
        let prev = core::mem::replace(&mut self.stream_stage, LocalStreamStage::Opened);
        match prev {
            LocalStreamStage::OpeningControl {
                encoder_waker,
                decoder_waker,
            } => {
                self.stream_stage = LocalStreamStage::OpeningEncoder { decoder_waker };
                if let Some(waker) = encoder_waker {
                    self.wakes.wake_call(waker);
                }
            }
            other => {
                self.stream_stage = other;
                debug_assert!(false, "open_control_stream called out of phase");
            }
        }
    }

    /// Waits for the control stream to be open before opening the QPACK encoder
    /// stream.
    pub(crate) fn poll_control_stream_open(&mut self, cx: &Context<'_>) -> Poll<()> {
        match &mut self.stream_stage {
            LocalStreamStage::OpeningControl { encoder_waker, .. } => {
                *encoder_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            LocalStreamStage::OpeningEncoder { .. } | LocalStreamStage::Opened => Poll::Ready(()),
        }
    }

    /// Records that the QPACK encoder stream is open and wakes the task that
    /// opens the QPACK decoder stream.
    pub(crate) fn open_encoder_stream(&mut self) {
        let prev = core::mem::replace(&mut self.stream_stage, LocalStreamStage::Opened);
        match prev {
            LocalStreamStage::OpeningEncoder { decoder_waker } => {
                if let Some(waker) = decoder_waker {
                    self.wakes.wake_call(waker);
                }
            }
            other => {
                self.stream_stage = other;
                debug_assert!(false, "open_encoder_stream called out of phase");
            }
        }
    }

    /// Waits for the control stream and the QPACK encoder stream to be open
    /// before opening the QPACK decoder stream.
    pub(crate) fn poll_encoder_stream_open(&mut self, cx: &Context<'_>) -> Poll<()> {
        match &mut self.stream_stage {
            LocalStreamStage::OpeningControl { decoder_waker, .. }
            | LocalStreamStage::OpeningEncoder { decoder_waker } => {
                *decoder_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            LocalStreamStage::Opened => Poll::Ready(()),
        }
    }
}

impl LocalSide {
    /// Whether a request on the stream `id` is to be turned away: the GOAWAY
    /// frame asked for last, if any, says the requests on its stream and
    /// those above were not and will not be processed ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn rejects(&self, id: StreamId) -> bool {
        self.requested
            .is_some_and(|goaway| id.get().get() >= goaway.get().get())
    }
}

use request_ends::EndsOf;
pub(crate) use request_ends::{KeptRequestEnd, KeptRequestEnds};
pub use request_ends::{RequestReceiveEnd, RequestSendEnd};

/// The QUIC layer and optional receive position selected by this connection.
pub(crate) type Layer<T> = LayerOf<<T as ConnectionComposition>::Choices>;
pub(crate) type PositionOf<T> = CounterOf<<T as ConnectionComposition>::Choices>;

/// The receiving end of a request stream that the dispatch reads.
type DispatchedIo<T> = StoppedOnDrop<<Layer<T> as QuicLayer>::ReceiveStream, PositionOf<T>>;
/// The receiving end of a request stream that a reader reads.
pub(crate) type RequestIo<T> = StoppedOnDrop<RequestReceiveEnd<T>, PositionOf<T>>;

/// The frames of a request stream, at the first frame that the dispatch of the
/// stream read: its type and its Length, not its payload. The receiving end
/// stops the peer when it is dropped.
pub(crate) type DispatchedFrames<T> =
    FrameStream<Wires<T>, RequestStreamKind, DispatchedIo<T>, Metadata<Layer<T>>>;

/// The frames of a request stream as a reader reads them.
pub(crate) type RequestFrames<T> =
    FrameStream<Wires<T>, RequestStreamKind, RequestIo<T>, Metadata<Layer<T>>>;

/// A request that the application takes over.
pub(crate) struct AcceptedRequest<T: ConnectionComposition> {
    /// The identifier of the stream.
    pub(crate) id: StreamId,
    /// The frames of the stream ([`DispatchedRequest::frames`]).
    pub(crate) frames: RequestFrames<T>,
    /// The sending end of the stream.
    pub(crate) send: RequestSendEnd<T>,
    /// What the reader and the writer of the request share.
    pub(crate) request: RequestRecord,
}

/// A request stream the connection dispatched: what the application takes
/// over, or what is turned away.
pub(crate) struct DispatchedRequest<T: ConnectionComposition> {
    /// The identifier of the stream.
    pub(crate) id: StreamId,
    /// The frames of the stream, at the first frame whose type is one of a
    /// request stream. Its payload is not read: the application's reader
    /// reads the frames from there.
    pub(crate) frames: DispatchedFrames<T>,
    /// The sending end of the stream.
    pub(crate) send: <Layer<T> as QuicLayer>::SendStream,
}

impl<T: ConnectionComposition> DispatchedRequest<T> {
    /// Hands the request over to the application, and gives what the
    /// connection keeps of its ends.
    pub(crate) fn accept(self) -> (AcceptedRequest<T>, KeptRequestEnds<T>) {
        let Self { id, frames, send } = self;
        let (send, kept_send) = EndsOf::<T>::send(send);
        let mut kept_receive = None;
        let frames = frames.map_io(|io| {
            io.map_stream(|receive| {
                let (receive, kept) = EndsOf::<T>::receive(receive);
                kept_receive = kept;
                receive
            })
        });
        let kept = KeptRequestEnds::new(kept_receive, kept_send);
        let request = AcceptedRequest {
            id,
            frames,
            send,
            request: RequestRecord::new(),
        };
        (request, kept)
    }

    /// Turns the request away as one that was not processed, so that the
    /// client may send it again elsewhere: the stream is stopped and reset
    /// with H3_REQUEST_REJECTED ([RFC 9114 §4.1.1]).
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    pub(crate) fn reject(self) {
        let Self {
            frames, mut send, ..
        } = self;
        frames.into_io().stop(ErrorCode::H3_REQUEST_REJECTED);
        send.reset(ErrorCode::H3_REQUEST_REJECTED);
    }
}

#[derive(Numbered)]
pub struct IncomingTag;

/// How many requests the queue keeps room for once the application took all of
/// them.
const KEPT_ROOM: usize = 8;

/// The request streams that were dispatched and that the application has not
/// taken over, and the wakers of the tasks of the application waiting for
/// one. A stream is queued once its first frame is read, which is when it is
/// dispatched, so the number queued is limited by the streams the peer may
/// open. The composition `T` selects the receive state kept with each stream.
pub struct Incoming<T: ConnectionComposition> {
    // Only a composition buffering early arrivals needs to distinguish a
    // gap from a stream it will never hand over. Allocate on the first open.
    arrivals: Option<Box<arrivals::Arrivals>>,
    queue: VecDeque<DispatchedRequest<T>>,
    /// The wakers of the tasks waiting for a request: one for each task, and
    /// so no more than there are tasks.
    wakers: Vec<Waker>,
    /// The highest stream of a request that was queued, if one was: the
    /// application has taken it, or it waits to be taken.
    dispatched: Option<StreamId>,
    /// What the connection keeps of the ends of the requests that the
    /// application holds, while a side of them is open.
    held: BTreeMap<StreamId, KeptRequestEnds<T>>,
    wakes: Wakes,
}

impl<T: ConnectionComposition> Numbered for Incoming<T> {
    type Number = <IncomingTag as Numbered>::Number;
}

impl<T: ConnectionComposition> Incoming<T> {
    pub(crate) const fn new(wakes: Wakes) -> Self {
        Self {
            wakes,
            queue: VecDeque::new(),
            wakers: Vec::new(),
            dispatched: None,
            held: BTreeMap::new(),
            arrivals: None,
        }
    }

    pub(crate) fn opened(&mut self, stream: StreamId) {
        if crate::ConnectionDriver::<T>::TRACKS {
            self.arrivals.get_or_insert_default().opened(stream);
        }
    }

    pub(crate) fn retire(&mut self, stream: StreamId) {
        if crate::ConnectionDriver::<T>::TRACKS {
            self.arrivals.get_or_insert_default().retire(stream);
        }
    }

    /// Whether this client-initiated bidirectional stream can still be
    /// handed to the server application. Only used by tracking parts.
    #[doc(hidden)]
    pub fn may_arrive(&self, stream: StreamId) -> bool {
        self.arrivals.as_ref().is_none_or(|p| p.may_arrive(stream))
    }

    /// A stream already open at QUIC that has not yet been ruled out
    /// or taken over by the application.
    #[doc(hidden)]
    pub fn pending(&self, stream: StreamId) -> bool {
        self.arrivals.as_ref().is_some_and(|p| p.pending(stream))
    }

    /// Keeps the shares of the ends of a request that the application took.
    pub(crate) fn hold(&mut self, stream: StreamId, ends: KeptRequestEnds<T>) {
        if !ends.is_empty() {
            self.held.insert(stream, ends);
        }
    }

    /// Takes out what is kept of a side of a request, if anything.
    pub(crate) fn let_go(
        &mut self,
        stream: StreamId,
        side: StreamSide,
    ) -> Option<KeptRequestEnd<T>> {
        let Entry::Occupied(mut held) = self.held.entry(stream) else {
            return None;
        };
        let end = held.get_mut().take(side);
        if held.get().is_empty() {
            held.remove();
        }
        end
    }

    /// Whether the reading of a request that the application holds is over,
    /// though its side was not closed: the application reads the stream
    /// itself. For the driver parts of extensions; not stable.
    #[doc(hidden)]
    pub fn reading_ended(&self, stream: StreamId) -> bool {
        self.held
            .get(&stream)
            .is_some_and(KeptRequestEnds::reading_ended)
    }

    /// The highest stream of a request that was dispatched, if one was: it
    /// waits for the application to take it, or the application took it.
    pub(crate) const fn dispatched(&self) -> Option<StreamId> {
        self.dispatched
    }

    /// Queues a request stream, and wakes the tasks waiting for one: each looks
    /// again, and the first takes it.
    pub(crate) fn push(&mut self, request: DispatchedRequest<T>) {
        self.dispatched = self.dispatched.max(Some(request.id));
        self.queue.push_back(request);
        self.wake_all();
    }

    /// Wakes the tasks waiting for a request, to look again or for the
    /// connection ended. Each wake costs as much as there are tasks waiting,
    /// which no more than the tasks of the application are; a task that
    /// dropped its wait leaves its waker until the next wake.
    pub(crate) fn wake_all(&mut self) {
        self.wakes.wake_all(self.wakers.drain(..));
    }

    pub(crate) const fn wakes_mut(&mut self) -> &mut Wakes {
        &mut self.wakes
    }

    /// Whether the request stream `stream` waits in the queue for the
    /// application to take it over. For the driver parts of extensions;
    /// not stable.
    #[doc(hidden)]
    pub fn holds(&self, stream: StreamId) -> bool {
        self.queue.iter().any(|request| request.id == stream)
    }

    /// How many requests the queue has room for.
    #[cfg(test)]
    pub(crate) fn room(&self) -> usize {
        self.queue.capacity()
    }

    /// The request that was queued first, waiting for one. Any number of
    /// tasks may wait: each is woken when a request is queued.
    pub(crate) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<DispatchedRequest<T>> {
        match self.queue.pop_front() {
            Some(request) => {
                if self.queue.is_empty() {
                    self.queue.shrink_to(KEPT_ROOM);
                }
                self.retire(request.id);
                Poll::Ready(request)
            }
            None => {
                if !self.wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
                    self.wakers.push(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }
}

impl<T: ConnectionComposition> Drop for Incoming<T> {
    fn drop(&mut self) {
        self.wake_all();
    }
}
