//! The parts of a connection: what it is made of, declared for the driver,
//! and the driver they compose.
use alloc::vec::Vec;
use core::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use hatate_qpack::section::SectionPrefix;
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    composition,
    driver::{Driver, OperationView, ViewField},
    export_needs,
    id::Numbered,
    need::{Pos, View},
    nitori_hetero::{List, list, list_pat},
    part,
    structure::KeyAddress,
};

use crate::{
    clock::StoppedClock,
    config::{ConnectionChoices, ConnectionConfig},
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, SendGoawayError},
    head::{DecodeHeadError, Decoded},
    headers::Headers,
    peer::{__nitori_CallKind_PeerStream, PeerStream},
    qpack_table::{DecodeFailure, DecoderTable, HeadersFrame, QpackTables, SectionToken},
    quic::{QuicLayer, StreamId},
    request::{__nitori_CallKind_ReadRequestStart, ReadRequestStart},
    session::{
        __nitori_CallKind_Accept, __nitori_CallKind_AcceptRequests, __nitori_CallKind_Closer,
        __nitori_CallKind_LocalStreams, __nitori_CallKind_SendDecoderInstructions,
        __nitori_CallKind_SendEncoderInstructions, Accept, AcceptRequests, Closer, LocalStreams,
        SendDecoderInstructions, SendEncoderInstructions,
    },
    state::{Closing, DispatchedRequest, Incoming, LocalSide, PeerSide, Quic},
    structure::{
        __nitori_HandleRequest_ConnectionHandler, __nitori_HandleRequest_PeerHandler,
        __nitori_HandleRequest_RequestHandler, Connection, ConnectionHandler, ConnectionStart,
        PeerHandler, PeerUnidirectional, RequestHandler, RequestStream, WakePriority,
    },
};

#[derive(Numbered)]
pub struct CoreTag;

/// The part that holds the connection together: the layer, the streams of
/// both sides and how the connection ends.
pub(crate) struct Core<T>(PhantomData<fn() -> T>);

impl<T> Numbered for Core<T> {
    type Number = <CoreTag as Numbered>::Number;
}

#[derive(Numbered)]
pub struct QpackTag;

/// QPACK, as a part of the connection: the state of the encoder, and of the
/// decoder with its dynamic table.
pub(crate) struct Qpack<T>(PhantomData<fn() -> T>);

impl<T> Numbered for Qpack<T> {
    type Number = <QpackTag as Numbered>::Number;
}

part! {
    impl<T: ConnectionChoices, L> Part<L> for Core<T> {
        type Args = ();
        components [Connection<T>: [Quic<T::Layer>, Closing, PeerSide, LocalSide, Incoming<T::Layer>]];
        calls [
            Connection<T>: [
                LocalStreams<T>,
                SendEncoderInstructions<T>,
                SendDecoderInstructions<T>,
                Accept<T>,
                AcceptRequests<T>,
                Closer<T>
            ],
            PeerUnidirectional<T>: [PeerStream<T>],
            RequestStream<T>: [ReadRequestStart<T>]
        ];
    }
}

part! {
    impl<T: ConnectionChoices, L> Part<L> for Qpack<T> {
        type Args = ();
        components [Connection<T>: [QpackTables<T::EncoderPolicy>]];
    }
}

#[export_needs]
impl<T: ConnectionChoices, L: PartList<L>> Build<Core<T>, L, Connection<T>> for Quic<T::Layer> {
    fn build<P: Pos>(
        start: &mut ConnectionStart<T>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        // invariant: a connection is started once, with its layer.
        let layer = start.layer.take().expect("the layer is taken once");
        Quic::new(layer, start.role)
    }
}

#[export_needs]
impl<T: ConnectionChoices, L: PartList<L>> Component<Core<T>, L, Connection<T>> for Quic<T::Layer> {}

#[export_needs]
impl<T: ConnectionChoices, L: PartList<L>> Build<Qpack<T>, L, Connection<T>>
    for QpackTables<T::EncoderPolicy>
{
    fn build<P: Pos>(
        start: &mut ConnectionStart<T>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        // invariant: a connection is started once, with its QPACK configuration.
        let qpack = start
            .qpack
            .take()
            .expect("the QPACK configuration is taken once");
        QpackTables::new(qpack.encoder_table_capacity, qpack.encoder_policy)
    }
}

#[export_needs]
impl<T: ConnectionChoices, L: PartList<L>> Component<Qpack<T>, L, Connection<T>>
    for QpackTables<T::EncoderPolicy>
{
}

/// A component that starts empty, and has no behavior of its own.
macro_rules! empty_component {
    ($part:ident, $component:ty, $new:expr) => {
        #[export_needs]
        impl<T: ConnectionChoices, L: PartList<L>> Build<$part<T>, L, Connection<T>>
            for $component
        {
            fn build<P: Pos>(
                _: &mut ConnectionStart<T>,
                _: &(),
                _: &ArgsOf<L>,
                _: View<'_, Self::BuildNeeds, P>,
            ) -> Self {
                $new
            }
        }

        #[export_needs]
        impl<T: ConnectionChoices, L: PartList<L>> Component<$part<T>, L, Connection<T>>
            for $component
        {
        }
    };
}

empty_component!(Core, Closing, Closing::default());
empty_component!(Core, PeerSide, PeerSide::new());
empty_component!(Core, LocalSide, LocalSide::default());
empty_component!(Core, Incoming<T::Layer>, Incoming::new());

/// The composition of an HTTP/3 connection parameterized by `T`.
struct Http3<T>(PhantomData<fn() -> T>);

composition! {
    impl<T: ConnectionChoices> for Http3<T>: Connection<T>, StoppedClock, WakePriority;
    parts [Core<T>, Qpack<T>];
    views {
        ConnectionView for Connection<T>;
        PeerStreamView for PeerUnidirectional<T> under Connection<T> key StreamId;
        RequestStreamView for RequestStream<T> under Connection<T> key StreamId;
    }
    handlers [
        Connection<T>: ConnectionHandler<T>,
        PeerUnidirectional<T>: PeerHandler<T>,
        RequestStream<T>: RequestHandler<T>
    ];
    locators {}
    scoped {}
}
/// A connection: the driver of an HTTP/3 connection with type choices `T`,
/// which is a future that completes with how the connection ended.
///
/// The connection ends when its layer ends, which is
/// [`ConnectionEnd::LayerEnded`], or with an error: the layer is closed with
/// the code of the error ([RFC 9114 §8]), which is
/// [`ConnectionEnd::Failed`], or when the application closes it
/// ([`ConnectionEnd::Closed`]). The future is not polled again once it
/// completed; the connection keeps how it ended for the handles to read.
///
/// The application reaches the connection through handles: the host puts
/// the driver in a [`SharedState`](nitori_sync::SharedState) wrapper it
/// chooses, spawns a [`SharedConnectionDriver`] on a clone of the wrapper, and
/// gives the application a [`ConnectionHandle`] on another clone.
///
/// With the `std` feature the driver is `Send` when the layer, its streams,
/// the encoder policy, and the futures the layer's methods return are: the
/// driver holds those futures across its awaits.
///
/// [`ConnectionHandle`]: crate::ConnectionHandle
/// [`SharedConnectionDriver`]: crate::SharedConnectionDriver
/// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
pub struct ConnectionDriver<T: ConnectionChoices> {
    driver: Driver<Http3<T>>,
    role: Role,
    /// How the connection ended, once the future completed.
    end: Option<ConnectionEnd>,
    /// The wakers of the tasks of the application waiting for the connection
    /// to end, after the layer ended while they opened a request stream.
    opening: Vec<Waker>,
}

impl<T: ConnectionChoices> ConnectionDriver<T> {
    /// A connection of an endpoint in `role` on `layer` with default
    /// [`ConnectionConfig`], which opens its control and QPACK streams and
    /// accepts the peer's when first polled.
    pub fn new(layer: T::Layer, role: Role) -> Self
    where
        T::EncoderPolicy: Default,
    {
        Self::with_config(layer, role, ConnectionConfig::default())
    }

    /// A connection of an endpoint in `role` on `layer` with `config`.
    pub fn with_config(layer: T::Layer, role: Role, config: ConnectionConfig<T>) -> Self {
        Self {
            driver: Driver::new(
                StoppedClock,
                ConnectionStart::new(layer, role, config.qpack),
                list![(), ()],
                WakePriority::Ordinary,
            ),
            role,
            end: None,
            opening: Vec::new(),
        }
    }

    /// The role of this endpoint.
    pub(crate) const fn role(&self) -> Role {
        self.role
    }

    /// How the connection ended, if it did.
    pub(crate) const fn end(&self) -> Option<&ConnectionEnd> {
        self.end.as_ref()
    }

    /// Runs `op` on the root of the connection, or gives `None` when the
    /// driver cannot be entered: an earlier entry panicked.
    fn try_enter<O>(
        &mut self,
        op: impl for<'a> FnOnce(<Http3<T> as OperationView<Connection<T>>>::View<'a>) -> O,
    ) -> Option<O> {
        self.driver.operate(&KeyAddress::here(), op).ok().flatten()
    }

    /// Runs `op` on the root of the connection.
    ///
    /// # Panics
    ///
    /// When an earlier entry of the driver panicked: the connection is not
    /// used after that, and every operation of the handles says so
    /// ([`ConnectionHandle`](crate::ConnectionHandle)).
    fn enter<O>(
        &mut self,
        op: impl for<'a> FnOnce(<Http3<T> as OperationView<Connection<T>>>::View<'a>) -> O,
    ) -> O {
        // invariant: the root of a connection lives until the driver is
        // dropped, so the entry fails only after an earlier panic, which
        // the documentation of the handle makes the caller's to heed.
        self.try_enter(op).expect("the connection panicked earlier")
    }

    /// Reads a field of the peer's state.
    fn peer<R>(&mut self, read: impl FnOnce(&PeerSide) -> R) -> R {
        self.enter(|view| read(ViewField::<PeerSide>::field(&view)))
    }

    /// The identifier of the last GOAWAY frame the peer sent ([RFC 9114
    /// §5.2]), or `None` if it sent none.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn peer_goaway(&mut self) -> Option<GoawayId> {
        self.peer(|peer| peer.goaway)
    }

    /// The highest Push ID the peer allowed with MAX_PUSH_ID ([RFC 9114
    /// §7.2.7]), or `None` if it sent none.
    ///
    /// [RFC 9114 §7.2.7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7
    pub(crate) fn peer_max_push_id(&mut self) -> Option<hatate_wire::frame::PushId> {
        self.peer(|peer| peer.max_push_id)
    }

    /// Whether the peer's SETTINGS frame arrived.
    pub(crate) fn peer_settings_received(&mut self) -> bool {
        self.peer(|peer| peer.settings.is_some())
    }

    /// The peer's SETTINGS_MAX_FIELD_SECTION_SIZE, if its SETTINGS frame
    /// arrived and had one.
    pub(crate) fn peer_max_field_section_size(
        &mut self,
    ) -> Option<hatate_wire::settings::MaxFieldSectionSize> {
        self.peer(|peer| {
            peer.settings
                .as_ref()?
                .get::<hatate_wire::settings::MaxFieldSectionSize, _>()
                .copied()
        })
    }

    /// The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY, if its SETTINGS frame
    /// arrived and had one.
    pub(crate) fn peer_qpack_max_table_capacity(
        &mut self,
    ) -> Option<hatate_wire_qpack::QpackMaxTableCapacity> {
        self.peer(|peer| {
            peer.settings
                .as_ref()?
                .get::<hatate_wire_qpack::QpackMaxTableCapacity, _>()
                .copied()
        })
    }

    /// The peer's SETTINGS_QPACK_BLOCKED_STREAMS, if its SETTINGS frame
    /// arrived and had one.
    pub(crate) fn peer_qpack_blocked_streams(
        &mut self,
    ) -> Option<hatate_wire_qpack::QpackBlockedStreams> {
        self.peer(|peer| {
            peer.settings
                .as_ref()?
                .get::<hatate_wire_qpack::QpackBlockedStreams, _>()
                .copied()
        })
    }

    /// Has the connection send a GOAWAY frame with `id` on its control
    /// stream ([RFC 9114 §5.2]). A request on a stream the identifier names
    /// or lies below that is dispatched later is turned away when it is
    /// dispatched; one that was dispatched already may not be named.
    ///
    /// # Errors
    ///
    /// [`SendGoawayError`]: for the identifier, the requests dispatched to the
    /// application, or the connection having ended.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn send_goaway(&mut self, id: GoawayId) -> Result<(), SendGoawayError> {
        if let Some(end) = &self.end {
            return Err(ConnectionEndedError { end: end.clone() }.into());
        }
        self.enter(|view| {
            let list_pat![quic, local, incoming] =
                view.into_fields::<List![Quic<T::Layer>, LocalSide, Incoming<T::Layer>]>();
            let role = quic.role;
            // A client names a Push ID, and has no requests to turn away.
            let dispatched = if role == Role::Server {
                incoming.dispatched()
            } else {
                None
            };
            local.request_goaway(id, role, dispatched)?;
            Ok(())
        })
    }

    /// Records that the application closes the connection with `code`
    /// ([RFC 9114 §5.2], [RFC 9114 §8]): it ends with
    /// [`ConnectionEnd::Closed`] unless something else ended it first.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    pub(crate) fn close(&mut self, code: ErrorCode) -> Result<(), ConnectionEnd> {
        if let Some(end) = &self.end {
            return Err(end.clone());
        }
        self.record(|closing| closing.close(code));
        Ok(())
    }

    /// Fails the connection with `error`, as a call of the driver does,
    /// unless it ended or failed before. The failure is a rule of HTTP/3
    /// that the peer broke on a stream the application reads.
    pub(crate) fn fail(&mut self, error: ConnectionError) {
        if self.end.is_none() {
            self.record(|closing| closing.fail(error));
        }
    }

    /// Reads the field section of the stream `stream` with `decode` against
    /// the decoder's dynamic table, for a task of the application: the waker
    /// of `cx` is woken when the table has the entries the section
    /// requires, which it waits for, or when the connection ended.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    pub(crate) fn poll_decode_section<R>(
        &mut self,
        cx: &Context<'_>,
        stream: StreamId,
        decode: impl FnOnce(&DecoderTable) -> Result<Decoded<R>, DecodeHeadError>,
    ) -> Poll<Result<Result<R, DecodeFailure>, ConnectionEnd>> {
        if let Some(end) = &self.end {
            return Poll::Ready(Err(end.clone()));
        }
        self.enter(|view| {
            let list_pat![tables, closing] =
                view.into_fields::<List![QpackTables<T::EncoderPolicy>, Closing]>();
            tables.poll_decode(closing, cx, stream, decode)
        })
        .map(Ok)
    }

    /// Whether the dynamic table has the insertions that the section of the
    /// request stream `stream` with the prefix `prefix` requires: see
    /// [`QpackTables::poll_section_ready`]. A task waits for it without the
    /// rest of the section.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    pub(crate) fn poll_section_ready(
        &mut self,
        cx: &Context<'_>,
        stream: StreamId,
        prefix: SectionPrefix,
    ) -> Poll<Result<Result<(), DecodeFailure>, ConnectionEnd>> {
        if let Some(end) = &self.end {
            return Poll::Ready(Err(end.clone()));
        }
        self.enter(|view| {
            let list_pat![tables, _] =
                view.into_fields::<List![QpackTables<T::EncoderPolicy>, Closing]>();
            tables.poll_section_ready(cx, stream, prefix)
        })
        .map(Ok)
    }

    /// How many streams are blocked on the dynamic table now.
    #[cfg(test)]
    pub(crate) fn blocked_streams(&mut self) -> usize {
        self.enter(|view| {
            let list_pat![tables, _] =
                view.into_fields::<List![QpackTables<T::EncoderPolicy>, Closing]>();
            tables.blocked_streams()
        })
    }

    /// Tells the peer's encoder that the application stopped reading the
    /// request stream `stream` before the end of it, or that the peer reset
    /// it ([RFC 9204 §2.2.2.2]). It does nothing when the connection is
    /// ending or ended, which the peer's encoder is told of by the close; it
    /// is also called when the stream is dropped, so it does not panic when
    /// an earlier entry of the driver panicked.
    ///
    /// [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
    pub(crate) fn cancel_stream(&mut self, stream: StreamId) {
        if self.end.is_some() {
            return;
        }
        let _ = self.try_enter(|view| {
            let list_pat![tables, closing] =
                view.into_fields::<List![QpackTables<T::EncoderPolicy>, Closing]>();
            if closing.reason.is_none() {
                tables.cancel_stream(closing, stream);
            }
        });
    }

    /// Encodes `headers` for `stream` into a HEADERS frame against the
    /// connection's QPACK encoder table, returning `ConnectionEnded` without
    /// touching the table if the connection has already ended, or
    /// `PayloadTooLong` if the section exceeds the QUIC frame length limit.
    pub(crate) fn encode_headers(
        &mut self,
        stream: StreamId,
        headers: &Headers,
    ) -> Result<(HeadersFrame, Option<SectionToken>), EncodeHeadersError> {
        if let Some(end) = &self.end {
            return Err(EncodeHeadersError::ConnectionEnded(end.clone()));
        }
        self.enter(|view| {
            ViewField::<QpackTables<T::EncoderPolicy>>::into_field(view)
                .encode_headers(stream, headers)
        })
        .map_err(EncodeHeadersError::PayloadTooLong)
    }

    /// Rolls back an unacknowledged HEADERS section registered by
    /// [`encode_headers`](Self::encode_headers) if writing the frame failed or
    /// was cancelled. Safe to call after an earlier driver panic.
    pub(crate) fn rollback_headers(&mut self, stream: StreamId, token: SectionToken) {
        let _ = self.try_enter(|view| {
            ViewField::<QpackTables<T::EncoderPolicy>>::into_field(view)
                .encoder
                .rollback_outstanding(stream, token);
        });
    }

    fn record(&mut self, record: impl FnOnce(&mut Closing)) {
        self.enter(|view| record(ViewField::<Closing>::into_field(view)));
    }

    /// The request stream queued first, waiting for one, for a task of the
    /// application: its waker is woken when a stream is queued or the
    /// connection ended.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    pub(crate) fn poll_request(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<DispatchedRequest<T::Layer>, ConnectionEnd>> {
        if let Some(end) = &self.end {
            return Poll::Ready(Err(end.clone()));
        }
        self.enter(|view| ViewField::<Incoming<T::Layer>>::into_field(view).poll_next(cx))
            .map(Ok)
    }

    /// The layer to open a bidirectional stream for a request on, for a task
    /// of the application, which waits for the stream outside the
    /// connection ([`QuicLayer::open_bidirectional`]).
    ///
    /// # Errors
    ///
    /// [`RequestLayerError`]: the connection ended, or the peer sent GOAWAY.
    pub(crate) fn request_layer(&mut self) -> Result<T::Layer, RequestLayerError> {
        if let Some(end) = &self.end {
            return Err(RequestLayerError::Ended { end: end.clone() });
        }
        self.enter(|view| {
            let list_pat![quic, peer] = view.into_fields::<List![Quic<T::Layer>, PeerSide]>();
            if let Some(goaway) = peer.goaway {
                return Err(RequestLayerError::Goaway { goaway });
            }
            Ok(quic.layer.clone())
        })
    }

    /// How the connection ended, for a task of the application whose layer
    /// ended: the connection completes soon, and the waker of `cx` is woken
    /// then.
    pub(crate) fn poll_end(&mut self, cx: &Context<'_>) -> Poll<ConnectionEnd> {
        if let Some(end) = &self.end {
            return Poll::Ready(end.clone());
        }
        if !self.opening.iter().any(|waker| waker.will_wake(cx.waker())) {
            self.opening.push(cx.waker().clone());
        }
        Poll::Pending
    }

    /// Wakes the tasks waiting for the end of the connection ([`poll_end`]).
    ///
    /// [`poll_end`]: Self::poll_end
    pub(crate) fn wake_enders(&mut self) {
        for waker in self.opening.drain(..) {
            waker.wake();
        }
    }

    /// How the connection ended, once its closing call has settled it.
    fn take_end(&mut self) -> Option<ConnectionEnd> {
        self.enter(|view| ViewField::<Closing>::into_field(view).end.take())
    }

    /// Wakes the tasks of the application that wait for the connection: for
    /// a request, for the end of the layer, or for the table of QPACK.
    fn wake_applications(&mut self) {
        self.enter(|view| ViewField::<Incoming<T::Layer>>::into_field(view).wake_all());
        self.enter(|view| {
            ViewField::<QpackTables<T::EncoderPolicy>>::into_field(view).wake_blocked()
        });
        self.wake_enders();
    }

    /// Ends the connection, which nothing drives any more:
    /// [`ConnectionEnd::DriverDropped`]. The layer is closed with
    /// H3_INTERNAL_ERROR, and the tasks of the application that wait are
    /// woken to find the connection ended. Does nothing if the connection
    /// had ended, or if an earlier entry of the driver panicked: it is not
    /// used after that.
    pub(crate) fn abandon(&mut self) {
        if self.end.is_some() {
            return;
        }
        let closed = self.try_enter(|view| {
            ViewField::<Quic<T::Layer>>::into_field(view)
                .layer
                .close(ErrorCode::H3_INTERNAL_ERROR);
        });
        if closed.is_some() {
            self.end = Some(ConnectionEnd::DriverDropped);
            self.wake_applications();
        }
    }
}

/// Why encoding outgoing HEADERS into an HTTP/3 frame failed.
#[derive(Debug)]
pub(crate) enum EncodeHeadersError {
    /// The connection had already ended.
    ConnectionEnded(ConnectionEnd),
    /// The encoded section length exceeded the QUIC frame length limit.
    PayloadTooLong(u64),
}

/// Why a task of the application cannot open a request stream.
#[derive(Debug)]
pub(crate) enum RequestLayerError {
    /// The connection ended.
    Ended {
        /// How.
        end: ConnectionEnd,
    },
    /// The peer sent a GOAWAY frame.
    Goaway {
        /// The identifier of the last one.
        goaway: GoawayId,
    },
}

#[cfg(test)]
impl<T: ConnectionChoices> ConnectionDriver<T> {
    /// The request stream queued first, without waiting, as the application
    /// takes it over.
    pub(crate) fn take_request(&mut self) -> Option<DispatchedRequest<T::Layer>> {
        match self.poll_request(&mut Context::from_waker(core::task::Waker::noop())) {
            Poll::Ready(Ok(request)) => Some(request),
            Poll::Ready(Err(_)) | Poll::Pending => None,
        }
    }

    /// Whether the node of the request stream `id` is in the tree.
    pub(crate) fn request_node_live(&mut self, id: StreamId) -> bool {
        let at = KeyAddress::<Connection<T>, Connection<T>>::child::<RequestStream<T>, _>(id);
        self.driver.operate(&at, |_| ()).unwrap().is_some()
    }
}

impl<T: ConnectionChoices> Future for ConnectionDriver<T> {
    type Output = ConnectionEnd;

    /// Drives the connection, and completes once it ended.
    ///
    /// # Panics
    ///
    /// When polled again after it completed.
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ConnectionEnd> {
        assert!(
            self.end.is_none(),
            "a connection is not polled after it ended"
        );
        // invariant: nothing ends the root of the tree, so the driver is
        // pending until an earlier poll panicked, which unwinds the caller.
        let Poll::Pending = Pin::new(&mut self.driver).poll(cx) else {
            unreachable!("the root of a connection does not end")
        };
        match self.take_end() {
            Some(end) => {
                self.end = Some(end.clone());
                self.wake_applications();
                Poll::Ready(end)
            }
            None => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::{
        pin::Pin,
        task::{Context, Poll, Waker},
    };

    use hatate_wire::error_code::ErrorCode;

    use super::*;
    use crate::{
        config::LayerChoices,
        quic::SendStream,
        test_support::{MemoryLayer, MemorySendStream, memory_layers},
    };

    type Choices = LayerChoices<MemoryLayer>;

    fn settle(driver: &mut ConnectionDriver<Choices>) {
        for _ in 0..30 {
            let polled = Pin::new(&mut *driver).poll(&mut Context::from_waker(Waker::noop()));
            assert_eq!(polled, Poll::Pending, "the connection goes on");
        }
    }

    /// Whether the node of the peer's stream `stream` is in the tree.
    fn live(driver: &mut ConnectionDriver<Choices>, stream: &MemorySendStream) -> bool {
        let at = KeyAddress::<Connection<Choices>, Connection<Choices>>::child::<
            PeerUnidirectional<Choices>,
            _,
        >(stream.stream_id());
        driver.driver.operate(&at, |_| ()).unwrap().is_some()
    }

    #[test]
    fn the_nodes_of_streams_that_are_done_with_end() {
        const STREAMS: usize = 64;
        let (client, server) = memory_layers();
        let mut driver = ConnectionDriver::<Choices>::new(server, Role::Server);
        // The control stream of the peer is read as long as the connection
        // lasts.
        let control = client.open_unidirectional();
        control.write(&[0x00, 0x04, 0x00]);
        let streams: Vec<MemorySendStream> =
            (0..STREAMS).map(|_| client.open_unidirectional()).collect();
        settle(&mut driver);
        // Nothing of a type has arrived: every stream keeps its node.
        assert!(streams.iter().all(|stream| live(&mut driver, stream)));

        // Unknown types are stopped, and a stream that ends before its type
        // is no error: each of them is done with.
        for (index, stream) in streams.iter().enumerate() {
            if index % 2 == 0 {
                stream.write(&[0x2a, b'a']);
            } else {
                stream.end();
            }
        }
        settle(&mut driver);
        for (index, stream) in streams.iter().enumerate() {
            assert!(
                !live(&mut driver, stream),
                "the node of stream {index} ended"
            );
            if index % 2 == 0 {
                assert_eq!(stream.stopped(), Some(ErrorCode::H3_STREAM_CREATION_ERROR));
            }
        }
        assert!(
            live(&mut driver, &control),
            "the control stream is still read"
        );
        assert!(driver.peer_settings_received());
    }
}
