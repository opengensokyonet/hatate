//! The parts of a connection: what it is made of, declared for the driver,
//! and the driver they compose.
use core::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::GoawayId,
    settings::{Setting, UnknownSetting},
};

use nitori_driver::{
    call::{Composition, PartsOf, RootOf},
    component::{ArgsOf, Build, Component, Part, PartList},
    composition,
    driver::{Driver, Lend, Lent},
    export_needs,
    id::Numbered,
    need::{Mut, Need, Pos, View},
    nitori_hetero::{List, list, list_pat},
    part,
    structure::{KeyAddress, NodeKind},
};

use crate::{
    ConnectionComposition, LayerOf,
    clock::StoppedClock,
    config::{ConnectionConfig, ReservedValuePolicyOf},
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, SendGoawayError},
    peer::{__nitori_CallKind_PeerStream, PeerStream},
    protocol::{
        PartDriverArgs, PartListStart, PartLocals, SettingList, StartedParts, TrackRequestStreams,
        start_parts,
        streams::{NotRequest, StreamReady},
    },
    qpack_table::{QpackTables, QpackTablesOf},
    quic::StreamId,
    request::{__nitori_CallKind_ReadRequestStart, ReadRequestStart},
    reserved_values::{ReservedValues, distinct_settings},
    session::{
        __nitori_CallKind_Accept, __nitori_CallKind_AcceptRequests, __nitori_CallKind_Closer,
        __nitori_CallKind_LocalStreams, __nitori_CallKind_SendDecoderInstructions,
        __nitori_CallKind_SendEncoderInstructions, Accept, AcceptRequests, Closer, LocalStreams,
        SendDecoderInstructions, SendEncoderInstructions,
    },
    state::{AcceptedRequest, Closing, Incoming, LocalSide, PeerSide, Quic},
    structure::{
        __nitori_HandleRequest_ConnectionHandler, __nitori_HandleRequest_PeerHandler,
        __nitori_HandleRequest_RequestHandler, Connection, ConnectionHandler, ConnectionStart,
        PeerHandler, PeerUnidirectional, RequestHandler, RequestStream, WakePriority,
    },
    waiters::{WaiterKey, Waiters},
    wakes::{ConnectionIdentity, Wakes},
};

pub(crate) mod host;
mod peer;
mod qpack;
mod request_ends;
mod teardown;
mod waiting_writes;
pub(crate) use teardown::Released;
#[cfg(test)]
pub(crate) mod tests;
pub(crate) use qpack::EncodeHeadersError;
pub(crate) use teardown::EndedOutside;
use teardown::{Kept, Tree};
use waiting_writes::WaitingWrites;
pub(crate) use waiting_writes::{WaitingWriteKey, WriteWaitsFor};

/// What a task of the application waits for on a handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitsFor {
    /// A request stream to accept.
    Request,
    /// The peer's SETTINGS frame.
    Settings,
    /// How the connection ended, after the layer did.
    End,
}

#[derive(Numbered)]
pub struct CoreTag;

/// The part that holds the connection together: the layer, the streams of
/// both sides and how the connection ends. Every composition has it first.
pub struct Core<T>(PhantomData<fn() -> T>);

impl<T> Numbered for Core<T> {
    type Number = <CoreTag as Numbered>::Number;
}

#[derive(Numbered)]
pub struct QpackTag;

/// QPACK, as a part of the connection: the state of the encoder, and of the
/// decoder with its dynamic table. Every composition has it second.
pub struct Qpack<T>(PhantomData<fn() -> T>);

impl<T> Numbered for Qpack<T> {
    type Number = <QpackTag as Numbered>::Number;
}

part! {
    pub impl<T: ConnectionComposition, L> Part<L> for Core<T> {
        type Args = ();
        components [Connection<T>: [
            Quic<LayerOf<T::Choices>>,
            Closing,
            PeerSide<T>,
            LocalSide,
            Incoming<T>,
            ReservedValues<ReservedValuePolicyOf<T::Choices>>
        ]];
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
    pub impl<T: ConnectionComposition, L> Part<L> for Qpack<T> {
        type Args = ();
        components [Connection<T>: [QpackTablesOf<T::Choices>]];
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Build<Core<T>, L, Connection<T>>
    for Quic<LayerOf<T::Choices>>
{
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

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Component<Core<T>, L, Connection<T>>
    for Quic<LayerOf<T::Choices>>
{
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Build<Qpack<T>, L, Connection<T>>
    for QpackTablesOf<T::Choices>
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
        QpackTables::new(
            qpack.encoder_table_capacity,
            qpack.encoder_policy,
            qpack.decoder_origins,
            &start.wakes(),
        )
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Component<Qpack<T>, L, Connection<T>>
    for QpackTablesOf<T::Choices>
{
}

/// A component that starts from nothing or from its configuration, and has no
/// behavior of its own.
macro_rules! empty_component {
    ($part:ident, $component:ty, |$start:ident| $new:expr) => {
        #[export_needs(export)]
        impl<T: ConnectionComposition, L: PartList<L>> Build<$part<T>, L, Connection<T>>
            for $component
        {
            fn build<P: Pos>(
                $start: &mut ConnectionStart<T>,
                _: &(),
                _: &ArgsOf<L>,
                _: View<'_, Self::BuildNeeds, P>,
            ) -> Self {
                $new
            }
        }

        #[export_needs(export)]
        impl<T: ConnectionComposition, L: PartList<L>> Component<$part<T>, L, Connection<T>>
            for $component
        {
        }
    };
}

empty_component!(Core, Closing, |start| Closing::new(start.wakes()));
empty_component!(Core, PeerSide<T>, |start| PeerSide::new(start.wakes()));
empty_component!(Core, LocalSide, |start| LocalSide::new(start.wakes()));
empty_component!(Core, Incoming<T>, |start| Incoming::new(start.wakes()));
empty_component!(
    Core,
    ReservedValues<ReservedValuePolicyOf<T::Choices>>,
    |start| ReservedValues::new(
        start
            .reserved_values
            .take()
            // invariant: a connection is started once, with its policy.
            .expect("the policy is taken once")
    )
);

/// The composition of the driver of an HTTP/3 connection without extensions,
/// parameterized by `T`: what a choice of implementations on its own
/// composes ([`ConnectionComposition`]).
pub struct Http3<T>(PhantomData<fn() -> T>);

composition! {
    impl<T: ConnectionComposition> for Http3<T>: Connection<T>, StoppedClock, WakePriority;
    parts [Core<T>, Qpack<T>];
    views {
        pub ConnectionView for Connection<T>;
        pub PeerStreamView for PeerUnidirectional<T> under Connection<T> key StreamId;
        pub RequestStreamView for RequestStream<T> under Connection<T> key StreamId;
    }
    handlers [
        Connection<T>: ConnectionHandler<T>,
        PeerUnidirectional<T>: PeerHandler<T>,
        RequestStream<T>: RequestHandler<T>
    ];
    locators {}
    scoped {}
}

impl<C: crate::ConnectionChoices> DriverComposition<C> for Http3<C> {
    fn driver_args(list_pat![()]: PartDriverArgs<C>) -> ArgsOf<PartsOf<Self>> {
        list![(), ()]
    }
}

/// What the driver's own operations borrow of the connection node: the
/// components of [`Core`] and [`Qpack`].
#[doc(hidden)]
pub type CoreNeeds<T> = List![
    Mut<Quic<LayerOf<<T as ConnectionComposition>::Choices>>>,
    Mut<Closing>,
    Mut<PeerSide<T>>,
    Mut<LocalSide>,
    Mut<Incoming<T>>,
    Mut<QpackTablesOf<<T as ConnectionComposition>::Choices>>
];

/// The composition of the driver of a connection with the composition `T`
/// ([`ConnectionComposition::Driver`]): its root is the connection node
/// `Connection<T>`, its first parts are [`Core`] and [`Qpack`], and the
/// connection node lends what the driver's own operations borrow
/// ([`CoreNeeds`]). [`composition!`](crate::composition!) writes one with the
/// driver parts the protocol parts bring after those two.
///
/// The bound names the start of the root rather than the root itself: an
/// equality on the root would replace it by `Connection<T>` where the
/// composition is used, which loses what the composition proves of its root.
pub trait DriverComposition<T: ConnectionComposition>:
    Composition<
        Root: NodeKind<Start = ConnectionStart<T>>,
        Clock = StoppedClock,
        Priority = WakePriority,
    > + Lend<RootOf<Self>, CoreNeeds<T>>
{
    /// The arguments of the driver parts, in their order, from those of the
    /// protocol parts ([`PartDriverArgs`]): `()` for [`Core`] and [`Qpack`],
    /// then those of the protocol parts that bring a driver part.
    #[doc(hidden)]
    fn driver_args(args: PartDriverArgs<T>) -> ArgsOf<PartsOf<Self>>;
}

/// The components of the connection node that the driver's own operations
/// borrow ([`CoreNeeds`]).
struct CoreView<'a, T: ConnectionComposition> {
    quic: &'a mut Quic<LayerOf<T::Choices>>,
    closing: &'a mut Closing,
    peer: &'a mut PeerSide<T>,
    local: &'a mut LocalSide,
    incoming: &'a mut Incoming<T>,
    tables: &'a mut QpackTablesOf<T::Choices>,
}

/// A connection: the driver of an HTTP/3 connection with type choices `T`,
/// which is a future that completes with how the connection ended.
///
/// The connection ends when its layer ends, which is
/// [`ConnectionEnd::LayerEnded`], or with an error: the layer is closed with
/// the code of the error ([RFC 9114 §8]), which is
/// [`ConnectionEnd::Failed`], when the application closes it
/// ([`ConnectionEnd::Closed`]), when the driving future is dropped
/// ([`ConnectionEnd::DriverDropped`]), or after a panic
/// ([`ConnectionEnd::Panicked`]). Once ended, the live connection tree is
/// dropped and only the end summary and per-part kept records remain outside
/// it. The future is not polled again once it completed.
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
pub struct ConnectionDriver<T: ConnectionComposition> {
    tree: Tree<T>,
    /// Underlying QUIC layer handle retained until teardown so `teardown_panicked`
    /// can close it and wake any in-flight `open_request()` futures.
    layer: Option<LayerOf<T::Choices>>,
    /// The settings the protocol parts put in this endpoint's SETTINGS.
    local_settings: hatate_wire::settings::set::Settings<SettingList<T>>,
    role: Role,
    /// The waker of the last poll of the driving future.
    outer: Option<Waker>,
    /// The waits of the application for the connection to end, after the layer
    /// ended while they opened a request stream.
    opening: Waiters,
    /// The tasks of the application whose writes wait, maybe for their
    /// payloads and not for their streams.
    writes: WaitingWrites,
    /// What the operation that runs leaves for when it is over.
    released: Kept<T>,
    /// Whether a part may have something to do later ([`TrackRequestStreams::Later`]).
    parts_later: bool,
    /// Whether an operation runs whose caller takes `released`.
    entered: bool,
    /// How many [`HeldWakes`](crate::shared::HeldWakes) there are. While there
    /// is one, `released` stays here when an operation ends.
    held: usize,
    /// Whether an operation unwound through the driver, whose tree is to be
    /// torn down and not entered again.
    unwound: bool,
    /// Whether `Future::poll` has already returned `Poll::Ready(ConnectionEnd)`.
    completed: bool,
}

impl<T: ConnectionComposition> Unpin for ConnectionDriver<T> {}

impl<T: ConnectionComposition> Drop for ConnectionDriver<T> {
    fn drop(&mut self) {
        // Woken and dropped as `released` is dropped, after the tree.
        self.opening.wake_all(&mut self.released.wakes);
        self.released.wakes.wake_all(self.writes.take());
        if let Some(outer) = self.outer.take() {
            self.released.wakes.discard(outer);
        }
    }
}

impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// A connection of an endpoint in `role` on `layer` with default
    /// [`ConnectionConfig`], which opens its control and QPACK streams and
    /// accepts the peer's when first polled.
    pub fn new(layer: LayerOf<T::Choices>, role: Role) -> Self
    where
        crate::EncoderPolicyOf<T::Choices>: Default,
        crate::DecoderOriginsOf<T::Choices>: Default,
        ReservedValuePolicyOf<T::Choices>: Default,
    {
        Self::with_config(layer, role, ConnectionConfig::default())
    }

    /// A connection of an endpoint in `role` on `layer` with `config`.
    pub fn with_config(
        layer: LayerOf<T::Choices>,
        role: Role,
        config: ConnectionConfig<T::Choices>,
    ) -> Self {
        Self::with_settings(
            layer,
            role,
            config,
            <T::Protocol as PartListStart>::default_locals(),
        )
    }

    /// Start a connection with the parameters of its protocol parts.
    ///
    /// `local` holds the [`PartStart::Local`] of every part, in the order
    /// of the composition's parts, and `HTTP/3` itself takes `()`. Each part
    /// fills its settings from its parameters and the `role` of this
    /// endpoint; the SETTINGS frame holds the settings of HTTP/3 followed by
    /// those of the parts, in the order of the parts, and the reserved ones
    /// that the [`ReservedValuePolicy`] of `config` gives. A part that fills no
    /// slot, such as extended CONNECT on a client, adds no setting. A part
    /// that brings a driver part builds it from its share of its parameters
    /// ([`PartStart::DriverArgs`]).
    ///
    /// [`ReservedValuePolicy`]: crate::ReservedValuePolicy
    /// [`PartStart::Local`]: crate::protocol::PartStart::Local
    /// [`PartStart::DriverArgs`]: crate::protocol::PartStart::DriverArgs
    pub fn with_settings(
        layer: LayerOf<T::Choices>,
        role: Role,
        config: ConnectionConfig<T::Choices>,
        local: PartLocals<T>,
    ) -> Self {
        let StartedParts {
            mut settings,
            driver_args,
        } = start_parts::<T>(local, role);
        let mut reserved_values = config.reserved_values;
        settings
            .frame
            .extend(distinct_settings(&mut reserved_values).into_iter().map(
                |(identifier, value)| Setting::Unknown(UnknownSetting::reserved(identifier, value)),
            ));
        let wakes = Wakes::of_connection();
        let start = ConnectionStart::new(
            layer.clone(),
            role,
            config.qpack,
            settings.frame,
            reserved_values,
            wakes.sibling(),
        );
        Self {
            local_settings: settings.table,
            layer: Some(layer),
            tree: Tree::Running(Driver::new(
                StoppedClock,
                start,
                T::Driver::driver_args(driver_args),
                WakePriority::Ordinary,
            )),
            role,
            outer: None,
            opening: Waiters::new(),
            writes: WaitingWrites::default(),
            released: Kept::new(wakes),
            parts_later: false,
            entered: false,
            held: 0,
            unwound: false,
            completed: false,
        }
    }

    /// Which connection this drives, for a component of a request stream that
    /// may be one of another connection. Not stable.
    #[doc(hidden)]
    pub fn identity(&self) -> ConnectionIdentity {
        // invariant: the driver makes this for its connection, and takes only
        // the wakers out of it.
        self.released
            .wakes
            .identity()
            .expect("the wakers of a driver belong to a connection")
    }

    /// The settings the protocol parts put in this endpoint's SETTINGS, as
    /// the parts filled them when the connection started. For the driver
    /// parts of extensions and their handles; not stable.
    #[doc(hidden)]
    pub const fn local_settings(&self) -> &hatate_wire::settings::set::Settings<SettingList<T>> {
        &self.local_settings
    }

    /// Whether a protocol part of the composition tracks the request streams
    /// ([`TrackRequestStreams`]): the handles, readers and writers borrow
    /// the connection to tell the parts only then.
    pub(crate) const TRACKS: bool = <T::Protocol as TrackRequestStreams<T>>::TRACKS;

    /// The role of this endpoint.
    pub(crate) const fn role(&self) -> Role {
        self.role
    }

    /// Runs `op` on the components of the connection node the driver's own
    /// operations borrow, or gives `None` when the tree has ended or an earlier
    /// entry panicked (tearing down the tree in the latter case).
    fn try_enter<O>(&mut self, op: impl for<'a> FnOnce(CoreView<'a, T>) -> O) -> Option<O> {
        self.lend_entered::<CoreNeeds<T>, _>(
            |list_pat![quic, closing, peer, local, incoming, tables]| {
                op(CoreView {
                    quic,
                    closing,
                    peer,
                    local,
                    incoming,
                    tables,
                })
            },
        )
    }

    /// Low-level white-box entry for callers holding `&mut ConnectionDriver`
    /// directly, lending the needs `N` of the connection node to `f`.
    ///
    /// Application code and handles should use
    /// [`ConnectionHandle::lend_connection`](crate::ConnectionHandle::lend_connection)
    /// or [`ConnectionHandle::lend_connection_with`](crate::ConnectionHandle::lend_connection_with)
    /// instead. Returns `None` once the driver has ended or after an earlier
    /// entry panicked (tearing down the tree first).
    ///
    /// # Panics
    ///
    /// A panic in `f` unwinds through this call, wakes the driving future if it
    /// has polled, and leaves the driver to tear down its tree on the next
    /// entry.
    pub fn lend<N: Need, R>(
        &mut self,
        f: impl for<'a> FnOnce(Lent<'a, T::Driver, RootOf<T::Driver>, N>) -> R,
    ) -> Option<R>
    where
        T::Driver: Lend<RootOf<T::Driver>, N>,
    {
        self.direct(|this| this.lend_entered(f))
    }

    /// [`lend`](Self::lend) as part of an operation that does later what is
    /// left for later.
    fn lend_entered<N: Need, R>(
        &mut self,
        f: impl for<'a> FnOnce(Lent<'a, T::Driver, RootOf<T::Driver>, N>) -> R,
    ) -> Option<R>
    where
        T::Driver: Lend<RootOf<T::Driver>, N>,
    {
        self.enter_driver(|driver| driver.lend::<RootOf<T::Driver>, N, R>(&KeyAddress::here(), f))
            .flatten()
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
        if let Some(result) = self.try_enter(|core| {
            let CoreView {
                quic,
                local,
                incoming,
                ..
            } = core;
            let role = quic.role;
            // A client names a Push ID, and has no requests to turn away.
            let dispatched = if role == Role::Server {
                incoming.dispatched()
            } else {
                None
            };
            local.request_goaway(id, role, dispatched)?;
            Ok(())
        }) {
            return result;
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Err(ConnectionEndedError { end }.into())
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
        if self.try_enter(|core| core.closing.close(code)).is_some() {
            return Ok(());
        }
        Err(self.end().cloned().expect("ended after try_enter failed"))
    }

    /// Fails the connection with `error`, as a call of the driver does,
    /// unless it ended or failed before. The failure is a rule of HTTP/3
    /// that the peer broke on a stream the application reads.
    pub(crate) fn fail(&mut self, error: ConnectionError) {
        let _ = self.try_enter(|core| core.closing.fail(error));
    }

    /// The request stream queued first, waiting for one, for a task of the
    /// application: its waker is woken when a stream is queued or the
    /// connection ended, for the wait that keeps `key`.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    pub(crate) fn poll_request(
        &mut self,
        key: &mut Option<WaiterKey>,
        cx: &Context<'_>,
    ) -> Poll<Result<AcceptedRequest<T>, ConnectionEnd>> {
        if let Some(polled) = self.try_enter(|core| core.incoming.poll_next(key, cx)) {
            return match polled {
                Poll::Ready(request) => {
                    // The application takes it over now.
                    let (request, ends) = request.accept();
                    self.request_delivered(request.id, ends, &request.request);
                    Poll::Ready(Ok(request))
                }
                Poll::Pending => Poll::Pending,
            };
        }
        // The end took the waker.
        *key = None;
        let end = self.end().cloned().expect("ended after try_enter failed");
        Poll::Ready(Err(end))
    }

    /// How many requests that wait for the application there is room for.
    #[cfg(test)]
    pub(crate) fn request_room(&mut self) -> Option<usize> {
        self.try_enter(|core| core.incoming.room())
    }

    /// The layer to open a bidirectional stream for a request on, for a task
    /// of the application, which waits for the stream outside the
    /// connection ([`QuicLayer::open_bidirectional`]).
    ///
    /// [`QuicLayer::open_bidirectional`]: crate::quic::QuicLayer::open_bidirectional
    ///
    /// # Errors
    ///
    /// [`RequestLayerError`]: the connection ended, or the peer sent GOAWAY.
    pub(crate) fn request_layer(&mut self) -> Result<LayerOf<T::Choices>, RequestLayerError> {
        if let Some(result) = self.try_enter(|core| {
            if let Some(goaway) = core.peer.view().goaway {
                return Err(RequestLayerError::Goaway { goaway });
            }
            Ok(core.quic.layer().clone())
        }) {
            return result;
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Err(RequestLayerError::Ended { end })
    }

    /// How the connection ended, for a task of the application whose layer
    /// ended: the connection completes soon, and the waker of `cx` is woken
    /// then, for the wait that keeps `key`.
    pub(crate) fn poll_end(
        &mut self,
        key: &mut Option<WaiterKey>,
        cx: &Context<'_>,
    ) -> Poll<ConnectionEnd> {
        if let Some(end) = self.end_mut() {
            let end = end.clone();
            // The end took the waker.
            *key = None;
            return Poll::Ready(end);
        }
        self.opening
            .register(key, cx.waker(), &mut self.released.wakes);
        Poll::Pending
    }

    /// The wait for `what` that kept `key` was dropped: its waker is dropped,
    /// if there still is one.
    pub(crate) fn waits_no_more(&mut self, what: WaitsFor, key: WaiterKey) {
        match what {
            WaitsFor::Request => {
                self.try_enter(|core| core.incoming.wait_over(key));
            }
            WaitsFor::Settings => {
                self.try_enter(|core| core.peer.settings_wait_over(key));
            }
            WaitsFor::End => self.opening.withdraw(key, &mut self.released.wakes),
        }
    }

    /// How the connection ended, once its closing call has settled it.
    fn take_end(&mut self) -> Option<ConnectionEnd> {
        self.try_enter(|core| core.closing.end.take()).flatten()
    }

    /// Ends the connection, which nothing drives any more:
    /// [`ConnectionEnd::DriverDropped`]. The layer is closed with
    /// H3_INTERNAL_ERROR, the live tree is dropped, and the tasks of the
    /// application that wait are woken to find the connection ended. Does
    /// nothing if the connection had ended; if an earlier entry panicked,
    /// tears down the tree with [`ConnectionEnd::Panicked`].
    pub(crate) fn abandon(&mut self) {
        if !matches!(self.tree, Tree::Running(_)) {
            return;
        }
        if self.try_enter(|_| ()).is_some() {
            self.close_layer(ErrorCode::H3_INTERNAL_ERROR);
            let _ = self.teardown_clean(ConnectionEnd::DriverDropped);
        }
    }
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
impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// The request stream queued first, without waiting, as the application
    /// takes it over.
    pub(crate) fn take_request(&mut self) -> Option<AcceptedRequest<T>> {
        let mut key = None;
        let polled = self.poll_request(&mut key, &Context::from_waker(Waker::noop()));
        if let Some(key) = key {
            self.waits_no_more(WaitsFor::Request, key);
        }
        match polled {
            Poll::Ready(Ok(request)) => Some(request),
            Poll::Ready(Err(_)) | Poll::Pending => None,
        }
    }

    /// Whether the node of the request stream `id` is in the tree.
    pub(crate) fn request_node_live(&mut self, id: StreamId) -> bool
    where
        T::Driver: Composition<Root = Connection<T>>
            + nitori_driver::driver::OperationView<RequestStream<T>>,
    {
        let at = KeyAddress::<Connection<T>, Connection<T>>::child::<RequestStream<T>, _>(id);
        self.enter_driver(|driver| driver.operate(&at, |_| ()))
            .flatten()
            .is_some()
    }
}

impl<T: ConnectionComposition> Future for ConnectionDriver<T> {
    type Output = ConnectionEnd;

    /// Drives the connection, and completes once it ended.
    ///
    /// # Panics
    ///
    /// When polled again after it completed.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ConnectionEnd> {
        self.get_mut().direct(|this| this.drive(cx))
    }
}

impl<T: ConnectionComposition> ConnectionDriver<T> {
    fn drive(&mut self, cx: &mut Context<'_>) -> Poll<ConnectionEnd> {
        let this = self;
        assert!(!this.completed, "a connection is not polled after it ended");
        if this.unwound {
            this.teardown_panicked();
        }
        let driver = match &mut this.tree {
            Tree::Ended(outside) => {
                this.completed = true;
                return Poll::Ready(outside.end.clone());
            }
            Tree::Running(driver) => driver,
        };
        match &mut this.outer {
            Some(outer) => this.released.wakes.replace(outer, cx.waker()),
            outer @ None => *outer = Some(cx.waker().clone()),
        }
        // Until the driver returns.
        this.unwound = true;
        this.released.wakes.set_driving(true);
        let polled = Pin::new(driver).poll(cx);
        this.released.wakes.set_driving(false);
        this.unwound = false;
        match polled {
            Poll::Ready(()) => {
                this.teardown_panicked();
                this.completed = true;
                Poll::Ready(ConnectionEnd::Panicked)
            }
            Poll::Pending => match this.take_end() {
                Some(end) => {
                    match &end {
                        ConnectionEnd::Failed { error } => this.close_layer(error.code()),
                        ConnectionEnd::Closed { code } => this.close_layer(*code),
                        // A layer that ended is not closed.
                        _ => {}
                    }
                    let actual = this.teardown_clean(end);
                    this.completed = true;
                    Poll::Ready(actual)
                }
                None => Poll::Pending,
            },
        }
    }
}
