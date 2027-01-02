//! The parts of a connection: what it is made of, declared for the driver,
//! and the driver they compose.
use core::{marker::PhantomData, task::Poll};
use nitori_driver::clock::NoClock;

use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};

use nitori_driver::{
    call::{Composition, PartsOf, RootOf},
    component::{ArgsOf, Build, Component, Part, PartList},
    composition,
    driver::{Driver, Lend, Lent},
    export_needs,
    id::Numbered,
    need::{Mut, Pos, View},
    nitori_hetero::{List, list, list_pat},
    part,
    structure::{KeyAddress, NodeKind},
};

use crate::{
    ConnectionComposition, LayerOf,
    config::ReservedValuePolicyOf,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, SendGoawayError},
    peer::{__nitori_CallKind_PeerStream, PeerStream},
    protocol::{
        PartDriverArgs, SettingList, TrackRequestStreams,
        streams::{NotRequest, StreamReady},
    },
    qpack_table::{QpackTables, QpackTablesOf},
    quic::StreamId,
    request::{__nitori_CallKind_ReadRequestStart, ReadRequestStart},
    reserved_values::ReservedValues,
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
    waiters::Queues,
    wakes::{ConnectionIdentity, Wakes},
};

pub(crate) mod host;
mod peer;
mod qpack;
mod request_ends;
mod start;
mod teardown;

pub(crate) use teardown::Released;
#[cfg(test)]
pub(crate) mod tests;
use crate::shared::Lifecycle;
use nitori_driver::{
    driver::{AuthorizedNeed, AuthorizedProof, ExternalAuthority, PublicNeed},
    host::DriverHost,
};
pub(crate) use qpack::EncodeHeadersError;
pub(crate) use teardown::EndedOutside;
use teardown::Kept;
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
    impl<T: ConnectionComposition> for Http3<T>: Connection<T>, NoClock, WakePriority;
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
        Clock = NoClock,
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

/// Passive HTTP/3 state. Wrap it in caller-selected storage, then claim
/// it with [`ConnectionDriver::new`](crate::ConnectionDriver::new).
#[must_use = "claim the core with ConnectionDriver::new to drive HTTP/3"]
pub struct ConnectionCore<T: ConnectionComposition> {
    pub(crate) host: DriverHost<T::Driver, Lifecycle>,
    tree: Option<EndedOutside<T>>,
    /// Underlying QUIC layer handle retained until teardown so `teardown_panicked`
    /// can close it and wake any in-flight `open_request()` futures.
    layer: Option<LayerOf<T::Choices>>,
    /// The settings the protocol parts put in this endpoint's SETTINGS.
    local_settings: hatate_wire::settings::set::Settings<SettingList<T>>,
    role: Role,
    pub(crate) queues: Queues,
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
}
impl<T: ConnectionComposition> Unpin for ConnectionCore<T> {}

impl<T: ConnectionComposition> ConnectionCore<T> {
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
}

/// A single operation on a borrowed HTTP/3 connection. Deferred resources
/// belong to the caller and are released outside the storage borrow.
pub struct ConnectionOp<'a, T: ConnectionComposition> {
    pub(crate) core: &'a mut ConnectionCore<T>,
    pub(crate) deferred: &'a mut nitori_driver::host::Deferred<'static, T::Driver>,
}
impl<T: ConnectionComposition> core::ops::Deref for ConnectionOp<'_, T> {
    type Target = ConnectionCore<T>;
    fn deref(&self) -> &Self::Target {
        self.core
    }
}
impl<T: ConnectionComposition> core::ops::DerefMut for ConnectionOp<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.core
    }
}
impl<T: ConnectionComposition> ConnectionOp<'_, T> {
    const TRACKS: bool = ConnectionCore::<T>::TRACKS;
    pub(crate) fn set_driving(&self, value: bool) {
        self.released.wakes.set_driving(value)
    }
    /// Runs `op` on the components of the connection node the driver's own
    /// operations borrow, or gives `None` when the tree has ended or an earlier
    /// entry panicked (tearing down the tree in the latter case).
    fn try_enter<O>(&mut self, op: impl for<'a> FnOnce(CoreView<'a, T>) -> O) -> Option<O> {
        self.lend_entered::<CoreNeeds<T>, _>(
            AuthorizedProof::new(list![
                CoreAuthority(()),
                CoreAuthority(()),
                CoreAuthority(()),
                CoreAuthority(()),
                CoreAuthority(()),
                CoreAuthority(())
            ]),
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

    /// Low-level white-box entry for callers holding a connection operation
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
    /// has polled, and tears down the tree before the panic resumes.
    pub fn lend<N: PublicNeed, R>(
        &mut self,
        f: impl for<'a> FnOnce(Lent<'a, T::Driver, RootOf<T::Driver>, N>) -> R,
    ) -> Option<R>
    where
        T::Driver: Lend<RootOf<T::Driver>, N>,
    {
        self.lend_checked(AuthorizedProof::<N>::public(), f)
    }

    /// Lend components using authority validated before entering shared state.
    pub fn lend_checked<N: AuthorizedNeed, R>(
        &mut self,
        proof: AuthorizedProof<N>,
        f: impl for<'a> FnOnce(Lent<'a, T::Driver, RootOf<T::Driver>, N>) -> R,
    ) -> Option<R>
    where
        T::Driver: Lend<RootOf<T::Driver>, N>,
    {
        self.lend_entered(proof, f)
    }

    /// [`lend`](Self::lend) as part of an operation that does later what is
    /// left for later.
    fn lend_entered<N: AuthorizedNeed, R>(
        &mut self,
        proof: AuthorizedProof<N>,
        f: impl for<'a> FnOnce(Lent<'a, T::Driver, RootOf<T::Driver>, N>) -> R,
    ) -> Option<R>
    where
        T::Driver: Lend<RootOf<T::Driver>, N>,
    {
        self.enter_driver(|driver| {
            driver.lend_checked::<RootOf<T::Driver>, N, R>(&KeyAddress::here(), proof, f)
        })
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
            if role == Role::Server && Self::TRACKS {
                incoming.refuse_from(StreamId::new(id.get()));
            }
            Ok(())
        }) {
            if result.is_ok() && self.role() == Role::Server && Self::TRACKS {
                <T::Protocol as TrackRequestStreams<T>>::refused_from(
                    self,
                    StreamId::new(id.get()),
                );
            }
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
    pub(crate) fn poll_request(&mut self) -> Poll<Result<AcceptedRequest<T>, ConnectionEnd>> {
        let mut more = false;
        let polled = self.try_enter(|core| {
            let polled = core.incoming.poll_next();
            more = core.incoming.has_requests();
            polled
        });
        self.queues.available = more;
        if let Some(polled) = polled {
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

    pub(crate) fn open_stopped(&mut self) -> RequestLayerError {
        match self.try_enter(|core| core.peer.view().goaway) {
            Some(Some(goaway)) => RequestLayerError::Goaway { goaway },
            _ => RequestLayerError::Ended {
                end: self.end().cloned().expect("shutdown published"),
            },
        }
    }
    fn wake_waiting_writes(&mut self, stream: StreamId) {
        if let Some(mut queue) = self.queues.writes.remove(&stream) {
            queue.close(self.core.released.wakes.batch());
        }
    }

    fn take_end(&mut self) -> Option<ConnectionEnd> {
        let mut goaway = false;
        let mut settings = false;
        let mut available = false;
        let end = self
            .try_enter(|core| {
                goaway = core.peer.view().goaway.is_some();
                settings = core.peer.settings().is_some();
                available = core.incoming.has_requests();
                core.closing.end.take()
            })
            .flatten();
        let q = &mut self.core.queues;
        let wakes = self.core.released.wakes.batch();
        if goaway {
            q.opening.close(wakes)
        }
        if settings {
            q.settings.close(wakes)
        }
        q.available = available;
        if available {
            q.request.wake_one(wakes);
        }
        end
    }

    /// Ends the connection, which nothing drives any more:
    /// [`ConnectionEnd::DriverDropped`]. The layer is closed with
    /// H3_INTERNAL_ERROR, the live tree is dropped, and the tasks of the
    /// application that wait are woken to find the connection ended. Does
    /// nothing if the connection had ended; if an earlier entry panicked,
    /// tears down the tree with [`ConnectionEnd::Panicked`].
    pub(crate) fn abandon(&mut self) {
        if self.tree.is_some() {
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

/// Proof held only by the HTTP/3 core.
#[derive(Clone, Copy)]
pub struct CoreAuthority(());
impl<Y> ExternalAuthority for Quic<Y> {
    type Authority = CoreAuthority;
}
impl ExternalAuthority for Closing {
    type Authority = CoreAuthority;
}
impl ExternalAuthority for LocalSide {
    type Authority = CoreAuthority;
}
impl<T: ConnectionComposition> ExternalAuthority for Incoming<T> {
    type Authority = CoreAuthority;
}
impl<T: ConnectionComposition> ExternalAuthority for PeerSide<T> {
    type Authority = CoreAuthority;
}
impl<P, S, D, E> ExternalAuthority for QpackTables<P, S, D, E> {
    type Authority = CoreAuthority;
}

impl<T: ConnectionComposition> ConnectionCore<T> {
    /// Whether the unique driver has been claimed, including after termination.
    pub fn claimed(&self) -> bool {
        self.host.claimed()
    }
}
impl<T: ConnectionComposition> ConnectionOp<'_, T> {
    pub(crate) fn after_poll(&mut self) {
        if self.tree.is_some() {
            return;
        }
        if self.host.completed() || self.unwound {
            self.teardown_panicked();
            return;
        }
        if let Some(end) = self.take_end() {
            match &end {
                ConnectionEnd::Failed { error } => self.close_layer(error.code()),
                ConnectionEnd::Closed { code } => self.close_layer(*code),
                _ => {}
            }
            self.teardown_clean(end);
        }
    }
}

pub(crate) fn closing<T: ConnectionComposition>(
    tx: &mut nitori_driver::host::ClaimTransaction<'_, '_, '_, T::Driver, Lifecycle>,
) -> bool {
    tx.lend_checked::<RootOf<T::Driver>, CoreNeeds<T>, _>(
        &KeyAddress::here(),
        AuthorizedProof::new(list![
            CoreAuthority(()),
            CoreAuthority(()),
            CoreAuthority(()),
            CoreAuthority(()),
            CoreAuthority(()),
            CoreAuthority(())
        ]),
        |list_pat![_, closing, _, _, _, _]| closing.end.is_some(),
    )
    .ok()
    .flatten()
    .unwrap_or(true)
}

impl<T: ConnectionComposition> ConnectionCore<T> {
    /// Inspect public components on an exclusively held core.
    pub fn lend<N: PublicNeed, R>(
        &mut self,
        f: impl for<'a> FnOnce(Lent<'a, T::Driver, RootOf<T::Driver>, N>) -> R,
    ) -> Option<R>
    where
        T::Driver: Lend<RootOf<T::Driver>, N>,
    {
        self.direct(|op| op.lend::<N, R>(f))
    }
}
#[cfg(any(feature = "test-util", test))]
impl<T: ConnectionComposition> ConnectionOp<'_, T> {
    /// Inject a connection failure from a test.
    pub fn test_closing<R>(&mut self, f: impl FnOnce(&mut Closing) -> R) -> Option<R> {
        self.try_enter(|core| f(core.closing))
    }
}
