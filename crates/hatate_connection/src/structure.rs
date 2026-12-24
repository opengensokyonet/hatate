//! The shape of a connection's tree: the connection at the root and, below
//! it, one node for each unidirectional stream the peer opened that is
//! still being read, and one for each request stream whose start is still
//! being read.
use core::marker::PhantomData;

use hatate_wire::Role;
use nitori_driver::{
    driver::{Edit, HandlerFor},
    export_needs,
    id::Numbered,
    need::{Fire, Ref},
    nitori_hetero::{List, list::List0, list_pat},
    request::{HandleRequest, NodeRequest, UndeliveredReason},
    structure::{NodeKind, SlotVec},
};

use crate::{
    ConnectionComposition, LayerOf,
    config::{QpackConfig, ReservedValuePolicyOf},
    protocol::streams::{Delivery, ItemOf, StreamReady},
    quic::{QuicLayer, StreamId},
    state::Quic,
    wakes::Wakes,
};

/// The priorities calls are woken at, the highest first: what the streams
/// that keep the connection going need comes before the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WakePriority {
    /// What waits on the peer's requests.
    Ordinary,
    /// The control stream, the QPACK streams and what accepts and opens
    /// streams.
    Critical,
}

#[derive(Numbered)]
pub struct ConnectionTag;

/// The root of the tree: one HTTP/3 connection parameterized by `T`.
pub struct Connection<T>(PhantomData<fn() -> T>);

impl<T> Numbered for Connection<T> {
    type Number = <ConnectionTag as Numbered>::Number;
}

type QpackConfigOf<C> = QpackConfig<crate::EncoderPolicyOf<C>, crate::DecoderOriginsOf<C>>;

/// What the connection starts from: the layer, the role of this endpoint
/// ([RFC 9114 §3]), its settings, and what the host configured.
///
/// [RFC 9114 §3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-3
pub struct ConnectionStart<T: ConnectionComposition> {
    pub(crate) layer: Option<LayerOf<T::Choices>>,
    layer_for_parts: LayerOf<T::Choices>,
    pub(crate) role: Role,
    pub(crate) settings: alloc::vec::Vec<crate::protocol::FrameSetting<T>>,
    pub(crate) qpack: Option<QpackConfigOf<T::Choices>>,
    pub(crate) reserved_values: Option<ReservedValuePolicyOf<T::Choices>>,
    wakes: Wakes,
}

impl<T: ConnectionComposition> ConnectionStart<T> {
    pub(crate) fn new(
        layer: LayerOf<T::Choices>,
        role: Role,
        qpack: QpackConfigOf<T::Choices>,
        settings: alloc::vec::Vec<crate::protocol::FrameSetting<T>>,
        reserved_values: ReservedValuePolicyOf<T::Choices>,
        wakes: Wakes,
    ) -> Self {
        let layer_for_parts = layer.clone();
        Self {
            layer: Some(layer),
            layer_for_parts,
            role,
            qpack: Some(qpack),
            reserved_values: Some(reserved_values),
            settings,
            wakes,
        }
    }

    /// Where a root component of an extension driver part puts the wakers it
    /// is done with, which it gives in
    /// [`collect_wakes`](crate::protocol::TrackRequestStreams::collect_wakes);
    /// not stable.
    #[doc(hidden)]
    pub fn wakes(&self) -> Wakes {
        self.wakes.sibling()
    }

    /// Clones the QUIC layer for root component constructors of extension
    /// driver parts; not stable.
    #[doc(hidden)]
    pub fn layer_clone(&self) -> LayerOf<T::Choices> {
        self.layer_for_parts.clone()
    }
}

/// What the connection is asked to change in its own tree: to add a node for
/// a stream the peer opened, to be read. `R` is the type of the receiving
/// end of a stream and `W` that of the sending end.
pub enum ConnectionAsk<R, W> {
    /// A unidirectional stream.
    PeerUnidirectional {
        /// The identifier of the stream.
        id: StreamId,
        /// Its receiving end.
        stream: R,
    },
    /// A bidirectional stream, which a server reads a request from.
    Request {
        /// The identifier of the stream.
        id: StreamId,
        /// Its receiving end.
        receive: R,
        /// Its sending end.
        send: W,
    },
}

impl<T: ConnectionComposition> NodeKind for Connection<T> {
    type Children = List![
        SlotVec<StreamId, PeerUnidirectional<T>>,
        SlotVec<StreamId, RequestStream<T>>
    ];
    type Start = ConnectionStart<T>;
    type Request = ConnectionAsk<
        <LayerOf<T::Choices> as QuicLayer>::ReceiveStream,
        <LayerOf<T::Choices> as QuicLayer>::SendStream,
    >;
    type Handler = ConnectionHandler<T>;
}

#[derive(Numbered)]
pub struct PeerUnidirectionalTag;

/// A unidirectional stream the peer opened for connection `T`, from its first
/// byte on: it reads the stream's type and then what the type says the
/// stream is.
pub struct PeerUnidirectional<T>(PhantomData<fn() -> T>);

impl<T> Numbered for PeerUnidirectional<T> {
    type Number = <PeerUnidirectionalTag as Numbered>::Number;
}

/// What a node of a peer's unidirectional stream starts from.
pub struct PeerStart<Y: QuicLayer> {
    pub(crate) stream: Option<Y::ReceiveStream>,
    pub(crate) role: Role,
}

impl<T: ConnectionComposition> NodeKind for PeerUnidirectional<T> {
    type Children = List0;
    type Start = PeerStart<LayerOf<T::Choices>>;
    type Request = FinishStart<T>;
    type Handler = PeerHandler<T>;
}

pub enum FinishStart<T: ConnectionComposition> {
    End,
    Deliver(ItemOf<T>),
}

/// Handles what a node of a peer's unidirectional stream is asked: it ends.
pub struct PeerHandler<T>(PhantomData<fn() -> T>);

#[export_needs(export)]
impl<T: ConnectionComposition> HandleRequest<PeerUnidirectional<T>, WakePriority>
    for PeerHandler<T>
{
    type Needs = Fire<StreamReady<T>>;

    fn handle<P: HandlerFor<PeerUnidirectional<T>, Self, WakePriority>>(
        mut edit: Edit<'_, PeerUnidirectional<T>, P>,
        ask: FinishStart<T>,
    ) {
        if let FinishStart::Deliver(item) = ask {
            edit.lend(|mut fire| fire.fire(&Delivery::<T>::new(item)));
        }
        edit.end_self(())
    }

    fn undelivered<R: NodeKind>(_: NodeRequest<R, PeerUnidirectional<T>>, _: UndeliveredReason) {}
}

#[derive(Numbered)]
pub struct RequestStreamTag;

/// A bidirectional stream a client opened for connection `T`, from its first
/// byte on: it reads the start of the stream, which is the type and Length of
/// its first frame, and is done when it has handed the stream over or
/// refused it.
pub struct RequestStream<T>(PhantomData<fn() -> T>);

impl<T> Numbered for RequestStream<T> {
    type Number = <RequestStreamTag as Numbered>::Number;
}

/// What a node of a request stream starts from: the ends of the stream.
pub struct RequestStart<Y: QuicLayer> {
    pub(crate) role: Role,
    pub(crate) receive: Option<Y::ReceiveStream>,
    pub(crate) send: Option<Y::SendStream>,
}

impl<T: ConnectionComposition> NodeKind for RequestStream<T> {
    type Children = List0;
    type Start = RequestStart<LayerOf<T::Choices>>;
    type Request = FinishStart<T>;
    type Handler = RequestHandler<T>;
}

/// Handles what a node of a request stream is asked: it ends.
pub struct RequestHandler<T>(PhantomData<fn() -> T>);

#[export_needs(export)]
impl<T: ConnectionComposition> HandleRequest<RequestStream<T>, WakePriority> for RequestHandler<T> {
    type Needs = Fire<StreamReady<T>>;

    fn handle<P: HandlerFor<RequestStream<T>, Self, WakePriority>>(
        mut edit: Edit<'_, RequestStream<T>, P>,
        ask: FinishStart<T>,
    ) {
        if let FinishStart::Deliver(item) = ask {
            edit.lend(|mut fire| fire.fire(&Delivery::<T>::new(item)));
        }
        edit.end_self(())
    }

    fn undelivered<R: NodeKind>(_: NodeRequest<R, RequestStream<T>>, _: UndeliveredReason) {}
}

/// Handles what the connection is asked: it adds a node for each stream
/// the peer opened.
pub struct ConnectionHandler<T>(PhantomData<fn() -> T>);

#[export_needs(export)]
impl<T: ConnectionComposition> HandleRequest<Connection<T>, WakePriority> for ConnectionHandler<T> {
    type Needs = List![Ref<Quic<LayerOf<T::Choices>>>];

    fn handle<P: HandlerFor<Connection<T>, Self, WakePriority>>(
        mut edit: Edit<'_, Connection<T>, P>,
        ask: ConnectionAsk<
            <LayerOf<T::Choices> as QuicLayer>::ReceiveStream,
            <LayerOf<T::Choices> as QuicLayer>::SendStream,
        >,
    ) {
        // The identifier of a stream is its own, so the key is free unless
        // the layer gives one stream twice.
        match ask {
            ConnectionAsk::PeerUnidirectional { id, stream } => {
                let role = edit.lend(|list_pat![quic]| quic.role);
                let added = edit.add_at::<PeerUnidirectional<T>, _>(
                    id,
                    PeerStart {
                        stream: Some(stream),
                        role,
                    },
                    WakePriority::Critical,
                );
                debug_assert!(added.is_ok(), "a layer gives a stream once");
            }
            ConnectionAsk::Request { id, receive, send } => {
                let role = edit.lend(|list_pat![quic]| quic.role);
                let added = edit.add_at::<RequestStream<T>, _>(
                    id,
                    RequestStart {
                        role,
                        receive: Some(receive),
                        send: Some(send),
                    },
                    WakePriority::Ordinary,
                );
                debug_assert!(added.is_ok(), "a layer gives a stream once");
            }
        }
    }

    fn undelivered<R: NodeKind>(_: NodeRequest<R, Connection<T>>, _: UndeliveredReason) {}
}
