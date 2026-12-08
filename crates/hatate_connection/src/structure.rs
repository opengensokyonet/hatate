//! The shape of a connection's tree: the connection at the root and, below
//! it, one node for each unidirectional stream the peer opened that is
//! still being read.
use core::marker::PhantomData;

use hatate_wire::Role;
use nitori_driver::{
    driver::{Edit, HandlerFor},
    export_needs,
    id::Numbered,
    nitori_hetero::{List, list::List0},
    request::{HandleRequest, NodeRequest, UndeliveredReason},
    structure::{NodeKind, SlotVec},
};

use crate::quic::{QuicLayer, StreamId};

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

/// The root of the tree: one HTTP/3 connection on a layer `Y` of QUIC.
pub struct Connection<Y>(PhantomData<fn() -> Y>);

impl<Y> Numbered for Connection<Y> {
    type Number = <ConnectionTag as Numbered>::Number;
}

/// What the connection starts from: the layer, and the role of this
/// endpoint ([RFC 9114 §3]).
///
/// [RFC 9114 §3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-3
pub struct ConnectionStart<Y> {
    pub(crate) layer: Option<Y>,
    pub(crate) role: Role,
}

impl<Y> ConnectionStart<Y> {
    pub(crate) const fn new(layer: Y, role: Role) -> Self {
        Self {
            layer: Some(layer),
            role,
        }
    }
}

/// What the connection is asked to change in its own tree.
pub enum ConnectionAsk<S> {
    /// A unidirectional stream the peer opened, to be read.
    Incoming {
        /// Its identifier.
        id: StreamId,
        /// Its receiving end.
        stream: S,
        /// The role of this endpoint, which tells who opened it.
        role: Role,
    },
    /// The connection ends: its layer ended, or it failed.
    End,
}

impl<Y: QuicLayer + 'static> NodeKind for Connection<Y> {
    type Children = List![SlotVec<u64, PeerUnidirectional<Y>>];
    type Start = ConnectionStart<Y>;
    type Request = ConnectionAsk<Y::ReceiveStream>;
    type Handler = ConnectionHandler<Y>;
}

#[derive(Numbered)]
pub struct PeerUnidirectionalTag;

/// A unidirectional stream the peer opened on the layer `Y`, from its first
/// byte on: it reads the stream's type and then what the type says the
/// stream is.
pub struct PeerUnidirectional<Y>(PhantomData<fn() -> Y>);

impl<Y> Numbered for PeerUnidirectional<Y> {
    type Number = <PeerUnidirectionalTag as Numbered>::Number;
}

/// What a node of a peer's unidirectional stream starts from.
pub struct PeerStart<Y: QuicLayer> {
    pub(crate) stream: Option<Y::ReceiveStream>,
    pub(crate) role: Role,
}

impl<Y: QuicLayer + 'static> NodeKind for PeerUnidirectional<Y> {
    type Children = List0;
    type Start = PeerStart<Y>;
    type Request = PeerAsk;
    type Handler = PeerHandler<Y>;
}

/// What a node of a peer's unidirectional stream is asked to change in
/// itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAsk {
    /// The stream is done with: the node ends.
    End,
}

/// Handles what a node of a peer's unidirectional stream is asked: it ends.
pub struct PeerHandler<Y>(PhantomData<fn() -> Y>);

#[export_needs]
impl<Y: QuicLayer + 'static> HandleRequest<PeerUnidirectional<Y>, WakePriority> for PeerHandler<Y> {
    type Needs = List![];

    fn handle<P: HandlerFor<PeerUnidirectional<Y>, Self, WakePriority>>(
        edit: Edit<'_, PeerUnidirectional<Y>, P>,
        ask: PeerAsk,
    ) {
        match ask {
            PeerAsk::End => edit.end_self(()),
        }
    }

    fn undelivered<R: NodeKind>(_: NodeRequest<R, PeerUnidirectional<Y>>, _: UndeliveredReason) {}
}

/// Handles what the connection is asked: it adds a node for each stream
/// the peer opened, and ends.
pub struct ConnectionHandler<Y>(PhantomData<fn() -> Y>);

#[export_needs]
impl<Y: QuicLayer + 'static> HandleRequest<Connection<Y>, WakePriority> for ConnectionHandler<Y> {
    type Needs = List![];

    fn handle<P: HandlerFor<Connection<Y>, Self, WakePriority>>(
        mut edit: Edit<'_, Connection<Y>, P>,
        ask: ConnectionAsk<Y::ReceiveStream>,
    ) {
        match ask {
            ConnectionAsk::Incoming { id, stream, role } => {
                // The identifier of a stream is its own, so the key is free
                // unless the layer gives one stream twice.
                let added = edit.add_at::<PeerUnidirectional<Y>, _>(
                    id.get().get(),
                    PeerStart {
                        stream: Some(stream),
                        role,
                    },
                    WakePriority::Critical,
                );
                debug_assert!(added.is_ok(), "a layer gives a stream once");
            }
            ConnectionAsk::End => edit.end_self(()),
        }
    }

    fn undelivered<R: NodeKind>(_: NodeRequest<R, Connection<Y>>, _: UndeliveredReason) {}
}
