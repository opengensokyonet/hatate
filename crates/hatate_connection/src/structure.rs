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
    need::Ref,
    nitori_hetero::{List, list::List0, list_pat},
    request::{HandleRequest, NodeRequest, UndeliveredReason},
    structure::{NodeKind, SlotVec},
};

use crate::{
    quic::{QuicLayer, StreamId},
    state::Quic,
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

impl<Y: QuicLayer + 'static> NodeKind for Connection<Y> {
    type Children = List![
        SlotVec<StreamId, PeerUnidirectional<Y>>,
        SlotVec<StreamId, RequestStream<Y>>
    ];
    type Start = ConnectionStart<Y>;
    type Request = ConnectionAsk<Y::ReceiveStream, Y::SendStream>;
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

#[derive(Numbered)]
pub struct RequestStreamTag;

/// A bidirectional stream a client opened on the layer `Y`, from its first
/// byte on: it reads the start of the stream, which is the type and Length of
/// its first frame, and is done when it has handed the stream over or
/// refused it.
pub struct RequestStream<Y>(PhantomData<fn() -> Y>);

impl<Y> Numbered for RequestStream<Y> {
    type Number = <RequestStreamTag as Numbered>::Number;
}

/// What a node of a request stream starts from: the ends of the stream.
pub struct RequestStart<Y: QuicLayer> {
    pub(crate) receive: Option<Y::ReceiveStream>,
    pub(crate) send: Option<Y::SendStream>,
}

impl<Y: QuicLayer + 'static> NodeKind for RequestStream<Y> {
    type Children = List0;
    type Start = RequestStart<Y>;
    type Request = RequestAsk;
    type Handler = RequestHandler<Y>;
}

/// What a node of a request stream is asked to change in itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestAsk {
    /// The stream was handed over or refused: the node ends.
    End,
}

/// Handles what a node of a request stream is asked: it ends.
pub struct RequestHandler<Y>(PhantomData<fn() -> Y>);

#[export_needs]
impl<Y: QuicLayer + 'static> HandleRequest<RequestStream<Y>, WakePriority> for RequestHandler<Y> {
    type Needs = List![];

    fn handle<P: HandlerFor<RequestStream<Y>, Self, WakePriority>>(
        edit: Edit<'_, RequestStream<Y>, P>,
        ask: RequestAsk,
    ) {
        match ask {
            RequestAsk::End => edit.end_self(()),
        }
    }

    fn undelivered<R: NodeKind>(_: NodeRequest<R, RequestStream<Y>>, _: UndeliveredReason) {}
}

/// Handles what the connection is asked: it adds a node for each stream
/// the peer opened.
pub struct ConnectionHandler<Y>(PhantomData<fn() -> Y>);

#[export_needs]
impl<Y: QuicLayer + 'static> HandleRequest<Connection<Y>, WakePriority> for ConnectionHandler<Y> {
    type Needs = List![Ref<Quic<Y>>];

    fn handle<P: HandlerFor<Connection<Y>, Self, WakePriority>>(
        mut edit: Edit<'_, Connection<Y>, P>,
        ask: ConnectionAsk<Y::ReceiveStream, Y::SendStream>,
    ) {
        // The identifier of a stream is its own, so the key is free unless
        // the layer gives one stream twice.
        match ask {
            ConnectionAsk::PeerUnidirectional { id, stream } => {
                let role = edit.lend(|list_pat![quic]| quic.role);
                let added = edit.add_at::<PeerUnidirectional<Y>, _>(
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
                let added = edit.add_at::<RequestStream<Y>, _>(
                    id,
                    RequestStart {
                        receive: Some(receive),
                        send: Some(send),
                    },
                    WakePriority::Ordinary,
                );
                debug_assert!(added.is_ok(), "a layer gives a stream once");
            }
        }
    }

    fn undelivered<R: NodeKind>(_: NodeRequest<R, Connection<Y>>, _: UndeliveredReason) {}
}
