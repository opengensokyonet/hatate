//! How the components and their copies reach the datagrams of their request:
//! in the tree of the connection while it lives, and in what is left after
//! that.
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionHandle, ConnectionLoan, LayerOf,
    SharedConnection,
    driver_declarations::{LocalSide, PeerSide},
    protocol::{FindPartKept, StreamSide},
    quic::{DatagramLayer, QuicLayer, StreamId},
};
use hatate_wire_datagram::QuarterStreamId;
use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Mut, Ref},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_var_int::VarIntField;

use super::streams::{StreamDatagrams, StreamDatagramsRemains};
use crate::{
    store::{DatagramStore, Effects, WaiterKey},
    streams::DatagramAuthority,
};

/// What the layer of the connection `S` tells of each datagram.
pub(super) type MetadataOf<S> =
    <LayerOf<<S as SharedConnection>::Choices> as DatagramLayer>::DatagramMetadata;

/// How the layer of the connection `S` fails.
pub(super) type LayerErrorOf<S> = <LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::Error;

/// What the driver lends the components and copies of a connection of the
/// composition `T`, together.
pub type DatagramNeeds<T> = List![
    Mut<StreamDatagrams<LayerOf<<T as ConnectionComposition>::Choices>>>,
    Ref<PeerSide<T>>,
    Ref<LocalSide>
];

/// A shared connection whose composition lists HTTP Datagrams
/// ([`Part`](super::Part)): its layer sends and receives datagrams, and its
/// driver has the datagrams of the request streams, of which it leaves
/// [`StreamDatagramsRemains`] outside the tree.
pub trait DatagramConnection:
    SharedConnection<
        Choices: ConnectionChoices<Layer: DatagramLayer>,
        Composition: ConnectionComposition<
            Protocol: FindPartKept<Self::Composition, super::Part>,
            Driver: Lend<
                RootOf<<Self::Composition as ConnectionComposition>::Driver>,
                DatagramNeeds<Self::Composition>,
            >,
        >,
    >
{
}

impl<S> DatagramConnection for S
where
    S: SharedConnection<Choices: ConnectionChoices<Layer: DatagramLayer>>,
    <S::Composition as ConnectionComposition>::Protocol: FindPartKept<S::Composition, super::Part>,
    <S::Composition as ConnectionComposition>::Driver: Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            DatagramNeeds<S::Composition>,
        >,
{
}

/// Borrows the datagrams and the settings of `connection`, or what it left of
/// the datagrams once it ended.
pub(super) fn lend_datagrams<S: DatagramConnection, R>(
    connection: &ConnectionHandle<S>,
    op: impl for<'a> FnOnce(
        ConnectionLoan<
            'a,
            S::Composition,
            DatagramNeeds<S::Composition>,
            &'a mut StreamDatagramsRemains<LayerOf<S::Choices>>,
        >,
    ) -> R,
) -> R {
    connection.lend_connection_with::<DatagramNeeds<S::Composition>, StreamDatagramsRemains<LayerOf<S::Choices>>, _>(
        list![DatagramAuthority::grant(), (), ()],
        DatagramAuthority::grant(),
        op,
    )
}

/// Borrows the store of `connection`, which itself knows whether the
/// connection ended.
pub(super) fn with_store<S: DatagramConnection, R>(
    connection: &ConnectionHandle<S>,
    op: impl FnOnce(&mut DatagramStore<MetadataOf<S>>, &mut Effects) -> R,
) -> R {
    lend_datagrams(connection, |loan| match loan {
        ConnectionLoan::Live(list_pat![datagrams, _, _]) => datagrams.with_store(op),
        ConnectionLoan::Ended(ended) => ended.kept.with_store(op),
    })
}

/// A component or a copy lets go of the direction `side` of `stream`: it
/// withdraws what it registered as `waiter`, and lets go of the direction
/// itself if it is the `last` that had it.
pub(super) fn let_go<M>(
    store: &mut DatagramStore<M>,
    effects: &mut Effects,
    stream: StreamId,
    side: StreamSide,
    last: bool,
    waiter: Option<WaiterKey>,
) {
    if let Some(waiter) = waiter {
        store.withdraw(stream, waiter, effects);
    }
    if last {
        store.let_go(stream, side, effects);
    }
}

/// The Quarter Stream ID of the request stream `stream`, in its shortest
/// encoding, which begins each of its datagrams.
pub(super) fn quarter_stream_id(stream: StreamId) -> VarIntField<QuarterStreamId> {
    VarIntField::shortest(
        QuarterStreamId::of_stream_id(stream.get())
            // invariant: a request stream is a client-initiated bidirectional
            // stream, whose ID is four times a Quarter Stream ID.
            .expect("a request stream has a Quarter Stream ID"),
    )
}

/// The request stream that `id` names.
pub(super) const fn stream_of(id: VarIntField<QuarterStreamId>) -> StreamId {
    StreamId::new(id.get().stream_id())
}
