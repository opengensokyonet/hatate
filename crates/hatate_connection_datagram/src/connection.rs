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
use snafu::Snafu;

use crate::{
    store::{DatagramStore, Effects, WaiterKey},
    streams::{DatagramAuthority, StreamDatagrams, StreamDatagramsRemains},
};

/// The request has no semantics for HTTP datagrams ([RFC 9297 §2]).
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the request has no semantics for HTTP datagrams"))]
pub struct NoDatagramSemanticsError;

/// What the layer of the connection `S` tells of each datagram.
pub(crate) type MetadataOf<S> =
    <LayerOf<<S as SharedConnection>::Choices> as DatagramLayer>::DatagramMetadata;

/// How the layer of the connection `S` fails.
pub(crate) type LayerErrorOf<S> = <LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::Error;

/// What the driver lends the components and copies of a connection of the
/// composition `T`, together. Not stable.
#[doc(hidden)]
pub type DatagramNeeds<T> = List![
    Mut<StreamDatagrams<LayerOf<<T as ConnectionComposition>::Choices>>>,
    Ref<PeerSide<T>>,
    Ref<LocalSide>
];

/// A shared connection whose composition lists HTTP Datagrams
/// ([`Part`](crate::Part)): its layer sends and receives datagrams, and its
/// driver has the datagrams of the request streams, of which it leaves
/// [`StreamDatagramsRemains`] outside the tree. Not stable.
#[doc(hidden)]
pub trait DatagramConnection:
    SharedConnection<
        Choices: ConnectionChoices<Layer: DatagramLayer>,
        Composition: ConnectionComposition<
            Protocol: FindPartKept<Self::Composition, crate::Part>,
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
    <S::Composition as ConnectionComposition>::Protocol: FindPartKept<S::Composition, crate::Part>,
    <S::Composition as ConnectionComposition>::Driver: Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            DatagramNeeds<S::Composition>,
        >,
{
}

/// Borrows the datagrams and the settings of `connection`, or what it left of
/// the datagrams once it ended.
pub(crate) fn lend_datagrams<S: DatagramConnection, R>(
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
pub(crate) fn with_store<S: DatagramConnection, R>(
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
pub(crate) fn let_go<M>(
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
pub(crate) fn quarter_stream_id(stream: StreamId) -> VarIntField<QuarterStreamId> {
    VarIntField::shortest(
        QuarterStreamId::of_stream_id(stream.get())
            // invariant: a request stream is a client-initiated bidirectional
            // stream, whose ID is four times a Quarter Stream ID.
            .expect("a request stream has a Quarter Stream ID"),
    )
}

/// The request stream that `id` names.
pub(crate) const fn stream_of(id: VarIntField<QuarterStreamId>) -> StreamId {
    StreamId::new(id.get().stream_id())
}
