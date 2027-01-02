//! The driver part of HTTP Datagrams: what it keeps on the connection node
//! ([`StreamDatagrams`]), the call that receives the datagrams of the peer,
//! and what it is told of the request streams. Not stable.

use core::marker::PhantomData;

use hatate_connection::{
    ConnectionChoices, ConnectionComposition, LayerOf, RequestStreamRole, SharedConnection,
    driver_declarations::{
        Closing, Connection, ConnectionStart, Incoming, NotRequest, Quic, Wakes,
    },
    error::ConnectionError,
    protocol::{
        FindPartKept, PartKeeps, RequestAbort, RequestAbortHandle, SettledRequestHead, StreamSide,
        TrackRequestStreams,
        stream_ends::{PartStreamEnds, ReceiveStart, SendStart, StreamEndsOf},
    },
    quic::{DatagramLayer, PeerStreamLimit, StreamDirection, StreamId},
};
use hatate_wire::Role;
use hatate_wire_datagram::read_datagram;
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds as _, RootOf},
    component::{ArgsOf, Build, Component, Part, PartList},
    driver::Lend,
    export_needs,
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    nitori_hetero::{List, list_pat},
    part,
    react::Reaction,
};
use nitori_io::Value;

use nitori_driver::nitori_hetero::list::{List0, List1};

use crate::{
    QueueBounds,
    connection::{DatagramConnection, DatagramNeeds, MetadataOf},
    receive::DatagramReceive,
    send::DatagramSend,
    store::{DatagramStore, Effects, RequestHead},
    streams::{Admission, StreamDatagrams, StreamDatagramsRemains},
};

#[cfg(test)]
mod tests;

/// The arguments of the driver part of HTTP Datagrams, from
/// [`Config`](crate::Config). Not stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramDriverArgs {
    /// [`Config::stream_queue`](crate::Config::stream_queue).
    pub(crate) stream_queue: QueueBounds,
    /// [`Config::unclaimed`](crate::Config::unclaimed).
    pub(crate) unclaimed: QueueBounds,
    /// Whether this endpoint sends SETTINGS_H3_DATAGRAM with the value 1.
    pub(crate) sent_h3_datagram: bool,
}

#[derive(Numbered)]
/// Identity of the HTTP Datagrams driver part.
pub struct DatagramDriverPartTag;

/// The driver part of HTTP Datagrams: the datagrams of the request streams
/// on the connection node, and the call that receives them.
pub struct DatagramDriverPart<T>(PhantomData<fn() -> T>);

impl<T> Numbered for DatagramDriverPart<T> {
    type Number = <DatagramDriverPartTag as Numbered>::Number;
}

part! {
    pub impl<T: ConnectionComposition, L> Part<L> for DatagramDriverPart<T>
    where
        LayerOf<T::Choices>: DatagramLayer,
    {
        type Args = DatagramDriverArgs;
        components [Connection<T>: [StreamDatagrams<LayerOf<T::Choices>>]];
        calls [Connection<T>: [ReceiveDatagrams<T>]];
        reactions [Connection<T>: [NotRequest => RemovePending<T>]];
    }
}

/// Discard queued datagrams for a non-request stream.
pub struct RemovePending<T>(PhantomData<fn() -> T>);
#[export_needs(export)]
impl<T: ConnectionComposition> Reaction<NotRequest> for RemovePending<T>
where
    LayerOf<T::Choices>: DatagramLayer,
{
    type Needs = List![Mut<StreamDatagrams<LayerOf<T::Choices>>>];
    fn run<P: Pos>(list_pat![datagrams]: View<'_, Self::Needs, P>, stream: StreamId) {
        datagrams.refused(stream);
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Build<DatagramDriverPart<T>, L, Connection<T>>
    for StreamDatagrams<LayerOf<T::Choices>>
where
    LayerOf<T::Choices>: DatagramLayer,
{
    fn build<P: Pos>(
        start: &mut ConnectionStart<T>,
        own: &DatagramDriverArgs,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self::new(*own, start.layer_clone(), start.wakes())
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Component<DatagramDriverPart<T>, L, Connection<T>>
    for StreamDatagrams<LayerOf<T::Choices>>
where
    LayerOf<T::Choices>: DatagramLayer,
{
}

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for ReceiveDatagrams<T>
where
    LayerOf<T::Choices>: DatagramLayer,
{
    type Needs = List![
        Mut<StreamDatagrams<LayerOf<T::Choices>>>,
        Mut<Quic<LayerOf<T::Choices>>>,
        Mut<Closing>,
        Ref<Incoming<T>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        ReceiveDatagrams::new()
    }
}

/// Receives the datagrams of the peer for as long as the layer lasts, and
/// keeps each for its request stream ([`StreamDatagrams`]), reading the
/// queue of requests for the streams that wait to be accepted. A datagram that
/// cannot be read fails the connection with H3_DATAGRAM_ERROR
/// ([RFC 9297 §2.1]). A valid ID outside the server's advertised stream
/// count fails it with H3_ID_ERROR. Either failure or layer end ends the call.
///
/// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
#[call]
pub async fn receive_datagrams<
    T: ConnectionComposition,
    W: CallFamily<C = ReceiveDatagrams<T>, K = Connection<T>>,
>(
    host: &mut impl LentAccess<Family = W>,
) where
    LayerOf<T::Choices>: DatagramLayer,
{
    let (layer, role) = host.with(|mut view| {
        let list_pat![_, quic, _, _] = view.needs();
        (quic.layer_mut().clone(), quic.role())
    });
    while let Ok(Value { value, metadata }) = layer.receive_datagram().await {
        let datagram = match read_datagram(value) {
            Ok(datagram) => datagram,
            Err(source) => {
                host.with(|mut view| {
                    let list_pat![_, _, closing, _] = view.needs();
                    closing.fail(ConnectionError::Datagram { source });
                });
                return;
            }
        };
        let quarter_stream_id = datagram.quarter_stream_id().get();
        if role == Role::Server {
            let Ok(limit) = layer.peer_limit(StreamDirection::Bidirectional) else {
                return;
            };
            if quarter_stream_id.get() >= limit {
                host.with(|mut view| {
                    let list_pat![_, _, closing, _] = view.needs();
                    closing.fail(ConnectionError::DatagramStreamOutOfRange {
                        quarter_stream_id,
                        limit,
                    });
                });
                return;
            }
        }
        host.with(|mut view| {
            let list_pat![datagrams, _, _, incoming] = view.needs();
            datagrams.received(
                StreamId::new(quarter_stream_id.stream_id()),
                Value {
                    value: datagram.into_payload(),
                    metadata,
                },
                |stream| {
                    if role == Role::Client {
                        // A client creates its own requests. No missing record
                        // can be waiting for a peer stream to arrive.
                        Admission::Retired
                    } else if incoming.pending(stream) {
                        Admission::Pending
                    } else if incoming.may_arrive(stream) {
                        Admission::Unseen
                    } else {
                        Admission::Retired
                    }
                },
                |stream| incoming.reading_ended(stream),
            );
        });
    }
}

hatate_connection::__composition! {
    @capability
    #[diagnostic::on_unimplemented(
        message = "connection `{Self}` cannot lend the HTTP datagrams of its request streams"
    )]
    trait LendsStreamDatagrams: ConnectionComposition<
        Choices: ConnectionChoices<Layer: DatagramLayer>,
        Driver: Lend<RootOf<Self::Driver>, DatagramNeeds<Self>>,
    >
}

/// The connection answers for a request until the application or a protocol
/// does.
impl<T: LendsStreamDatagrams> TrackRequestStreams<T> for crate::Part
where
    T::Protocol: FindPartKept<T, crate::Part>,
{
    const TRACKS: bool = true;
    type Later = alloc::vec::Vec<
        Value<bytes::Bytes, <LayerOf<T::Choices> as DatagramLayer>::DatagramMetadata>,
    >;

    fn refused_from(driver: &mut hatate_connection::ConnectionOp<'_, T>, first: StreamId) {
        with_datagrams(driver, |datagrams| datagrams.refused_from(first));
    }

    fn delivered(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
        abort: RequestAbortHandle,
    ) {
        with_datagrams(driver, |datagrams| datagrams.delivered(stream, abort));
    }

    fn request_head_settled(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
        head: SettledRequestHead<'_>,
    ) {
        let head = match head {
            SettledRequestHead::Ordinary | SettledRequestHead::Connect => {
                RequestHead::WithoutProtocol
            }
            SettledRequestHead::ExtendedConnect { .. } => RequestHead::ExtendedConnect,
        };
        with_datagrams(driver, |datagrams| {
            datagrams.request_head_settled(stream, head)
        });
    }

    fn request_head_given_up(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
    ) {
        // The application may take the stream out after the connection ended.
        with_store_in::<T>(driver, |store, _| store.head_given_up(stream));
    }

    fn side_closed(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
        side: StreamSide,
    ) {
        with_datagrams(driver, |datagrams| datagrams.side_closed(stream, side));
    }

    fn collect_wakes(driver: &mut hatate_connection::ConnectionOp<'_, T>, wakes: &mut Wakes) {
        with_datagrams(driver, |datagrams| datagrams.give_wakes(wakes));
    }

    fn collect_later(driver: &mut hatate_connection::ConnectionOp<'_, T>, later: &mut Self::Later) {
        let aborts = with_datagrams(driver, |datagrams| {
            datagrams.release_retired(later);
            datagrams.take_aborts()
        });
        for (stream, side) in aborts.unwrap_or_default() {
            driver.abort_request_end(stream, side, RequestAbort::DatagramWithoutSemantics);
        }
    }
}

/// What HTTP Datagrams puts in the ends of a request stream.
pub enum DatagramEnds {}

impl<T: LendsStreamDatagrams> PartStreamEnds<T> for crate::Part
where
    T::Protocol: FindPartKept<T, crate::Part>,
{
    type Ends = DatagramEnds;
}

impl<T: LendsStreamDatagrams> StreamEndsOf<T, crate::Part> for DatagramEnds
where
    T::Protocol: FindPartKept<T, crate::Part>,
{
    type Receive<S, R>
        = List1<DatagramReceive<S>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    type Send<S, R>
        = List1<DatagramSend<S>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    fn receive<S, R>(start: &mut ReceiveStart<S>) -> List1<DatagramReceive<S>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        List1(
            DatagramReceive::new(
                start.connection().clone(),
                start.connection_identity(),
                start.stream_id(),
            ),
            List0,
        )
    }
    fn send<S, R>(start: &mut SendStart<S>) -> List1<DatagramSend<S>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        List1(
            DatagramSend::new(
                start.connection().clone(),
                start.connection_identity(),
                start.stream_id(),
            ),
            List0,
        )
    }
}

impl<T: LendsStreamDatagrams> PartKeeps<T> for crate::Part {
    type Kept = StreamDatagramsRemains<LayerOf<T::Choices>>;

    fn take_kept(driver: &mut hatate_connection::ConnectionOp<'_, T>) -> Self::Kept {
        with_datagrams(driver, StreamDatagrams::take_remains).unwrap_or_default()
    }
}

/// Runs `op` on the datagrams of the request streams of `driver`, or gives
/// `None` when the driver cannot be entered: it ended, or an earlier entry
/// panicked, and the connection is not used after that.
fn with_datagrams<T: LendsStreamDatagrams, R>(
    driver: &mut hatate_connection::ConnectionOp<'_, T>,
    op: impl FnOnce(&mut StreamDatagrams<LayerOf<T::Choices>>) -> R,
) -> Option<R> {
    driver.lend_checked::<DatagramNeeds<T>, _>(
        nitori_driver::driver::AuthorizedProof::new(nitori_driver::nitori_hetero::list![
            crate::DatagramAuthority::grant(),
            (),
            ()
        ]),
        |list_pat![datagrams, _, _]| op(datagrams),
    )
}

/// Runs `op` on the store of the connection `S`, whose `driver` is borrowed
/// already.
pub(crate) fn with_store_of<S: DatagramConnection>(
    driver: &mut hatate_connection::ConnectionOp<'_, S::Composition>,
    op: impl FnOnce(&mut DatagramStore<MetadataOf<S>>, &mut Effects),
) {
    with_store_in(driver, op);
}

/// Runs `op` on the store of `driver`, or on what the connection left of it
/// once it ended.
fn with_store_in<T: LendsStreamDatagrams>(
    driver: &mut hatate_connection::ConnectionOp<'_, T>,
    op: impl FnOnce(
        &mut DatagramStore<<LayerOf<T::Choices> as DatagramLayer>::DatagramMetadata>,
        &mut Effects,
    ),
) where
    T::Protocol: FindPartKept<T, crate::Part>,
{
    let mut op = Some(op);
    let live = with_datagrams(driver, |datagrams| {
        if let Some(op) = op.take() {
            datagrams.with_store(op);
        }
    });
    if live.is_none()
        && let Some(op) = op
    {
        driver.with_part_kept_mut::<crate::Part, _>(|kept| kept.with_store(op));
    }
}
