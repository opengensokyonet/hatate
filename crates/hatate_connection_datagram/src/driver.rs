//! The driver part of HTTP Datagrams: what it keeps on the connection node
//! ([`StreamDatagrams`]), the call that receives the datagrams of the peer,
//! and what it is told of the request streams. Not stable.
#![allow(
    missing_docs,
    reason = "its call is public for the hidden driver declarations only, and the fields of a call have no documentation"
)]

use alloc::vec::Vec;
use core::marker::PhantomData;

use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionDriver, LayerOf, RequestStreamRole,
    SharedConnection,
    driver_declarations::{
        Closing, Connection, ConnectionStart, Incoming, NotRequest, Quic, Wakes,
    },
    error::ConnectionError,
    protocol::{
        ContentField, FindPartKept, PartKeeps, RequestAbort, RequestAbortHandle,
        SettledRequestHead, StreamSide, TrackRequestStreams,
        stream_ends::{PartStreamEnds, ReceiveStart, SendStart, StreamEndsOf},
    },
    quic::{DatagramLayer, StreamId},
};
use iku_semantics::{protocol::Protocol, status::StatusCode};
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatagramDriverArgs {
    /// [`Config::stream_queue`](crate::Config::stream_queue).
    pub(crate) stream_queue: QueueBounds,
    /// [`Config::unclaimed`](crate::Config::unclaimed).
    pub(crate) unclaimed: QueueBounds,
    /// Whether this endpoint sends SETTINGS_H3_DATAGRAM with the value 1.
    pub(crate) sent_h3_datagram: bool,
    /// [`Config::datagram_protocols`](crate::Config::datagram_protocols).
    pub(crate) datagram_protocols: Vec<Protocol>,
}

#[derive(Numbered)]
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
        Self::new(own.clone(), start.layer_clone(), start.wakes())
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
/// ([RFC 9297 §2.1]), and the call ends; it ends as well when the layer
/// ends, which it does when the connection ends.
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
    let layer = host.with(|mut view| {
        let list_pat![_, quic, _, _] = view.needs();
        quic.layer_mut().clone()
    });
    while let Ok(datagram) = layer.receive_datagram().await {
        let failed = host.with(|mut view| {
            let list_pat![datagrams, quic, closing, incoming] = view.needs();
            match datagrams.received(
                datagram,
                |stream| {
                    if quic.role() == hatate_wire::Role::Client {
                        Admission::Unseen
                    } else if incoming.pending(stream) {
                        Admission::Pending
                    } else if incoming.may_arrive(stream) {
                        Admission::Unseen
                    } else {
                        Admission::Retired
                    }
                },
                |stream| incoming.reading_ended(stream),
            ) {
                Ok(()) => false,
                Err(source) => {
                    closing.fail(ConnectionError::Datagram { source });
                    true
                }
            }
        });
        if failed {
            return;
        }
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

/// The connection answers for a request until the application does, or a
/// protocol that uses datagrams.
impl<T: LendsStreamDatagrams> TrackRequestStreams<T> for crate::Part
where
    T::Protocol: FindPartKept<T, crate::Part>,
{
    const TRACKS: bool = true;

    fn delivered(driver: &mut ConnectionDriver<T>, stream: StreamId, abort: RequestAbortHandle) {
        with_datagrams(driver, |datagrams| datagrams.delivered(stream, abort));
    }

    fn request_head_settled(
        driver: &mut ConnectionDriver<T>,
        stream: StreamId,
        head: SettledRequestHead<'_>,
    ) {
        with_datagrams(driver, |datagrams| {
            let head = match head {
                SettledRequestHead::Ordinary | SettledRequestHead::Connect => {
                    RequestHead::WithoutProtocol
                }
                SettledRequestHead::ExtendedConnect { protocol, .. } => {
                    RequestHead::ExtendedConnect {
                        listed: datagrams.lists(protocol) || a_part_uses_datagrams::<T>(protocol),
                    }
                }
            };
            datagrams.request_head_settled(stream, head);
        });
    }

    fn request_head_given_up(driver: &mut ConnectionDriver<T>, stream: StreamId) {
        with_datagrams(driver, |datagrams| datagrams.request_head_given_up(stream));
    }

    fn side_closed(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
        with_datagrams(driver, |datagrams| datagrams.side_closed(stream, side));
    }

    fn final_response(
        driver: &mut ConnectionDriver<T>,
        stream: StreamId,
        _: StreamSide,
        status: StatusCode,
        _: Option<ContentField>,
    ) {
        with_datagrams(driver, |datagrams| datagrams.final_response(stream, status));
    }

    fn collect_wakes(driver: &mut ConnectionDriver<T>, wakes: &mut Wakes) {
        with_datagrams(driver, |datagrams| datagrams.give_wakes(wakes));
    }

    fn collect_later(driver: &mut ConnectionDriver<T>, (): &mut ()) {
        for (stream, side) in
            with_datagrams(driver, StreamDatagrams::take_aborts).unwrap_or_default()
        {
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

impl<T: LendsStreamDatagrams> StreamEndsOf<T> for DatagramEnds
where
    T::Protocol: FindPartKept<T, crate::Part>,
{
    type Receive<S, R>
        = DatagramReceive<S>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    type Send<S, R>
        = DatagramSend<S>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    fn receive<S, R>(start: &mut ReceiveStart<S>) -> DatagramReceive<S>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        DatagramReceive::new(start.connection().clone(), start.stream_id())
    }
    fn send<S, R>(start: &mut SendStart<S>) -> DatagramSend<S>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        DatagramSend::new(start.connection().clone(), start.stream_id())
    }
}

fn a_part_uses_datagrams<T: ConnectionComposition>(protocol: &Protocol) -> bool {
    <T::Protocol as TrackRequestStreams<T>>::uses_datagrams(protocol)
}

impl<T: LendsStreamDatagrams> PartKeeps<T> for crate::Part {
    type Kept = StreamDatagramsRemains<LayerOf<T::Choices>>;

    fn take_kept(driver: &mut ConnectionDriver<T>) -> Self::Kept {
        with_datagrams(driver, StreamDatagrams::take_remains).unwrap_or_default()
    }
}

/// Runs `op` on the datagrams of the request streams of `driver`, or gives
/// `None` when the driver cannot be entered: it ended, or an earlier entry
/// panicked, and the connection is not used after that.
fn with_datagrams<T: LendsStreamDatagrams, R>(
    driver: &mut ConnectionDriver<T>,
    op: impl FnOnce(&mut StreamDatagrams<LayerOf<T::Choices>>) -> R,
) -> Option<R> {
    driver.lend::<DatagramNeeds<T>, _>(|list_pat![datagrams, _, _]| op(datagrams))
}

/// Runs `op` on the store of the connection `S`, whose `driver` is borrowed
/// already.
pub(crate) fn with_store_of<S: DatagramConnection>(
    driver: &mut ConnectionDriver<S::Composition>,
    op: impl FnOnce(&mut DatagramStore<MetadataOf<S>>, &mut Effects),
) {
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
