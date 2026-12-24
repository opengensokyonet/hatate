//! The established layer.
use hatate_connection::quic::{
    BidirectionalStream, LayerEnd, QuicLayer, ReceiveStream, ResetStreamAt, ResetStreamAtLayer,
    SendStream,
};
use hatate_wire::error_code::ErrorCode;
use nitori_sync::{IsExclusive, SyncShare};
use sakuya_connection::{
    prelude::{AcceptStreams, AwaitLayerEnd, CloseLayerConnection, OpenStreams},
    v1::application_handles::stream::StreamWriter,
};
use sakuya_connection_reset_stream_at::PeerResetStreamAt;
use sakuya_stream_v1::connection::{LayerEnd as SakuyaLayerEnd, LayerEndedError};

use crate::{mapped::Mapped, receive::ReceiveAdapter, send::SendAdapter};

/// An established layer of a sakuya connection as the layer an HTTP/3
/// connection runs on.
///
/// `L` is the handle of the layer. `D` is what the layer sends and receives
/// datagrams through: nothing after [`new`](Self::new), the layer's
/// [`DatagramHandles`](crate::DatagramHandles) after
/// [`with_datagrams`](Self::with_datagrams).
///
/// It closes the connection through the layer
/// ([`CloseLayerConnection`]), so an HTTP/3 connection that is still busy with
/// a layer whose 0-RTT was rejected does not close the connection for the one
/// on the layer that took its place.
#[derive(Clone, Debug)]
pub struct LayerAdapter<L, D = ()> {
    pub(crate) layer: L,
    pub(crate) datagrams: D,
}

impl<L> LayerAdapter<L> {
    /// The layer of `layer`, without datagrams.
    pub const fn new(layer: L) -> Self {
        Self {
            layer,
            datagrams: (),
        }
    }
}

type Failure<L> = LayerEndedError<<L as OpenStreams>::CloseCause>;
type Receive<L> = ReceiveAdapter<<L as OpenStreams>::ReceiveStream>;
type Send<L> = SendAdapter<<L as OpenStreams>::SendStream>;
type Writer<L> = StreamWriter<<L as OpenStreams>::SendStream>;
/// Both ends of a stream, as sakuya gives them.
type Halves<L> = (Writer<L>, <L as OpenStreams>::ReceiveStream);

fn receive<L: OpenStreams>(
    given: Result<L::ReceiveStream, Failure<L>>,
) -> Result<Receive<L>, Failure<L>> {
    given.map(ReceiveAdapter::new)
}

fn send<L: OpenStreams>(given: Result<Writer<L>, Failure<L>>) -> Result<Send<L>, Failure<L>> {
    given.map(SendAdapter::new)
}

fn both<L: OpenStreams>(
    given: Result<Halves<L>, Failure<L>>,
) -> Result<BidirectionalStream<Receive<L>, Send<L>>, Failure<L>> {
    given.map(|(writer, reader)| BidirectionalStream {
        receive: ReceiveAdapter::new(reader),
        send: SendAdapter::new(writer),
    })
}

fn layer_end<C>(end: SakuyaLayerEnd<C>) -> LayerEnd {
    match end {
        SakuyaLayerEnd::ConnectionClosed(_) => LayerEnd::ConnectionClosed,
        SakuyaLayerEnd::ZeroRttRejected => LayerEnd::ZeroRttRejected,
    }
}

impl<L, D> QuicLayer for LayerAdapter<L, D>
where
    L: OpenStreams<CloseCause: core::fmt::Debug>
        + AcceptStreams<
            SendStream = <L as OpenStreams>::SendStream,
            ReceiveStream = <L as OpenStreams>::ReceiveStream,
            CloseCause = <L as OpenStreams>::CloseCause,
        > + AwaitLayerEnd
        + CloseLayerConnection<ApplicationError: From<ErrorCode>>
        + Clone
        + 'static,
    D: Clone + 'static,
    Receive<L>: ReceiveStream + IsExclusive,
    Send<L>: SendStream + IsExclusive,
{
    type Error = Failure<L>;
    type ReceiveStream = Receive<L>;
    type SendStream = Send<L>;
    type DefaultShare = SyncShare;
    type AcceptUnidirectional<'a> = Mapped<L::AcceptUni, Result<Receive<L>, Failure<L>>>;
    type OpenUnidirectional<'a> = Mapped<L::OpenUni, Result<Send<L>, Failure<L>>>;
    type AcceptBidirectional<'a> =
        Mapped<L::AcceptBi, Result<BidirectionalStream<Receive<L>, Send<L>>, Failure<L>>>;
    type OpenBidirectional<'a> =
        Mapped<L::OpenBi, Result<BidirectionalStream<Receive<L>, Send<L>>, Failure<L>>>;
    type Ended<'a> = Mapped<L::Ended<'a>, LayerEnd>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        Mapped::new(self.layer.accept_uni(), receive::<L>)
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        Mapped::new(self.layer.open_uni(), send::<L>)
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        Mapped::new(self.layer.accept_bi(), both::<L>)
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        Mapped::new(self.layer.open_bi(), both::<L>)
    }

    fn close(&self, code: ErrorCode) {
        self.layer.close_connection(code.into());
    }

    fn ended(&self) -> Self::Ended<'_> {
        Mapped::new(self.layer.ended(), layer_end)
    }
}

/// Only for a composition that announces `reset_stream_at` itself.
impl<L, D> ResetStreamAtLayer for LayerAdapter<L, D>
where
    Self: QuicLayer<Error = LayerEndedError<L::CloseCause>, SendStream: ResetStreamAt>,
    L: PeerResetStreamAt,
{
    fn peer_advertises_reset_stream_at(&self) -> Result<bool, Self::Error> {
        self.layer.peer_supports_reset_stream_at()
    }
}
