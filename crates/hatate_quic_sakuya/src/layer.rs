//! The established layer.
use hatate_connection::quic::{
    BidirectionalStream, CloseReason, ConnectionClose, LayerEnd, PeerStreamLimit, QuicLayer,
    ReceiveStream, ResetStreamAt, ResetStreamAtLayer, SendStream, StreamCredit, StreamDirection,
};
use hatate_wire::error_code::ErrorCode;
use nitori_sync::{IsExclusive, SyncShare};
use sakuya_connection::{
    prelude::{
        AcceptStreams, CloseLayerConnection, ConnectionCloseCause, EstablishedLayerEnded,
        OpenStreams,
    },
    v1::{
        application_handles::stream::StreamWriter,
        close::{ApplicationClose, LocalCloseCause, TransportClose},
    },
};
use sakuya_connection_reset_stream_at::{LocalResetStreamAt, PeerResetStreamAt};
use sakuya_stream_v1::connection::{
    ApplicationImmediateClose, CloseReason as SakuyaCloseReason, ImmediateClose,
    LayerEnd as SakuyaLayerEnd, LayerEndedError, TransportImmediateClose,
};

use sakuya_var_int::VarInt;
use sakuya_wire_v1::stream_id::Directionality;

use crate::{
    codes::http3_code,
    mapped::Mapped,
    receive::{Observations, ReceiveAdapter},
    send::SendAdapter,
};

/// An established layer of a sakuya connection as the layer an HTTP/3
/// connection runs on.
///
/// `L` is the handle of the layer. `D` is what the layer sends and receives
/// datagrams through: nothing after [`new`](Self::new), the layer's
/// [`DatagramHandles`](crate::DatagramHandles) after
/// [`try_with_datagrams`](Self::try_with_datagrams).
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

type Failure<L> = LayerEndedError<<L as ConnectionCloseCause>::CloseCause>;
type Receive<L> = ReceiveAdapter<<L as OpenStreams>::ReceiveStream, Observations<L>>;
type Send<L> = SendAdapter<<L as OpenStreams>::SendStream>;
type Writer<L> = StreamWriter<<L as OpenStreams>::SendStream>;
/// Both ends of a stream, as sakuya gives them.
type Halves<L> = (Writer<L>, <L as OpenStreams>::ReceiveStream);

fn send<L: OpenStreams<SendStream: IsExclusive>>(
    given: Result<Writer<L>, Failure<L>>,
) -> Result<Send<L>, Failure<L>> {
    given.map(SendAdapter::new)
}

fn both<
    L: OpenStreams<SendStream: IsExclusive, ReceiveStream: IsExclusive> + EstablishedLayerEnded,
>(
    layer: L,
    given: Result<Halves<L>, Failure<L>>,
) -> Result<BidirectionalStream<Receive<L>, Send<L>>, Failure<L>> {
    given.map(|(writer, reader)| BidirectionalStream {
        receive: ReceiveAdapter::new(reader, layer),
        send: SendAdapter::new(writer),
    })
}

fn connection_close(close: ImmediateClose) -> ConnectionClose {
    match close {
        ImmediateClose::Application(ApplicationImmediateClose {
            code,
            reason_phrase,
        }) => ConnectionClose::Application {
            code: http3_code(code),
            reason_phrase,
        },
        ImmediateClose::Transport(TransportImmediateClose {
            code,
            frame_type,
            reason_phrase,
        }) => ConnectionClose::Transport {
            code: code.get(),
            frame_type,
            reason_phrase,
        },
    }
}

fn close_reason<E, H, A, R>(reason: SakuyaCloseReason<LocalCloseCause<E, H, A, R>>) -> CloseReason
where
    E: TransportClose,
    H: TransportClose,
    A: ApplicationClose,
{
    match reason {
        SakuyaCloseReason::Peer(close) => CloseReason::Peer(connection_close(close)),
        SakuyaCloseReason::Local(cause) => match cause.immediate_close() {
            Some(close) => CloseReason::Local(connection_close(close)),
            None => CloseReason::Aborted,
        },
        SakuyaCloseReason::IdleTimeout => CloseReason::IdleTimeout,
        SakuyaCloseReason::StatelessReset => CloseReason::StatelessReset,
        // Only a client ends for the first two. HTTP/3 meets them on the layer
        // for 0-RTT, which is there before the server has answered.
        SakuyaCloseReason::VersionNegotiation { .. }
        | SakuyaCloseReason::RetryAbandoned
        | SakuyaCloseReason::Aborted(_) => CloseReason::Aborted,
    }
}

fn layer_end<E, H, A, R>(end: SakuyaLayerEnd<LocalCloseCause<E, H, A, R>>) -> LayerEnd
where
    E: TransportClose,
    H: TransportClose,
    A: ApplicationClose,
{
    match end {
        SakuyaLayerEnd::ConnectionClosed(reason) => LayerEnd::ConnectionClosed {
            reason: close_reason(reason),
        },
        SakuyaLayerEnd::ZeroRttRejected => LayerEnd::ZeroRttRejected,
    }
}

impl<L, D, E, H, A, R> QuicLayer for LayerAdapter<L, D>
where
    LocalCloseCause<E, H, A, R>: core::fmt::Debug,
    E: TransportClose,
    H: TransportClose,
    A: ApplicationClose,
    L: OpenStreams<
            CloseCause = LocalCloseCause<E, H, A, R>,
            SendStream: IsExclusive,
            ReceiveStream: IsExclusive,
        > + AcceptStreams<
            SendStream = <L as OpenStreams>::SendStream,
            ReceiveStream = <L as OpenStreams>::ReceiveStream,
        > + EstablishedLayerEnded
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
    type AcceptUnidirectional<'a> = impl Future<Output = Result<Receive<L>, Failure<L>>>;
    type OpenUnidirectional<'a> = Mapped<L::OpenUni, Result<Send<L>, Failure<L>>>;
    type AcceptBidirectional<'a> =
        impl Future<Output = Result<BidirectionalStream<Receive<L>, Send<L>>, Failure<L>>>;
    type OpenBidirectional<'a> =
        impl Future<Output = Result<BidirectionalStream<Receive<L>, Send<L>>, Failure<L>>>;
    type Ended<'a> = Mapped<L::Ended<'a>, LayerEnd>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        let layer = self.layer.clone();
        let stream = self.layer.accept_uni();
        async move { Ok(ReceiveAdapter::new(stream.await?, layer)) }
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        Mapped::new(self.layer.open_uni(), send::<L>)
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        let layer = self.layer.clone();
        let stream = self.layer.accept_bi();
        async move { both::<L>(layer, stream.await) }
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        let layer = self.layer.clone();
        let stream = self.layer.open_bi();
        async move { both::<L>(layer, stream.await) }
    }

    fn close(&self, code: ErrorCode) {
        self.layer.close_connection(code.into());
    }

    fn ended(&self) -> Self::Ended<'_> {
        Mapped::new(self.layer.ended(), layer_end)
    }
}

fn directionality(direction: StreamDirection) -> Directionality {
    match direction {
        StreamDirection::Bidirectional => Directionality::Bidirectional,
        StreamDirection::Unidirectional => Directionality::Unidirectional,
    }
}

impl<L, D> PeerStreamLimit for LayerAdapter<L, D>
where
    Self: QuicLayer<Error = Failure<L>>,
    L: sakuya_connection::prelude::PeerStreamLimit,
{
    fn peer_limit(&self, direction: StreamDirection) -> Result<VarInt, Self::Error> {
        self.layer
            .peer_limit(directionality(direction))
            .map(Into::into)
    }
}

impl<L, D> StreamCredit for LayerAdapter<L, D>
where
    Self: QuicLayer<Error = Failure<L>>,
    L: sakuya_connection::prelude::StreamCredit,
{
    type WaitForCredit<'a>
        = L::WaitForCredit
    where
        Self: 'a;

    fn can_open(&self, direction: StreamDirection) -> Result<bool, Self::Error> {
        self.layer.can_open(directionality(direction))
    }

    fn wait_for_credit(&self, direction: StreamDirection) -> Self::WaitForCredit<'_> {
        self.layer.wait_for_credit(directionality(direction))
    }
}

/// Query the two independent advertisements on the established layer.
impl<L, D> ResetStreamAtLayer for LayerAdapter<L, D>
where
    Self: QuicLayer<Error = LayerEndedError<L::CloseCause>, SendStream: ResetStreamAt>,
    L: LocalResetStreamAt + PeerResetStreamAt,
{
    fn local_advertises_reset_stream_at(&self) -> Result<bool, Self::Error> {
        self.layer.local_advertises_reset_stream_at()
    }

    fn peer_advertises_reset_stream_at(&self) -> Result<bool, Self::Error> {
        self.layer.peer_supports_reset_stream_at()
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use sakuya_stream_v1::connection::AbortCause;
    use sakuya_wire_v1::{
        application_error::ApplicationErrorCode, transport_error::TransportErrorCode,
    };
    use std::sync::Arc;

    use super::*;
    use crate::codes::application_code;

    /// The application of the tests closes with no error.
    struct Done;

    impl ApplicationClose for Done {
        fn code(&self) -> ApplicationErrorCode {
            application_code(ErrorCode::H3_NO_ERROR)
        }
    }

    type Reason = SakuyaCloseReason<LocalCloseCause<!, !, Done, ()>>;

    #[test]
    fn an_end_without_a_close_is_not_a_close_of_this_endpoint() {
        for reason in [
            Reason::Local(Arc::new(LocalCloseCause::LinkEnded(()))),
            Reason::VersionNegotiation {
                versions: Arc::new([]),
            },
            Reason::RetryAbandoned,
            Reason::Aborted(AbortCause::DriverDropped),
        ] {
            assert_eq!(close_reason(reason), CloseReason::Aborted);
        }
    }

    #[test]
    fn a_close_of_the_transport_keeps_every_field() {
        let reason = Reason::Peer(ImmediateClose::Transport(TransportImmediateClose {
            code: TransportErrorCode::APPLICATION_ERROR,
            frame_type: Some(VarInt::from_u32(6)),
            reason_phrase: Bytes::from_static(b"bad"),
        }));
        assert_eq!(
            close_reason(reason),
            CloseReason::Peer(ConnectionClose::Transport {
                code: VarInt::from_u32(0x0c),
                frame_type: Some(VarInt::from_u32(6)),
                reason_phrase: Bytes::from_static(b"bad"),
            })
        );
    }
}
