//! The ends of the request streams that the application holds, and what the
//! connection keeps of them ([`RequestEnds`]).
use hatate_wire::error_code::ErrorCode;

use super::Layer;
use crate::{
    ConnectionComposition, StreamShareOf,
    protocol::{
        StreamSide,
        request_ends::{PartListRequestEnds, RequestEnds},
    },
    quic::QuicLayer,
};

pub(super) type EndsOf<T> = <<T as ConnectionComposition>::Protocol as PartListRequestEnds>::Ends;
type ShareOf<T> = StreamShareOf<<T as ConnectionComposition>::Choices>;

/// The receiving end of a request stream as the application has it
/// ([`RequestEnds`]).
pub type RequestReceiveEnd<T> = <EndsOf<T> as RequestEnds<Layer<T>, ShareOf<T>>>::Receive;
/// The sending end of a request stream as the application has it
/// ([`RequestEnds`]).
pub type RequestSendEnd<T> = <EndsOf<T> as RequestEnds<Layer<T>, ShareOf<T>>>::Send;
type KeptReceive<T> = <EndsOf<T> as RequestEnds<Layer<T>, ShareOf<T>>>::KeptReceive;
type KeptSend<T> = <EndsOf<T> as RequestEnds<Layer<T>, ShareOf<T>>>::KeptSend;

/// What the connection keeps of the ends of a request that the application
/// holds, while their sides are open.
pub(crate) struct KeptRequestEnds<T: ConnectionComposition> {
    receive: Option<KeptReceive<T>>,
    send: Option<KeptSend<T>>,
}

impl<T: ConnectionComposition> KeptRequestEnds<T> {
    pub(super) const fn new(receive: Option<KeptReceive<T>>, send: Option<KeptSend<T>>) -> Self {
        Self { receive, send }
    }

    /// Takes the ends of a request for the application, which gets the
    /// first two.
    pub(crate) fn share(
        receive: <Layer<T> as QuicLayer>::ReceiveStream,
        send: <Layer<T> as QuicLayer>::SendStream,
    ) -> (RequestReceiveEnd<T>, RequestSendEnd<T>, Self) {
        let (receive, kept_receive) = EndsOf::<T>::receive(receive);
        let (send, kept_send) = EndsOf::<T>::send(send);
        (receive, send, Self::new(kept_receive, kept_send))
    }

    pub(super) fn reading_ended(&self) -> bool {
        self.receive
            .as_ref()
            .is_some_and(EndsOf::<T>::reading_ended)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.receive.is_none() && self.send.is_none()
    }

    /// Takes out what is kept of `side`.
    pub(crate) fn take(&mut self, side: StreamSide) -> Option<KeptRequestEnd<T>> {
        match side {
            StreamSide::Receive => self.receive.take().map(KeptRequestEnd::Receive),
            StreamSide::Send => self.send.take().map(KeptRequestEnd::Send),
        }
    }
}

/// What the connection keeps of one end of a request.
pub(crate) enum KeptRequestEnd<T: ConnectionComposition> {
    Receive(KeptReceive<T>),
    Send(KeptSend<T>),
}

impl<T: ConnectionComposition> KeptRequestEnd<T> {
    /// Ends the direction with `code`. The layer may wake tasks of the
    /// application, so nothing borrows the connection.
    pub(crate) fn abort(&mut self, code: ErrorCode) {
        match self {
            Self::Receive(kept) => EndsOf::<T>::abort_receive(kept, code),
            Self::Send(kept) => EndsOf::<T>::abort_send(kept, code),
        }
    }
}
