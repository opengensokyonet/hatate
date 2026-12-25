//! The ends of a request stream that the application reads and writes, and
//! what the connection keeps of them.
//!
//! An application may hold an end and not touch it. A part that aborts
//! requests needs the stream there and then, so the connection keeps a share
//! of both ends for it. Without such a part, the ends are those of the QUIC
//! layer, which need not be shareable.
//!
//! - `handed`: the ends that a reader and a writer give up, which tell the
//!   connection when the application is done with them.
use hatate_wire::error_code::ErrorCode;
use nitori_driver::nitori_hetero::list::{FullList, List, List0, NonEmpty, for_list_shapes};
use nitori_io::{Read, Write};
use nitori_sync::IntoShared;

mod handed;
pub use handed::{RequestReceiveStream, RequestSendStream};

use super::{ConnectionComposition, PartStart};
use crate::quic::{
    AbortReading as _, Metadata, QuicLayer, ReceiveError, ReceiveStream, ResetStream as _,
    SendError, SendReport, SendStream, SharedRead, SharedWrite,
};
use crate::{
    ConnectionChoices, LayerOf, SharedConnection, StreamShareOf,
    message::CloseSideOnDrop,
    protocol::streams::Wires,
    state::{RequestReceiveEnd, RequestSendEnd},
};

/// The ends of request streams on the layer `Y`, shared as `R` requires if
/// they are.
///
/// They give the same errors, metadata and reports as the ends of the layer.
#[diagnostic::on_unimplemented(
    message = "the QUIC layer `{Y}` cannot share the ends of request streams",
    note = "a protocol part of the connection aborts requests, such as HTTP Datagrams, for which `{Y}::ReceiveStream` and `{Y}::SendStream` implement `IntoShared<{R}>`"
)]
pub trait RequestEnds<Y: QuicLayer, R>: 'static {
    /// What the application reads.
    type Receive: ReceiveStream<Family: Read<Error = ReceiveError<Y>, Metadata = Metadata<Y>>>
        + 'static;
    /// What the application writes.
    type Send: SendStream<Family: Write<(), Error = SendError<Y>, Report = SendReport<Y>>> + 'static;
    /// What the connection keeps of the receiving end.
    type KeptReceive: 'static;
    /// What the connection keeps of the sending end.
    type KeptSend: 'static;

    /// What a reader of the connection `S` gives up.
    type HandedReceive<S: ConnectionOf<Y, R, Self>>: ReceiveStream<
        Family: Read<Error = ReceiveError<Y>, Metadata = Metadata<Y>>,
    >;
    /// What a writer of the connection `S` gives up.
    type HandedSend<S: ConnectionOf<Y, R, Self>>: SendStream<
        Family: Write<(), Error = SendError<Y>, Report = SendReport<Y>>,
    >;

    /// The receiving end for the application, and what is kept of it.
    fn receive(stream: Y::ReceiveStream) -> (Self::Receive, Option<Self::KeptReceive>);
    /// The sending end for the application, and what is kept of it.
    fn send(stream: Y::SendStream) -> (Self::Send, Option<Self::KeptSend>);
    /// What a reader gives up of `stream`, whose side is open for as long
    /// as the connection keeps a share of it.
    fn hand_receive<S: ConnectionOf<Y, R, Self>>(
        stream: Self::Receive,
        side: CloseSideOnDrop<S>,
    ) -> Self::HandedReceive<S>;
    /// The same of a writer.
    fn hand_send<S: ConnectionOf<Y, R, Self>>(
        stream: Self::Send,
        side: CloseSideOnDrop<S>,
    ) -> Self::HandedSend<S>;
    /// Whether the reading of the receiving direction is over
    /// ([`AbortReading::reading_ended`](crate::quic::AbortReading::reading_ended)).
    fn reading_ended(kept: &Self::KeptReceive) -> bool;
    /// Gives the receiving direction up with `code`.
    fn abort_receive(kept: &mut Self::KeptReceive, code: ErrorCode);
    /// Resets the sending direction with `code`.
    fn abort_send(kept: &mut Self::KeptSend, code: ErrorCode);
}

/// A connection whose request streams have the ends `E`, on the layer `Y`.
pub trait ConnectionOf<Y: QuicLayer, R, E: ?Sized>:
    SharedConnection<
        Choices: ConnectionChoices<Layer = Y, StreamShare = R>,
        Composition: ConnectionComposition<Protocol: PartListRequestEnds<Ends = E>>,
    >
{
}
impl<Y: QuicLayer, R, E, S> ConnectionOf<Y, R, E> for S where
    S: SharedConnection<
            Choices: ConnectionChoices<Layer = Y, StreamShare = R>,
            Composition: ConnectionComposition<Protocol: PartListRequestEnds<Ends = E>>,
        >
{
}

type EndsOf<S> = <<<S as SharedConnection>::Composition as ConnectionComposition>::Protocol as PartListRequestEnds>::Ends;

/// The receiving end of a request stream that a reader of the connection `S`
/// gives up, without its frames.
pub type HandedReceiveOf<S> = <EndsOf<S> as RequestEnds<
    LayerOf<<S as SharedConnection>::Choices>,
    StreamShareOf<<S as SharedConnection>::Choices>,
>>::HandedReceive<S>;

/// What a reader of the connection `S` gives up. It keeps the entire frame
/// table of its connection.
pub type Released<S> =
    crate::ReleasedReceiveStream<HandedReceiveOf<S>, Wires<<S as SharedConnection>::Composition>>;
/// What a writer of the connection `S` gives up.
pub type ReleasedSend<S> = <EndsOf<S> as RequestEnds<
    LayerOf<<S as SharedConnection>::Choices>,
    StreamShareOf<<S as SharedConnection>::Choices>,
>>::HandedSend<S>;

pub(crate) fn hand_receive<S: SharedConnection>(
    stream: RequestReceiveEnd<S::Composition>,
    side: CloseSideOnDrop<S>,
) -> HandedReceiveOf<S> {
    <EndsOf<S> as RequestEnds<_, _>>::hand_receive(stream, side)
}

pub(crate) fn hand_send<S: SharedConnection>(
    stream: RequestSendEnd<S::Composition>,
    side: CloseSideOnDrop<S>,
) -> ReleasedSend<S> {
    <EndsOf<S> as RequestEnds<_, _>>::hand_send(stream, side)
}

/// The ends as the layer gave them, of which the connection keeps nothing:
/// for a part that aborts no request.
pub enum ExclusiveRequestEnds {}

impl<Y: QuicLayer<ReceiveStream: 'static, SendStream: 'static>, R> RequestEnds<Y, R>
    for ExclusiveRequestEnds
{
    type Receive = Y::ReceiveStream;
    type Send = Y::SendStream;
    type KeptReceive = !;
    type KeptSend = !;
    type HandedReceive<S: ConnectionOf<Y, R, Self>> = Y::ReceiveStream;
    type HandedSend<S: ConnectionOf<Y, R, Self>> = Y::SendStream;

    fn receive(stream: Y::ReceiveStream) -> (Self::Receive, Option<Self::KeptReceive>) {
        (stream, None)
    }
    fn send(stream: Y::SendStream) -> (Self::Send, Option<Self::KeptSend>) {
        (stream, None)
    }
    fn hand_receive<S: ConnectionOf<Y, R, Self>>(
        stream: Self::Receive,
        _: CloseSideOnDrop<S>,
    ) -> Self::HandedReceive<S> {
        stream
    }
    fn hand_send<S: ConnectionOf<Y, R, Self>>(
        stream: Self::Send,
        _: CloseSideOnDrop<S>,
    ) -> Self::HandedSend<S> {
        stream
    }
    fn reading_ended(kept: &Self::KeptReceive) -> bool {
        match *kept {}
    }
    fn abort_receive(kept: &mut Self::KeptReceive, _: ErrorCode) {
        match *kept {}
    }
    fn abort_send(kept: &mut Self::KeptSend, _: ErrorCode) {
        match *kept {}
    }
}

/// Shared ends, of which the connection keeps one share each: for a part that
/// aborts requests.
pub enum AbortableRequestEnds {}

impl<Y, R> RequestEnds<Y, R> for AbortableRequestEnds
where
    Y: QuicLayer<
            ReceiveStream: IntoShared<
                R,
                Shared: ReceiveStream<
                    Family: Read<Error = ReceiveError<Y>, Metadata = Metadata<Y>>,
                > + 'static,
            >,
            SendStream: IntoShared<
                R,
                Shared: SendStream<
                    Family: Write<(), Error = SendError<Y>, Report = SendReport<Y>>,
                > + 'static,
            >,
        >,
{
    type Receive = SharedRead<Y, R>;
    type Send = SharedWrite<Y, R>;
    type KeptReceive = SharedRead<Y, R>;
    type KeptSend = SharedWrite<Y, R>;
    type HandedReceive<S: ConnectionOf<Y, R, Self>> = RequestReceiveStream<S>;
    type HandedSend<S: ConnectionOf<Y, R, Self>> = RequestSendStream<S>;

    fn receive(stream: Y::ReceiveStream) -> (Self::Receive, Option<Self::KeptReceive>) {
        let stream = stream.into_shared();
        (stream.clone(), Some(stream))
    }
    fn send(stream: Y::SendStream) -> (Self::Send, Option<Self::KeptSend>) {
        let stream = stream.into_shared();
        (stream.clone(), Some(stream))
    }
    fn hand_receive<S: ConnectionOf<Y, R, Self>>(
        stream: Self::Receive,
        side: CloseSideOnDrop<S>,
    ) -> Self::HandedReceive<S> {
        RequestReceiveStream::new(stream, side)
    }
    fn hand_send<S: ConnectionOf<Y, R, Self>>(
        stream: Self::Send,
        side: CloseSideOnDrop<S>,
    ) -> Self::HandedSend<S> {
        RequestSendStream::new(stream, side)
    }
    fn reading_ended(kept: &Self::KeptReceive) -> bool {
        kept.reading_ended()
    }
    fn abort_receive(kept: &mut Self::KeptReceive, code: ErrorCode) {
        kept.abort_reading(code);
    }
    fn abort_send(kept: &mut Self::KeptSend, code: ErrorCode) {
        kept.reset(code);
    }
}

/// Joins what two parts need of the ends: abortable ends if either does.
pub trait JoinRequestEnds: 'static {
    /// The ends for a connection with both parts.
    type With<Other: JoinRequestEnds>: JoinRequestEnds;
}
impl JoinRequestEnds for ExclusiveRequestEnds {
    type With<Other: JoinRequestEnds> = Other;
}
impl JoinRequestEnds for AbortableRequestEnds {
    type With<Other: JoinRequestEnds> = Self;
}

/// The ends that a list of parts needs together ([`PartStart::RequestEnds`]).
pub trait PartListRequestEnds: List {
    /// Those of every part, joined.
    type Ends: JoinRequestEnds;
}
impl PartListRequestEnds for List0 {
    type Ends = ExclusiveRequestEnds;
}
macro_rules! request_ends {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<$head: PartStart, $($ty,)* $r: FullList, T: PartListRequestEnds> PartListRequestEnds
            for $krate::list::$shape<$head, $($ty,)* $r>
        where
            Self: NonEmpty<Tail = T>,
        {
            type Ends = <$head::RequestEnds as JoinRequestEnds>::With<T::Ends>;
        }
    };
}
for_list_shapes!(request_ends);
