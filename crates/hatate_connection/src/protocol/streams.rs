//! Connect the wire table to the parts that own incoming streams.
//!
//! The protocol starts with HTTP. Each remaining position contributes
//! exactly one wire part and one delivery alternative, even when it can
//! never claim a stream. The classifier stops at the end of the stream
//! header. Its node hands the original ends and fields to the connection,
//! whose reaction lets the matching part take them once.
//!
//! The wire table also follows each HTTP frame stream into the application.
//! The HTTP message reader currently interprets just the HTTP request
//! frames. An extension can register a frame restricted to a different
//! stream kind without supplying a new HTTP message operation.
use super::{ConnectionComposition, PartStart, kept::sealed::PartPosition};
use crate::{
    error::StreamReadError,
    quic::{Metadata, QuicLayer, ReceiveError},
    state::Layer,
};
use core::cell::Cell;
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{RequestFrameType, set::FrameSetOn},
    settings::set::{SettingList, Settings},
    stream::{
        class::{
            ClientInitiatedBidirectional as CB, ClientInitiatedUnidirectional as CU,
            ServerInitiatedBidirectional as SB, ServerInitiatedUnidirectional as SU, StreamClass,
        },
        kind::{ControlStreamKind, PushStreamKind, RequestStreamKind},
        part::{StreamPart, StreamSet},
    },
    stream_type::StreamTypeSet,
};
use nitori_driver::nitori_hetero::{
    list::{FullList, List, List0, NonEmpty, for_list_shapes},
    position::In,
    sum::{Alternative, FullSum, Sum, Sum0, Uninject, for_sum_shapes},
};
use nitori_driver::{id::Numbered, react::ReactionPoint};

/// A sum of uninhabited frame alternatives, including across list segments.
pub trait Empty {
    fn absurd(self) -> !;
}
impl Empty for Sum0 {
    fn absurd(self) -> ! {
        match self {}
    }
}
macro_rules! empty {
    (empty $empty:path) => {};
    (segment $root:ident::sum::$shape:ident; $rest:ident $next:ident;
        $(($item:ident $value:ident $variant:ident))+) => {
        impl<$($item: Empty,)+ $rest: FullSum + Empty> Empty for $root::sum::$shape<$($item,)+ $rest> {
            fn absurd(self) -> ! {
                match self {
                    $(Self::$variant($value) => $value.absurd(),)+
                    Self::$next(other) => other.absurd(),
                }
            }
        }
    };
}
for_sum_shapes!(empty);

/// The only inhabited request-frame alternative belongs to HTTP.
pub trait RequestType {
    fn into_http(self) -> RequestFrameType;
}
impl<A: Uninject<RequestFrameType, In<0>, Rest: Empty>> RequestType for A {
    fn into_http(self) -> RequestFrameType {
        match self.uninject() {
            Ok(value) => value,
            Err(other) => other.absurd(),
        }
    }
}

/// What accompanies a peer's receiving direction at handoff.
pub trait Class: StreamClass {
    type Other<Y: QuicLayer>;
}
impl Class for CU {
    type Other<Y: QuicLayer> = ();
}
impl Class for SU {
    type Other<Y: QuicLayer> = ();
}
impl Class for CB {
    type Other<Y: QuicLayer> = Y::SendStream;
}
impl Class for SB {
    type Other<Y: QuicLayer> = Y::SendStream;
}

/// One slot in the connection's ordered list of stream owners.
pub trait StreamExtension<Y: QuicLayer>: PartStart {
    type Item: 'static;
    /// Only parts which never claim a bidirectional stream may opt out
    /// of inspecting a server stream or a stream above the GOAWAY limit.
    /// They still participate in all wire registries.
    const BIDIRECTIONAL: bool = true;
    /// Whether the settings of a server give it the use of the bidirectional
    /// streams it opens, by this part. Without that, one fails the connection
    /// ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    fn server_bidirectional<L: SettingList>(_server: &Settings<L>) -> bool {
        false
    }
    /// A recognized bidirectional start ended before its header was complete.
    /// Use the reset required for this kind of stream. No HTTP message has
    /// started on it, so there is no QPACK cancellation.
    fn interrupted_bidirectional(mut send: Y::SendStream) {
        crate::quic::ResetStream::reset(&mut send, ErrorCode::H3_REQUEST_CANCELLED);
    }
}

/// Turn the classified stream and any reply direction into one delivery.
pub trait Receive<Y: QuicLayer, Direction: Class, L>:
    StreamExtension<Y, Wire: StreamPart<Direction, L>>
{
    fn receive(
        stream: <Self::Wire as StreamPart<Direction, L>>::Stream<Y::ReceiveStream, Metadata<Y>>,
        other: Direction::Other<Y>,
    ) -> Self::Item;
}

/// Wire and delivery alternatives contributed by the parts after HTTP.
pub trait Layout<Y: QuicLayer>: List {
    type Wires: List;
    type Table: List = <Self::Wires as List>::Prepended<hatate_wire::Part>;
    type Item: Sum + 'static;
    const ENABLED: bool;
    /// Whether any part has the use of the server's bidirectional streams
    /// ([`StreamExtension::server_bidirectional`]).
    fn server_bidirectional<L: SettingList>(server: &Settings<L>) -> bool;
}
impl<Y: QuicLayer> Layout<Y> for List0 {
    type Wires = List0;
    type Item = Sum0;
    const ENABLED: bool = false;
    fn server_bidirectional<L: SettingList>(_: &Settings<L>) -> bool {
        false
    }
}

type InputError<Y> = StreamReadError<ReceiveError<Y>>;
type ErrorsOf<W, Y, Direction, L> = <W as StreamSet<Direction, L>>::ReadError<InputError<Y>>;
type ErrorOf<W, Y, Direction, L> = <W as StreamPart<Direction, L>>::ReadError<InputError<Y>>;
pub(crate) type Interrupted<T, Direction> = ErrorsOf<Tail<T>, Layer<T>, Direction, Wires<T>>;

/// Route a successful classification or an incomplete bidirectional
/// stream header to the same position in the connection's protocol.
pub trait Dispatch<Y: QuicLayer, Direction: Class, L>:
    Layout<Y, Wires: StreamSet<Direction, L, ReadError<InputError<Y>>: ErrorCodeOf<ErrorCode>>>
{
    fn deliver(
        stream: <Self::Wires as StreamSet<Direction, L>>::Stream<Y::ReceiveStream, Metadata<Y>>,
        other: Direction::Other<Y>,
    ) -> Self::Item;
    fn interrupted(error: ErrorsOf<Self::Wires, Y, Direction, L>, send: Y::SendStream);
}
impl<Y: QuicLayer, Direction: Class, L> Dispatch<Y, Direction, L> for List0 {
    fn deliver(s: Sum0, _: Direction::Other<Y>) -> Sum0 {
        match s {}
    }
    fn interrupted(error: Sum0, _: Y::SendStream) {
        match error {}
    }
}
type StreamsOf<W, L, Direction, Y> =
    <W as StreamSet<Direction, L>>::Stream<<Y as QuicLayer>::ReceiveStream, Metadata<Y>>;
type StreamOf<W, L, Direction, Y> =
    <W as StreamPart<Direction, L>>::Stream<<Y as QuicLayer>::ReceiveStream, Metadata<Y>>;

macro_rules! layout {
    (empty $empty:path) => {};
    (segment $root:ident::list::$shape:ident; $r:ident $tail:ident;
        ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<Y, $head, $($ty,)* $r, T> Layout<Y> for $root::list::$shape<$head, $($ty,)* $r>
        where
            Y: QuicLayer,
            $head: StreamExtension<Y>,
            $r: FullList,
            T: Layout<Y>,
            Self: NonEmpty<Tail = T>,
            <T::Item as Sum>::Prepended<$head::Item>: 'static,
        {
            type Wires = <T::Wires as List>::Prepended<$head::Wire>;
            type Item = <T::Item as Sum>::Prepended<$head::Item>;
            const ENABLED: bool = $head::BIDIRECTIONAL || T::ENABLED;
            fn server_bidirectional<Of: SettingList>(server: &Settings<Of>) -> bool {
                $head::server_bidirectional(server) || T::server_bidirectional(server)
            }
        }

        impl<Y, Direction, L, $head, $($ty,)* $r, T> Dispatch<Y, Direction, L>
            for $root::list::$shape<$head, $($ty,)* $r>
        where
            Y: QuicLayer,
            Direction: Class,
            $head: Receive<Y, Direction, L>,
            $r: FullList,
            T: Dispatch<Y, Direction, L>,
            Self: NonEmpty<Tail = T>,
            <T::Item as Sum>::Prepended<$head::Item>: 'static,
            <T::Wires as List>::Prepended<$head::Wire>: StreamSet<
                Direction,
                L,
                Stream<Y::ReceiveStream, Metadata<Y>> =
                    <StreamsOf<T::Wires, L, Direction, Y> as Sum>::Prepended<
                        StreamOf<$head::Wire, L, Direction, Y>
                    >,
                ReadError<InputError<Y>> =
                    <ErrorsOf<T::Wires, Y, Direction, L> as Sum>::Prepended<
                        ErrorOf<$head::Wire, Y, Direction, L>
                    >,
                ReadError<InputError<Y>>: ErrorCodeOf<ErrorCode>,
            >,
        {
            fn deliver(
                stream: StreamsOf<Self::Wires, L, Direction, Y>,
                other: Direction::Other<Y>,
            ) -> Self::Item {
                match <StreamsOf<T::Wires, L, Direction, Y> as Sum>::split_head::<
                    StreamOf<$head::Wire, L, Direction, Y>
                >(stream) {
                    Ok(head) => T::Item::inject_head($head::receive(head, other)),
                    Err(tail) => T::deliver(tail, other).inject_tail::<$head::Item>(),
                }
            }

            fn interrupted(error: ErrorsOf<Self::Wires, Y, Direction, L>, send: Y::SendStream) {
                match <ErrorsOf<T::Wires, Y, Direction, L> as Sum>::split_head::<
                    ErrorOf<$head::Wire, Y, Direction, L>
                >(error) {
                    Ok(_) => $head::interrupted_bidirectional(send),
                    Err(tail) => T::interrupted(tail, send),
                }
            }
        }
    };
}
for_list_shapes!(layout);

// Separate the HTTP alternative from the remaining stream contributors
// at one list position for both the decoded stream and any read failure.
type StreamByOwner<L, D, I, M> = Result<
    <hatate_wire::Part as StreamPart<D, L>>::Stream<I, M>,
    <<L as SplitHttp<D>>::Rest as StreamSet<D, L>>::Stream<I, M>,
>;
type FailureByOwner<L, D, E> = Result<
    <hatate_wire::Part as StreamPart<D, L>>::ReadError<E>,
    <<L as SplitHttp<D>>::Rest as StreamSet<D, L>>::ReadError<E>,
>;

pub trait SplitHttp<Direction: StreamClass>: Sized + StreamSet<Direction, Self>
where
    hatate_wire::Part: StreamPart<Direction, Self>,
{
    type Rest: StreamSet<Direction, Self>;
    fn split<I, M>(s: Self::Stream<I, M>) -> StreamByOwner<Self, Direction, I, M>;
    fn split_error<Failure>(
        s: Self::ReadError<Failure>,
    ) -> FailureByOwner<Self, Direction, Failure>;
}

macro_rules! split {
    (empty $empty:path) => {};
    (segment $root:ident::list::$shape:ident; $r:ident $tail:ident;
        ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<Direction, $($ty,)* $r, T> SplitHttp<Direction>
            for $root::list::$shape<hatate_wire::Part, $($ty,)* $r>
        where
            Direction: StreamClass,
            $r: FullList,
            Self: NonEmpty<Tail = T>,
            hatate_wire::Part: StreamPart<Direction, Self>,
            T: StreamSet<Direction, Self, Claimed: Sum, Rejection: Sum>,
            <T::Claimed as Sum>::Prepended<
                <hatate_wire::Part as StreamPart<Direction, Self>>::Claimed
            >: Copy,
        {
            type Rest = T;

            fn split<I, M>(
                stream: Self::Stream<I, M>,
            ) -> StreamByOwner<Self, Direction, I, M> {
                T::Stream::<I, M>::split_head::<
                    <hatate_wire::Part as StreamPart<Direction, Self>>::Stream<I, M>
                >(stream)
            }

            fn split_error<Failure>(
                error: Self::ReadError<Failure>,
            ) -> FailureByOwner<Self, Direction, Failure> {
                T::ReadError::<Failure>::split_head::<
                    <hatate_wire::Part as StreamPart<Direction, Self>>::ReadError<Failure>
                >(error)
            }
        }
    };
}
for_list_shapes!(split);

// Repeat the bounds for all four stream classes. The HTTP stream reader
// and the extension that receives a stream both refer to this same table.
macro_rules! routes {
    ($($class:ty),+) => {
        pub trait Routes<Y: QuicLayer>:
            Layout<
                Y,
                Table: StreamTypeSet
                    + FrameSetOn<RequestStreamKind, FrameType: RequestType + Unpin + 'static>
                    + FrameSetOn<ControlStreamKind, FrameType: Unpin + 'static>
                    + FrameSetOn<PushStreamKind, FrameType: Unpin + 'static>
                    + 'static
                    $(+ SplitHttp<
                        $class,
                        Rest = Self::Wires,
                        Rejection: ErrorCodeOf<ErrorCode>,
                        ReadError<InputError<Y>>: ErrorCodeOf<ErrorCode>,
                    >)+,
            >
            $(+ Dispatch<Y, $class, <Self as Layout<Y>>::Table>)+
        {}

        impl<Y: QuicLayer, Parts> Routes<Y> for Parts
        where
            Parts: Layout<
                Y,
                Table: StreamTypeSet
                    + FrameSetOn<RequestStreamKind, FrameType: RequestType + Unpin + 'static>
                    + FrameSetOn<ControlStreamKind, FrameType: Unpin + 'static>
                    + FrameSetOn<PushStreamKind, FrameType: Unpin + 'static>
                    + 'static
                    $(+ SplitHttp<
                        $class,
                        Rest = Parts::Wires,
                        Rejection: ErrorCodeOf<ErrorCode>,
                        ReadError<InputError<Y>>: ErrorCodeOf<ErrorCode>,
                    >)+,
            >
            $(+ Dispatch<Y, $class, <Parts as Layout<Y>>::Table>)+,
        {}
    };
}
routes!(CU, SU, CB, SB);
pub type Extensions<T> = <<T as ConnectionComposition>::Protocol as NonEmpty>::Tail;
pub type ItemOf<T> = <Extensions<T> as Layout<Layer<T>>>::Item;
pub type Tail<T> = <Extensions<T> as Layout<Layer<T>>>::Wires;
pub type Wires<T> = <Extensions<T> as Layout<Layer<T>>>::Table;

/// This client-initiated bidirectional stream will not reach accept_request.
/// Parts may now return the space reserved for a possible request on it.
#[derive(Numbered)]
pub struct NotRequest;
impl ReactionPoint for NotRequest {
    type Payload<'a> = crate::quic::StreamId;
}

#[derive(Numbered)]
pub struct ReadyTag;
pub struct StreamReady<T>(core::marker::PhantomData<fn() -> T>);
impl<T> Numbered for StreamReady<T> {
    type Number = <ReadyTag as Numbered>::Number;
}
impl<T: ConnectionComposition> ReactionPoint for StreamReady<T> {
    type Payload<'a> = &'a Delivery<T>;
}

pub trait Select<Y: QuicLayer, P: StreamExtension<Y>>: Layout<Y> {
    fn select(item: Self::Item) -> Result<P::Item, Self::Item>;
}

impl<Y: QuicLayer, P: StreamExtension<Y>, L> Select<Y, P> for L
where
    L: Layout<Y> + PartPosition<P>,
    L::Item: Alternative<P::Item, L::Index>,
{
    fn select(item: Self::Item) -> Result<P::Item, Self::Item> {
        if <Self::Item as Alternative<P::Item, L::Index>>::get(&item).is_none() {
            return Err(item);
        }
        Ok(<Self::Item as Alternative<P::Item, L::Index>>::take(item)
            .expect("the selected stream belongs to this part"))
    }
}

/// A reaction has a shared borrow. Only the owner matching the active
/// alternative can consume the item. Other reactions put it back untouched.
pub struct Delivery<T: ConnectionComposition>(Cell<Option<ItemOf<T>>>);
impl<T: ConnectionComposition> Delivery<T> {
    pub(crate) fn new(item: ItemOf<T>) -> Self {
        Self(Cell::new(Some(item)))
    }
    pub fn take<P: StreamExtension<Layer<T>>>(&self) -> Option<P::Item>
    where
        Extensions<T>: Select<Layer<T>, P>,
    {
        let item = self.0.take()?;
        match <Extensions<T> as Select<Layer<T>, P>>::select(item) {
            Ok(value) => Some(value),
            Err(other) => {
                self.0.set(Some(other));
                None
            }
        }
    }
}

pub type Arrival<T, C> = StreamsOf<Tail<T>, Wires<T>, C, Layer<T>>;

/// A released receive stream keeps the entire frame table of its connection.
pub type Released<T> =
    crate::ReleasedReceiveStream<<Layer<T> as QuicLayer>::ReceiveStream, Wires<T>>;
