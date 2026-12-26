//! What the protocol parts put in the two ends of a request stream that the
//! application holds.
//!
//! An end is a list with one component for each protocol part, in the order of
//! the parts, so a component is found by the position of its part. A part with
//! nothing to give takes its place with `()`. The component itself is a
//! [`StreamEndPart`]; the containers are
//! [`ReceiveEnd`](crate::ReceiveEnd) and [`SendEnd`](crate::SendEnd).
//!
//! - `find`: the component of one part.
use nitori_driver::nitori_hetero::list::{FullList, List, for_list_shapes};

mod find;
pub use find::FindPartEnd;

pub use crate::stream_ends::{
    HasConnectionPart, MatchCapability, StreamEndCapabilities, StreamEndPart, StreamEndParts,
    finish_part,
};
use crate::{
    ConnectionComposition, ConnectionHandle, Http, RequestStreamRole, SharedConnection,
    message::SendStreamOf,
    quic::{StreamId, StreamIdentity as _},
    request_record::RequestRecord,
    request_stream::HttpStreamEnds,
    state::{RequestFrames, RequestReceiveEnd},
    wakes::ConnectionIdentity,
};

/// What a protocol part puts in the two ends of a request stream. A part that
/// puts nothing there relies on the default.
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not say what it puts in the ends of a request stream",
    note = "a protocol part with nothing to put there writes `impl<T: ConnectionComposition> PartStreamEnds<T> for {Self} {{}}`"
)]
pub trait PartStreamEnds<T: ConnectionComposition> {
    /// The components, and how they are made: `()` for both by default.
    type Ends: StreamEndsOf<T> = NoStreamEnds;
}

/// HTTP/3 puts what holds the stream and the message there.
impl<T: ConnectionComposition> PartStreamEnds<T> for Http {
    type Ends = HttpStreamEnds;
}

/// The components a protocol part puts in the ends of a request stream of the
/// composition `T`.
pub trait StreamEndsOf<T: ConnectionComposition> {
    /// The component in the receiving end.
    type Receive<S, R>: StreamEndPart<S> + Unpin
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// The component in the sending end.
    type Send<S, R>: StreamEndPart<S> + Unpin
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    /// Makes the component of the receiving end.
    fn receive<S, R>(start: &mut ReceiveStart<S>) -> Self::Receive<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// Makes the component of the sending end.
    fn send<S, R>(start: &mut SendStart<S>) -> Self::Send<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
}

/// Of a part that puts nothing in the ends.
pub enum NoStreamEnds {}

impl<T: ConnectionComposition> StreamEndsOf<T> for NoStreamEnds {
    type Receive<S, R>
        = ()
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    type Send<S, R>
        = ()
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    fn receive<S, R>(_: &mut ReceiveStart<S>)
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
    }
    fn send<S, R>(_: &mut SendStart<S>)
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
    }
}

/// The receiving end of the stream, as the connection hands it over.
#[expect(
    clippy::large_enum_variant,
    reason = "it moves into the end at once, boxing would allocate per request"
)]
pub(crate) enum StartedStream<S: SharedConnection> {
    /// At its first frame, whose head was read.
    Frames(RequestFrames<S::Composition>),
    /// Nothing was read of it.
    Unread(RequestReceiveEnd<S::Composition>),
}

/// What the components of a receiving end are made from.
pub struct ReceiveStart<S: SharedConnection> {
    connection: ConnectionHandle<S>,
    identity: ConnectionIdentity,
    id: StreamId,
    request: RequestRecord,
    /// The stream, until the component of HTTP/3 takes it.
    stream: Option<StartedStream<S>>,
}

impl<S: SharedConnection> ReceiveStart<S> {
    pub(crate) const fn new(
        connection: ConnectionHandle<S>,
        identity: ConnectionIdentity,
        id: StreamId,
        stream: StartedStream<S>,
        request: RequestRecord,
    ) -> Self {
        Self {
            connection,
            identity,
            id,
            request,
            stream: Some(stream),
        }
    }

    /// The connection of the stream.
    pub const fn connection(&self) -> &ConnectionHandle<S> {
        &self.connection
    }

    /// Which connection that is, for
    /// [`StreamEndPart::connection_identity`]. Not stable.
    #[doc(hidden)]
    pub const fn connection_identity(&self) -> ConnectionIdentity {
        self.identity
    }

    /// The request stream.
    pub const fn stream_id(&self) -> StreamId {
        self.id
    }

    pub(crate) const fn request(&self) -> &RequestRecord {
        &self.request
    }

    pub(crate) const fn take_stream(&mut self) -> Option<StartedStream<S>> {
        self.stream.take()
    }
}

/// What the components of a sending end are made from.
pub struct SendStart<S: SharedConnection> {
    connection: ConnectionHandle<S>,
    identity: ConnectionIdentity,
    id: StreamId,
    request: RequestRecord,
    /// The stream, until the component of HTTP/3 takes it.
    stream: Option<SendStreamOf<S>>,
}

impl<S: SharedConnection> SendStart<S> {
    pub(crate) fn new(
        connection: ConnectionHandle<S>,
        identity: ConnectionIdentity,
        stream: SendStreamOf<S>,
        request: RequestRecord,
    ) -> Self {
        Self {
            connection,
            identity,
            id: stream.stream_id(),
            request,
            stream: Some(stream),
        }
    }

    /// The connection of the stream.
    pub const fn connection(&self) -> &ConnectionHandle<S> {
        &self.connection
    }

    /// Which connection that is, for
    /// [`StreamEndPart::connection_identity`]. Not stable.
    #[doc(hidden)]
    pub const fn connection_identity(&self) -> ConnectionIdentity {
        self.identity
    }

    /// The request stream.
    pub const fn stream_id(&self) -> StreamId {
        self.id
    }

    pub(crate) const fn request(&self) -> &RequestRecord {
        &self.request
    }

    pub(crate) const fn take_stream(&mut self) -> Option<SendStreamOf<S>> {
        self.stream.take()
    }
}

/// The component that the part `P` puts in a receiving end.
pub type ReceiveOf<T, P, S, R> = <<P as PartStreamEnds<T>>::Ends as StreamEndsOf<T>>::Receive<S, R>;
/// The component that the part `P` puts in a sending end.
pub type SendOf<T, P, S, R> = <<P as PartStreamEnds<T>>::Ends as StreamEndsOf<T>>::Send<S, R>;

/// The components of a list of protocol parts, one for each part, in the order
/// of the parts.
pub trait PartListStreamEnds<T: ConnectionComposition>: List {
    /// Those of the receiving end.
    type Receive<S, R>: StreamEndParts<S> + Unpin
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// Those of the sending end.
    type Send<S, R>: StreamEndParts<S> + Unpin
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    /// Makes those of the receiving end.
    fn receive<S, R>(start: &mut ReceiveStart<S>) -> Self::Receive<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// Makes those of the sending end.
    fn send<S, R>(start: &mut SendStart<S>) -> Self::Send<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
}

/// The same for the parts after a segment of the list. Their components are
/// the tail of a segment too, which only the bounds here can say: the tail
/// depends on the connection, which a bound on an implementation of
/// [`PartListStreamEnds`] cannot name.
pub trait SegmentStreamEnds<T: ConnectionComposition>: FullList {
    /// Those of the receiving end.
    type Receive<S, R>: FullList + StreamEndParts<S> + Unpin
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// Those of the sending end.
    type Send<S, R>: FullList + StreamEndParts<S> + Unpin
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    /// Makes those of the receiving end.
    fn receive<S, R>(start: &mut ReceiveStart<S>) -> Self::Receive<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// Makes those of the sending end.
    fn send<S, R>(start: &mut SendStart<S>) -> Self::Send<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
}

macro_rules! part_list_stream_ends {
    (empty $empty:path) => {
        impl<T: ConnectionComposition> SegmentStreamEnds<T> for $empty {
            type Receive<S, R>
                = $empty
            where
                S: SharedConnection<Choices = T::Choices, Composition = T>,
                R: RequestStreamRole;
            type Send<S, R>
                = $empty
            where
                S: SharedConnection<Choices = T::Choices, Composition = T>,
                R: RequestStreamRole;
            fn receive<S, R>(_: &mut ReceiveStart<S>) -> $empty
            where
                S: SharedConnection<Choices = T::Choices, Composition = T>,
                R: RequestStreamRole,
            {
                $empty
            }
            fn send<S, R>(_: &mut SendStart<S>) -> $empty
            where
                S: SharedConnection<Choices = T::Choices, Composition = T>,
                R: RequestStreamRole,
            {
                $empty
            }
        }
    };
    (segment $krate:ident::list::List7; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        part_list_stream_ends!(@impl SegmentStreamEnds $krate List7 $r [$($ty)+]);
        part_list_stream_ends!(@impl PartListStreamEnds $krate List7 $r [$($ty)+]);
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident; $(($ty:ident $value:ident))+) => {
        part_list_stream_ends!(@impl PartListStreamEnds $krate $shape $r [$($ty)+]);
    };
    (@impl $trait:ident $krate:ident $shape:ident $r:ident [$($ty:ident)+]) => {
        impl<T: ConnectionComposition, $($ty: PartStreamEnds<T>,)+ $r: SegmentStreamEnds<T>>
            $trait<T> for $krate::list::$shape<$($ty,)+ $r>
        {
            type Receive<S, Ro>
                = $krate::list::$shape<$(ReceiveOf<T, $ty, S, Ro>,)+ $r::Receive<S, Ro>>
            where
                S: SharedConnection<Choices = T::Choices, Composition = T>,
                Ro: RequestStreamRole;
            type Send<S, Ro>
                = $krate::list::$shape<$(SendOf<T, $ty, S, Ro>,)+ $r::Send<S, Ro>>
            where
                S: SharedConnection<Choices = T::Choices, Composition = T>,
                Ro: RequestStreamRole;
            fn receive<S, Ro>(start: &mut ReceiveStart<S>) -> Self::Receive<S, Ro>
            where
                S: SharedConnection<Choices = T::Choices, Composition = T>,
                Ro: RequestStreamRole,
            {
                $krate::list::$shape(
                    $($ty::Ends::receive::<S, Ro>(start),)+
                    $r::receive::<S, Ro>(start),
                )
            }
            fn send<S, Ro>(start: &mut SendStart<S>) -> Self::Send<S, Ro>
            where
                S: SharedConnection<Choices = T::Choices, Composition = T>,
                Ro: RequestStreamRole,
            {
                $krate::list::$shape(
                    $($ty::Ends::send::<S, Ro>(start),)+
                    $r::send::<S, Ro>(start),
                )
            }
        }
    };
}
for_list_shapes!(part_list_stream_ends);

type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;

/// The components of a complete receiving end of the connection `S`.
pub type ReceiveParts<S, R> =
    <ProtocolOf<S> as PartListStreamEnds<<S as SharedConnection>::Composition>>::Receive<S, R>;
/// The components of a complete sending end of the connection `S`.
pub type SendParts<S, R> =
    <ProtocolOf<S> as PartListStreamEnds<<S as SharedConnection>::Composition>>::Send<S, R>;
