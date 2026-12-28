//! Only components supplied by a protocol part occupy space in an end.
pub use crate::stream_ends::{
    Component, Dropping, HasConnectionPart, StreamEndPart, StreamEndParts, finish_part,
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
use nitori_driver::{
    id::Numbered,
    nitori_hetero::list::{FullList, List, List0, List1, NonEmpty, for_list_shapes},
};

/// What a protocol part puts in the two ends of a request stream. A part that
/// puts nothing there relies on the default. A contribution is either
/// `()` or a singleton list whose component belongs to this part.
///
/// ```compile_fail,E0277
/// use hatate_connection::{ConnectionComposition,Http,protocol::stream_ends::PartStreamEnds};
/// #[derive(nitori_driver::id::Numbered)]
/// struct Other;
/// impl<T:ConnectionComposition> PartStreamEnds<T> for Other {
///     type Ends=<Http as PartStreamEnds<T>>::Ends;
/// }
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` does not say what it puts in the ends of a request stream",
    note = "a protocol part with nothing to put there writes `impl<T: ConnectionComposition> PartStreamEnds<T> for {Self} {{}}`"
)]
pub trait PartStreamEnds<T: ConnectionComposition>: Numbered + Sized {
    /// The components, and how they are made: `()` for both by default.
    type Ends: StreamEndsOf<T, Self> = NoStreamEnds;
}

/// HTTP/3 puts what holds the stream and the message there.
impl<T: ConnectionComposition> PartStreamEnds<T> for Http {
    type Ends = HttpStreamEnds;
}

/// The components a protocol part puts in the ends of a request stream of the
/// composition `T`.
pub trait StreamEndsOf<T: ConnectionComposition, P: Numbered> {
    /// The component in the receiving end.
    type Receive<S, R>: Contribution<Binding<S, P>, Connection = S>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// The component in the sending end.
    type Send<S, R>: Contribution<Binding<S, P>, Connection = S>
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

impl<T: ConnectionComposition, P: Numbered> StreamEndsOf<T, P> for NoStreamEnds {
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

// Binding keeps every parameter of the blanket implementations foreign to
// downstream crates. Only () and a singleton of the contributing part fit.
#[doc(hidden)]
pub struct Binding<S, P>(core::marker::PhantomData<(S, P)>);
mod sealed {
    pub trait Sealed {}
    impl Sealed for () {}
    impl<C> Sealed for super::List1<C> {}
}
#[doc(hidden)]
pub trait Contribution<B>: sealed::Sealed {
    type Connection: SharedConnection;
    type Joined<L: StreamEndParts<Self::Connection>>: StreamEndParts<Self::Connection>;
    fn join<L: StreamEndParts<Self::Connection>>(self, tail: L) -> Self::Joined<L>;
}
impl<S: SharedConnection, P: Numbered> Contribution<Binding<S, P>> for () {
    type Connection = S;
    type Joined<L: StreamEndParts<S>> = L;
    fn join<L: StreamEndParts<S>>(self, tail: L) -> L {
        tail
    }
}
impl<S: SharedConnection, P: Numbered, C: StreamEndPart<S, Part = P>> Contribution<Binding<S, P>>
    for List1<C>
{
    type Connection = S;
    type Joined<L: StreamEndParts<S>> = L::With<C>;
    fn join<L: StreamEndParts<S>>(self, tail: L) -> L::With<C> {
        tail.with(self.0)
    }
}

#[doc(hidden)]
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
macro_rules! assemble {
    (empty $empty:path) => {
        impl<T: ConnectionComposition> PartListStreamEnds<T> for List0 {
            assemble!(@empty Receive receive ReceiveStart);
            assemble!(@empty Send send SendStart);
        }
    };
    (@empty $dir:ident $make:ident $start:ident) => {
        type $dir<S, R> = List0
        where
            S: SharedConnection<Composition = T, Choices = T::Choices>,
            R: RequestStreamRole;

        fn $make<S, R>(_: &mut $start<S>) -> List0
        where
            S: SharedConnection<Composition = T, Choices = T::Choices>,
            R: RequestStreamRole,
        {
            List0
        }
    };
    (segment $krate:ident::list::$list:ident; $rest:ident $tail:ident;
     ($head:ident $first:ident) $(($part:ident $value:ident))*) => {
        impl<T: ConnectionComposition, $head: PartStreamEnds<T>, $($part,)* $rest: FullList>
            PartListStreamEnds<T> for $krate::list::$list<$head, $($part,)* $rest>
        where
            <Self as NonEmpty>::Tail: PartListStreamEnds<T>,
        {
            assemble!(@direction $head Receive receive ReceiveStart);
            assemble!(@direction $head Send send SendStart);
        }
    };
    (@direction $head:ident $dir:ident $make:ident $start:ident) => {
        type $dir<S, Ro> =
            <<$head::Ends as StreamEndsOf<T, $head>>::$dir<S, Ro> as Contribution<Binding<S, $head>>>::Joined<
                <<Self as NonEmpty>::Tail as PartListStreamEnds<T>>::$dir<S, Ro>
            >
        where
            S: SharedConnection<Composition = T, Choices = T::Choices>,
            Ro: RequestStreamRole;

        fn $make<S, Ro>(start: &mut $start<S>) -> Self::$dir<S, Ro>
        where
            S: SharedConnection<Composition = T, Choices = T::Choices>,
            Ro: RequestStreamRole,
        {
            let head = <$head::Ends as StreamEndsOf<T, $head>>::$make::<S, Ro>(start);
            let tail = <<Self as NonEmpty>::Tail as PartListStreamEnds<T>>::$make::<S, Ro>(start);
            Contribution::<Binding<S, $head>>::join(head, tail)
        }
    };
}
for_list_shapes!(assemble);

type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;

/// The components of a complete receiving end of the connection `S`.
pub type ReceiveParts<S, R> =
    <ProtocolOf<S> as PartListStreamEnds<<S as SharedConnection>::Composition>>::Receive<S, R>;
/// The components of a complete sending end of the connection `S`.
pub type SendParts<S, R> =
    <ProtocolOf<S> as PartListStreamEnds<<S as SharedConnection>::Composition>>::Send<S, R>;
