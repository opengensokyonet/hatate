//! The two ends of a request stream that the application holds
//! ([`ReceiveEnd`], [`SendEnd`]), each made of one component for each
//! protocol part of the connection.
//!
//! - `parts`: the components, and what is done when the application lets go
//!   of them.
//! - `capability`: borrowing a component and taking it out.
//! - `find`: which component an end forwards to.
//! - `items`: receiving and sending items through an end, and its view.
use core::{fmt, marker::PhantomData, pin::Pin};

use nitori_call::{Receiver, ReceiverFamily};
use nitori_sync::IsExclusive;

mod capability;
mod find;
mod items;
mod parts;

#[cfg(test)]
pub(crate) mod tests;

pub use capability::{LookupBy, MatchCapability, Removed, SplitHeadAnd, SplitHeadAndBy, TakeBy};
pub use parts::{
    HasConnectionPart, StreamEndCapabilities, StreamEndPart, StreamEndParts, finish_part,
};

pub(crate) use items::{First, StreamEndView};
use parts::finish_parts;

use crate::{
    ConnectionComposition, ConnectionHandle, RequestStreamRole, SharedConnection,
    protocol::stream_ends::{
        FindPartEnd, PartListStreamEnds, PartStreamEnds, ReceiveOf, ReceiveParts, ReceiveStart,
        SendOf, SendParts, SendStart,
    },
    quic::{StreamId, StreamIdentity},
};

/// The receiving end of a request stream of the connection `S`, held by an
/// endpoint in the role `R`.
///
/// It is made of the components `P`, one for each protocol part of the
/// connection. A component can be [taken out](Self::take), which leaves an end
/// with the others. Dropping an end lets go of all its components, for which
/// it borrows the connection at most once. A component that was exchanged for
/// one of another connection borrows that one.
///
/// An end whose components were all taken out has no connection:
///
/// ```compile_fail,E0599
/// use hatate_connection::{ReceiveEnd, RequestStreamRole, SharedConnection};
/// use nitori_driver::nitori_hetero::list::List0;
///
/// fn handle<S: SharedConnection, R: RequestStreamRole>(end: &ReceiveEnd<S, R, List0>) {
///     end.connection_handle();
/// }
/// ```
pub struct ReceiveEnd<
    S: SharedConnection,
    R: RequestStreamRole,
    P: StreamEndParts<S> = ReceiveParts<S, R>,
> {
    /// `None` only while the end is taken apart or dropped.
    parts: Option<P>,
    _shared: PhantomData<S>,
    _role: PhantomData<R>,
}

/// The sending end of a request stream of the connection `S`, held by an
/// endpoint in the role `R`. As [`ReceiveEnd`], it is made of the components
/// `P`.
pub struct SendEnd<
    S: SharedConnection,
    R: RequestStreamRole,
    P: StreamEndParts<S> = SendParts<S, R>,
> {
    /// `None` only while the end is taken apart or dropped.
    parts: Option<P>,
    _shared: PhantomData<S>,
    _role: PhantomData<R>,
}

/// The family of [`ReceiveEnd`]: the capabilities it forwards to its
/// components.
pub struct ReceiveEndFamily<S, R, P>(Marker<(S, R, P)>);

/// The family of [`SendEnd`]: the capabilities it forwards to its components.
pub struct SendEndFamily<S, R, P>(Marker<(S, R, P)>);

/// Of a type that names `T` and holds none.
type Marker<T> = PhantomData<fn(T) -> T>;

/// What both ends have.
macro_rules! stream_end {
    ($end:ident $family:ident $start:ident $make:ident $of:ident $find:ident $find_mut:ident $into:ident) => {
        impl<S: SharedConnection, R: RequestStreamRole> $end<S, R> {
            /// The end with the component of every protocol part.
            pub(crate) fn new(start: &mut $start<S>) -> Self {
                Self::from_parts(
                    <<S::Composition as ConnectionComposition>::Protocol as PartListStreamEnds<
                        S::Composition,
                    >>::$make::<S, R>(start),
                )
            }

            /// The component of the protocol part `Q`. Only a complete end has
            /// this. Not stable.
            #[doc(hidden)]
            pub fn part_end<Q>(&self) -> &$of<S::Composition, Q, S, R>
            where
                Q: PartStreamEnds<S::Composition>,
                <S::Composition as ConnectionComposition>::Protocol: FindPartEnd<S::Composition, Q>,
            {
                <<S::Composition as ConnectionComposition>::Protocol as FindPartEnd<
                    S::Composition,
                    Q,
                >>::$find::<S, R>(self.parts())
            }

            /// The same, to change it. Not stable.
            #[doc(hidden)]
            pub fn part_end_mut<Q>(&mut self) -> &mut $of<S::Composition, Q, S, R>
            where
                Q: PartStreamEnds<S::Composition>,
                <S::Composition as ConnectionComposition>::Protocol: FindPartEnd<S::Composition, Q>,
            {
                <<S::Composition as ConnectionComposition>::Protocol as FindPartEnd<
                    S::Composition,
                    Q,
                >>::$find_mut::<S, R>(self.parts_mut())
            }

            /// The same by value. The other components are dropped, each on its
            /// own. Not stable.
            #[doc(hidden)]
            pub fn into_part_end<Q>(self) -> $of<S::Composition, Q, S, R>
            where
                Q: PartStreamEnds<S::Composition>,
                <S::Composition as ConnectionComposition>::Protocol: FindPartEnd<S::Composition, Q>,
            {
                <<S::Composition as ConnectionComposition>::Protocol as FindPartEnd<
                    S::Composition,
                    Q,
                >>::$into::<S, R>(self.into_parts())
            }
        }

        impl<S: SharedConnection, R: RequestStreamRole, P: StreamEndParts<S>> $end<S, R, P> {
            pub(crate) const fn from_parts(parts: P) -> Self {
                Self {
                    parts: Some(parts),
                    _shared: PhantomData,
                    _role: PhantomData,
                }
            }

            pub(crate) const fn parts(&self) -> &P {
                // invariant: only what consumes the end or drops it takes them.
                self.parts.as_ref().expect("the end has its components")
            }

            const fn parts_mut(&mut self) -> &mut P {
                // invariant: only what consumes the end or drops it takes them.
                self.parts.as_mut().expect("the end has its components")
            }

            fn into_parts(mut self) -> P {
                // invariant: only what consumes the end or drops it takes them.
                self.parts.take().expect("the end has its components")
            }

            /// Takes the component with the capability `Tag` out. The rest is
            /// an end with the other components.
            pub fn take<Tag, I>(self) -> Removed<P::Item, $end<S, R, P::Rest>>
            where
                P: TakeBy<Tag, I, Rest: StreamEndParts<S>>,
            {
                let Removed { value, rest } = self.into_parts().take_by();
                Removed {
                    value,
                    rest: $end::from_parts(rest),
                }
            }

            /// Borrows the first component together with the one that has the
            /// capability `Tag`, so that one task can wait on both.
            pub fn split_head_and_mut<Tag, I>(&mut self) -> SplitHeadAnd<'_, P::Head, P::Other>
            where
                P: SplitHeadAndBy<Tag, I>,
            {
                self.parts_mut().split_head_and_mut()
            }
        }

        impl<S: SharedConnection, R: RequestStreamRole, P: HasConnectionPart<S>> $end<S, R, P> {
            /// The connection of the stream.
            pub fn connection_handle(&self) -> &ConnectionHandle<S> {
                self.parts().connection_handle()
            }

            /// The identifier of the stream.
            pub fn id(&self) -> StreamId {
                self.parts().stream_id()
            }
        }

        impl<S: SharedConnection, R: RequestStreamRole, P: HasConnectionPart<S>> StreamIdentity
            for $end<S, R, P>
        {
            fn stream_id(&self) -> StreamId {
                self.parts().stream_id()
            }
        }

        /// Whether every component is exclusive. It does not borrow the
        /// connection.
        impl<S: SharedConnection, R: RequestStreamRole, P: StreamEndParts<S>> IsExclusive
            for $end<S, R, P>
        {
            fn is_exclusive(&self) -> bool {
                self.parts().all_exclusive()
            }
        }

        impl<S: SharedConnection, R: RequestStreamRole, P: StreamEndParts<S>> Drop
            for $end<S, R, P>
        {
            fn drop(&mut self) {
                if let Some(parts) = &mut self.parts {
                    finish_parts(parts);
                }
            }
        }

        /// Nothing of it is pinned structurally.
        impl<S: SharedConnection, R: RequestStreamRole, P: StreamEndParts<S>> Unpin
            for $end<S, R, P>
        {
        }

        impl<S: SharedConnection, R: RequestStreamRole, P: StreamEndParts<S>> fmt::Debug
            for $end<S, R, P>
        {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($end)).finish_non_exhaustive()
            }
        }

        impl<S, R, P, Tag, I> LookupBy<Tag, I> for $end<S, R, P>
        where
            S: SharedConnection,
            R: RequestStreamRole,
            P: StreamEndParts<S> + LookupBy<Tag, I>,
        {
            type Item = P::Item;
            fn get_by(&self) -> &P::Item {
                self.parts().get_by()
            }
            fn get_by_mut(&mut self) -> &mut P::Item {
                self.parts_mut().get_by_mut()
            }
        }

        impl<S, R, P, Tag, I> TakeBy<Tag, I> for $end<S, R, P>
        where
            S: SharedConnection,
            R: RequestStreamRole,
            P: StreamEndParts<S> + TakeBy<Tag, I, Rest: StreamEndParts<S>>,
        {
            type Item = P::Item;
            type Rest = $end<S, R, P::Rest>;
            fn take_by(self) -> Removed<P::Item, Self::Rest> {
                self.take()
            }
        }

        impl<S, R, P> ReceiverFamily for $family<S, R, P>
        where
            S: SharedConnection,
            R: RequestStreamRole,
            P: StreamEndParts<S>,
        {
            type ReceiverView<'v>
                = StreamEndView<'v, P>
            where
                Self: 'v;
        }

        impl<S, R, P> Receiver for $end<S, R, P>
        where
            S: SharedConnection,
            R: RequestStreamRole,
            P: StreamEndParts<S>,
        {
            type Family = $family<S, R, P>;
            fn view<'v>(self: Pin<&'v mut Self>) -> StreamEndView<'v, P>
            where
                Self::Family: 'v,
            {
                StreamEndView::new(self.get_mut().parts_mut())
            }
        }
    };
}
stream_end!(ReceiveEnd ReceiveEndFamily ReceiveStart receive ReceiveOf receive receive_mut into_receive);
stream_end!(SendEnd SendEndFamily SendStart send SendOf send send_mut into_send);
