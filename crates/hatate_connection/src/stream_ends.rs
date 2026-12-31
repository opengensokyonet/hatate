//! Request stream ends group the components supplied by protocol parts.
use core::{fmt, marker::PhantomData};
use nitori_driver::nitori_hetero::list::List1;
use nitori_sync::IsExclusive;
mod component;
mod parts;
#[cfg(test)]
pub(crate) mod tests;
use component::Pair;
pub use component::{Component, Removed, Split};
use parts::finish_parts;
pub use parts::{Dropping, HasConnectionPart, StreamEndPart, StreamEndParts, finish_part};

use crate::{
    ConnectionComposition, ConnectionHandle, RequestStreamRole, SharedConnection,
    protocol::stream_ends::{PartListStreamEnds, ReceiveParts, ReceiveStart, SendParts, SendStart},
    quic::{StreamId, StreamIdentity},
};

/// The receiving end of a request stream of the connection `S`, held by an
/// endpoint in the role `R`.
///
/// It contains the components `P` supplied by the parts of the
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
///
/// Mutable borrows require different parts.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, HttpReceive, ReceiveEnd, Server, SharedConnection};
/// use nitori_driver::nitori_hetero::list::List1;
/// fn duplicate<S: SharedConnection>(end: &mut ReceiveEnd<S, Server, List1<HttpReceive<S, Server>>>) {
///     end.split_mut::<Http, Http>();
/// }
/// ```
///
/// Both parts must occur in the current list.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, HttpReceive, ReceiveEnd, Server, SharedConnection};
/// use nitori_driver::nitori_hetero::list::List1;
/// #[derive(nitori_driver::id::Numbered)]
/// struct Absent;
/// fn missing<S: SharedConnection>(end: &mut ReceiveEnd<S, Server, List1<HttpReceive<S, Server>>>) {
///     end.split_mut::<Http, Absent>();
/// }
/// ```
///
/// Taking the only component requires a singleton.
///
/// ```compile_fail,E0599
/// use hatate_connection::{HttpReceive, ReceiveEnd, Server, SharedConnection};
/// use hatate_connection::protocol::stream_ends::StreamEndPart;
/// use nitori_driver::nitori_hetero::list::List2;
/// fn multiple<S: SharedConnection, C: StreamEndPart<S>>(end: ReceiveEnd<S, Server, List2<HttpReceive<S, Server>, C>>) {
///     end.into_only();
/// }
/// ```
#[must_use = "dropping this end abandons the unfinished stream direction"]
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
#[must_use = "dropping this end abandons the unfinished stream direction"]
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

macro_rules! stream_end {
    ($end:ident $start:ident $make:ident) => {
        impl<S: SharedConnection, R: RequestStreamRole, C: StreamEndPart<S>> $end<S, R, List1<C>> {
            /// Takes the sole component. Multiple components must be taken explicitly.
            pub fn into_only(self) -> C {
                self.into_parts().0
            }
        }
        impl<S: SharedConnection, R: RequestStreamRole> $end<S, R> {
            /// The end with the component of every protocol part.
            pub(crate) fn new(start: &mut $start<S>) -> Self {
                Self::from_parts(
                    <<S::Composition as ConnectionComposition>::Protocol as PartListStreamEnds<
                        S::Composition,
                    >>::$make::<S, R>(start),
                )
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

            /// Borrows the component supplied by Q.
            pub fn part<Q>(&self) -> &P::Item
            where
                P: Component<S, Q>,
            {
                self.parts().part()
            }
            /// Borrows the component supplied by Q exclusively.
            pub fn part_mut<Q>(&mut self) -> &mut P::Item
            where
                P: Component<S, Q>,
            {
                self.parts_mut().part_mut()
            }
            /// Removes Q's component and returns the remaining end.
            pub fn take<Q>(self) -> Removed<P::Item, $end<S, R, P::Rest>>
            where
                P: Component<S, Q>,
            {
                let Removed { value, rest } = self.into_parts().remove();
                Removed {
                    value,
                    rest: $end::from_parts(rest),
                }
            }
            /// Borrows two distinct components in the order requested.
            pub fn split_mut<A, B>(
                &mut self,
            ) -> Split<&mut <P as Component<S, A>>::Item, &mut <P as Component<S, B>>::Item>
            where
                P: Component<S, A>
                    + Component<S, B>
                    + Pair<
                        <P as Component<S, A>>::Index,
                        <P as Component<S, B>>::Index,
                        A = <P as Component<S, A>>::Item,
                        B = <P as Component<S, B>>::Item,
                    >,
            {
                self.parts_mut().pair()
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
    };
}
stream_end!(ReceiveEnd ReceiveStart receive);
stream_end!(SendEnd SendStart send);
