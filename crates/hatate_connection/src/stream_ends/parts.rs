//! The components of the two ends of a request stream, and what is done when
//! the application lets go of them.
//!
//! Letting go of a component has two steps. First, while the connection is
//! borrowed, the component moves what it holds of the stream out of the
//! borrow, and tells the connection ([`StreamEndPart::prepare_in_driver`]).
//! Then, when nothing borrows the connection, it resets or stops the stream
//! and drops what was moved
//! ([`StreamEndPart::finish_outside_driver`]). The QUIC layer may wake tasks
//! as it does that, and those borrow the connection. An end does the first
//! step for all its components in one borrow.
use nitori_driver::{
    id::Numbered,
    nitori_hetero::list::{FullList, List, List0, List1, List2, List3, List4, List5, List6, List7},
};

use crate::{
    ConnectionHandle, SharedConnection, protocol::positions::for_positioned_shapes, quic::StreamId,
    shared::Operate as _, unwinding::Steps, wakes::ConnectionIdentity,
};

/// Proof that the owner is dropping this particular component or component list.
/// A third-party component cannot reuse its proof to empty a borrowed HTTP handle.
#[doc(hidden)]
pub struct Dropping<C>(core::marker::PhantomData<fn(C) -> C>);
impl<C> Dropping<C> {
    pub(super) fn new() -> Self {
        Self(core::marker::PhantomData)
    }
}

/// One request-stream component, bound to the protocol part that supplies it.
pub trait StreamEndPart<S: SharedConnection>: Unpin + Sized {
    /// Authority for standalone cleanup. Use a private constructor when
    /// cleanup would otherwise invalidate a borrowed handle.
    ///
    /// Naming the HTTP key through the associated type does not grant it.
    ///
    /// ```compile_fail,E0451
    /// use hatate_connection::{HttpReceive, Server, SharedConnection};
    /// use hatate_connection::protocol::stream_ends::{StreamEndPart, finish_part};
    /// type Key<S> = <HttpReceive<S, Server> as StreamEndPart<S>>::DropKey;
    /// fn release<S: SharedConnection>(rx: &mut HttpReceive<S, Server>) {
    ///     finish_part::<S, _>(rx, Key::<S> { 0: () });
    /// }
    /// ```
    type DropKey = ();
    /// The protocol part contributing this component.
    type Part: Numbered;
    /// Work to complete outside the driver.
    type LocalDrop: Default;

    /// The connection, also after the component let go of the stream.
    fn connection(&self) -> &ConnectionHandle<S>;

    /// The request stream, also after the component let go of it.
    fn stream_id(&self) -> StreamId;

    /// Which connection that is, for a component that the application can
    /// exchange for the one of another end. An end lets go of its components
    /// with the connection of the first one that has it. It leaves a component
    /// that says that it is of another connection to its own destructor, which
    /// borrows that one, and so every component that says this if the
    /// connection cannot be borrowed. Not stable.
    #[doc(hidden)]
    fn connection_identity(&self) -> Option<ConnectionIdentity> {
        None
    }

    /// Whether nobody else can use what the component holds
    /// ([`IsExclusive`](nitori_sync::IsExclusive)), which does not borrow the
    /// connection.
    fn is_exclusive(&self) -> bool;

    /// Whether the connection is to be told that the component lets go. A
    /// component that has copies gives up its share here, so that of two that
    /// are dropped at the same time one is the last. Calling this again gives
    /// the same answer, and `false` once the component let go.
    fn needs_driver(&mut self, _: crate::stream_ends::Dropping<Self>) -> bool;

    /// Moves what the component holds into `local`, and then tells the
    /// connection, in this order: telling it may panic, and what the component
    /// still held then would be dropped while the connection is borrowed.
    /// Without a `driver`, only moves it. `needs_driver`
    /// may not have been called before.
    fn prepare_in_driver(
        &mut self,
        _: crate::stream_ends::Dropping<Self>,
        driver: Option<&mut crate::ConnectionOp<'_, S::Composition>>,
        local: &mut Self::LocalDrop,
    );

    /// Resets or stops the stream, and drops what was moved, each as one of
    /// `steps`. Nothing borrows the connection.
    fn finish_outside_driver(local: Self::LocalDrop, steps: &mut Steps);
}

/// The nonempty contributions in protocol order, or an empty remainder.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a list of components of an end of a request stream"
)]
pub trait StreamEndParts<S: SharedConnection>: List + Unpin {
    #[doc(hidden)]
    type With<C: StreamEndPart<S>>: StreamEndParts<S>;
    #[doc(hidden)]
    fn with<C: StreamEndPart<S>>(self, component: C) -> Self::With<C>;

    /// What the components move out of the borrow of the connection.
    type LocalDrops: Default;

    /// The connection, from the first component that has it.
    fn connection(&self) -> Option<&ConnectionHandle<S>>;

    /// Whether nobody else can use what any component holds.
    fn all_exclusive(&self) -> bool;

    /// Whether any component has something to tell the connection.
    fn needs_driver(&mut self, _: crate::stream_ends::Dropping<Self>) -> bool;

    /// [`StreamEndPart::prepare_in_driver`] of every component of the
    /// connection of `driver`. With the `std` feature, a panic in one of them
    /// goes on after the others.
    fn prepare_all_in_driver(
        &mut self,
        _: crate::stream_ends::Dropping<Self>,
        driver: Option<&mut crate::ConnectionOp<'_, S::Composition>>,
        locals: &mut Self::LocalDrops,
    );

    /// [`StreamEndPart::finish_outside_driver`] of every component.
    fn finish_all_outside_driver(locals: Self::LocalDrops, steps: &mut Steps);
}

impl<S: SharedConnection> StreamEndParts<S> for List0 {
    type With<Item: StreamEndPart<S>> = <Self as List>::Prepended<Item>;
    fn with<Item: StreamEndPart<S>>(self, component: Item) -> Self::With<Item> {
        self.prepend(component)
    }
    type LocalDrops = ();

    fn connection(&self) -> Option<&ConnectionHandle<S>> {
        None
    }
    fn all_exclusive(&self) -> bool {
        true
    }
    fn needs_driver(&mut self, _: crate::stream_ends::Dropping<Self>) -> bool {
        false
    }
    fn prepare_all_in_driver(
        &mut self,
        _: crate::stream_ends::Dropping<Self>,
        _: Option<&mut crate::ConnectionOp<'_, S::Composition>>,
        (): &mut (),
    ) {
    }
    fn finish_all_outside_driver((): (), _: &mut Steps) {}
}

/// Whether `part` lets go with `driver`, or without one, and not with its own
/// connection when it is dropped. That is what one does that knows its
/// connection where there is no driver, for it may be one of another
/// connection than the one that could not be borrowed.
fn belongs_to<S: SharedConnection, P: StreamEndPart<S>>(
    part: &P,
    driver: Option<&crate::ConnectionOp<'_, S::Composition>>,
) -> bool {
    match (part.connection_identity(), driver) {
        (Some(own), Some(driver)) => own == driver.identity(),
        (Some(_), None) => false,
        (None, _) => true,
    }
}

macro_rules! stream_end_parts {
    ($shape:ident $length:tt [$($ty:ident)+] [$(($item:ident $at:tt))+]) => {
        impl<S: SharedConnection, $($ty: StreamEndPart<S>,)+ R: FullList + StreamEndParts<S>>
            StreamEndParts<S> for $shape<$($ty,)+ R>
        {
            type With<Item: StreamEndPart<S>> = <Self as List>::Prepended<Item>;
            type LocalDrops = ($($ty::LocalDrop,)+ R::LocalDrops);

            fn with<Item: StreamEndPart<S>>(self, component: Item) -> Self::With<Item> {
                self.prepend(component)
            }

            fn connection(&self) -> Option<&ConnectionHandle<S>> {
                Some(self.0.connection())
            }
            fn all_exclusive(&self) -> bool {
                $(self.$at.is_exclusive() &&)+ self.$length.all_exclusive()
            }
            fn needs_driver(&mut self, _: crate::stream_ends::Dropping<Self>) -> bool {
                $(self.$at.needs_driver(Dropping::new()) ||)+ self.$length.needs_driver(Dropping::new())
            }
            fn prepare_all_in_driver(
                &mut self,
                _: Dropping<Self>,
                mut driver: Option<&mut crate::ConnectionOp<'_,S::Composition>>,
                locals: &mut Self::LocalDrops,
            ) {
                let mut steps = Steps::new();
                $(steps.run(|| {
                    if belongs_to(&self.$at, driver.as_deref()) {
                        self.$at.prepare_in_driver(Dropping::new(), driver.as_deref_mut(), &mut locals.$at);
                    }
                });)+
                steps.run(|| self.$length.prepare_all_in_driver(Dropping::new(), driver, &mut locals.$length));
                steps.finish();
            }
            fn finish_all_outside_driver(locals: Self::LocalDrops, steps: &mut Steps) {
                $(<$item as StreamEndPart<S>>::finish_outside_driver(locals.$at, steps);)+
                <R as StreamEndParts<S>>::finish_all_outside_driver(locals.$length, steps);
            }
        }
    };
}
for_positioned_shapes!(stream_end_parts);

/// Nonempty ends always have an identity.
#[diagnostic::on_unimplemented(
    message = "no component of `{Self}` names its connection",
    note = "an end whose components were all taken out no longer has a connection or a stream"
)]
pub trait HasConnectionPart<S: SharedConnection>: StreamEndParts<S> {
    /// The connection.
    fn connection_handle(&self) -> &ConnectionHandle<S>;

    /// The request stream.
    fn stream_id(&self) -> StreamId;
}

macro_rules! nonempty {
    ($shape:ident $length:tt [$($ty:ident)+] $indices:tt) => {
        impl<S: SharedConnection, $($ty: StreamEndPart<S>,)+ R: FullList + StreamEndParts<S>>
            HasConnectionPart<S> for $shape<$($ty,)+ R> {
            fn connection_handle(&self) -> &ConnectionHandle<S> { self.0.connection() }
            fn stream_id(&self) -> StreamId { self.0.stream_id() }
        }
    }
}
for_positioned_shapes!(nonempty);

pub(crate) fn finish_parts<S: SharedConnection, P: StreamEndParts<S>>(parts: &mut P) {
    let connection = if parts.needs_driver(Dropping::new()) {
        parts.connection().cloned()
    } else {
        None
    };
    finish(
        connection.as_ref(),
        |driver, locals| parts.prepare_all_in_driver(Dropping::new(), driver, locals),
        P::finish_all_outside_driver,
    );
}

/// Lets go of a component that is not in an end: what its destructor does.
pub fn finish_part<S: SharedConnection, P: StreamEndPart<S>>(part: &mut P, _: P::DropKey) {
    let connection = if part.needs_driver(Dropping::new()) {
        Some(part.connection().clone())
    } else {
        None
    };
    finish(
        connection.as_ref(),
        |driver, local| part.prepare_in_driver(Dropping::new(), driver, local),
        P::finish_outside_driver,
    );
}

/// The two steps, of which the first borrows `connection` if there is one.
/// What the first moves is here, outside the borrow, also when it panics or
/// the borrow does, and the second is done all the same.
fn finish<S: SharedConnection, L: Default>(
    connection: Option<&ConnectionHandle<S>>,
    mut prepare: impl FnMut(Option<&mut crate::ConnectionOp<'_, S::Composition>>, &mut L),
    finish: impl FnOnce(L, &mut Steps),
) {
    let mut local = L::default();
    let mut steps = Steps::new();
    let mut prepared = false;
    if let Some(connection) = connection {
        steps.run(|| {
            connection.shared().operate(|driver| {
                prepared = true;
                prepare(Some(driver), &mut local);
            });
        });
    }
    // Nothing to tell, or the connection could not be borrowed.
    if !prepared {
        steps.run(|| prepare(None, &mut local));
    }
    finish(local, &mut steps);
    steps.finish();
}
