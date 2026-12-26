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
    id::False,
    nitori_hetero::list::{FullList, List, List0, List1, List2, List3, List4, List5, List6, List7},
};

use super::find::Connected;
use crate::{
    ConnectionDriver, ConnectionHandle, SharedConnection,
    protocol::positions::{ListSlot, Position, for_positioned_shapes},
    quic::StreamId,
    shared::Operate as _,
    unwinding::Steps,
    wakes::ConnectionIdentity,
};

/// What a component gives, as [`True`](nitori_driver::id::True) or
/// [`False`](nitori_driver::id::False) each, by which an end finds the
/// component that it forwards to: the first that says yes.
pub trait StreamEndCapabilities {
    /// Whether its family is a [`ReceiveItem`](nitori_io::ReceiveItem) that
    /// the end is to forward to. The end makes a view of the component for
    /// each poll, so the view must keep nothing across polls.
    type ProvidesReceiveItem;
    /// Whether its family is a [`SendItem`](nitori_io::SendItem) that the end
    /// is to forward to, with a view for each poll as well.
    type ProvidesSendItem;
    /// Whether it names its connection and its stream: then
    /// [`StreamEndPart::connection`] and [`StreamEndPart::stream_id`] always
    /// give them.
    type HasConnection;
}

impl StreamEndCapabilities for () {
    type ProvidesReceiveItem = False;
    type ProvidesSendItem = False;
    type HasConnection = False;
}

/// A component of an end of a request stream on the connection `S`.
///
/// A component that is dropped on its own lets go of the stream with
/// [`finish_part`], which its destructor calls. After either step below it
/// holds nothing, so that the destructor finds nothing to do when the end did
/// the steps before.
pub trait StreamEndPart<S: SharedConnection>: StreamEndCapabilities {
    /// What the component moves out of the borrow of the connection.
    type LocalDrop: Default;

    /// The connection, also after the component let go of the stream.
    fn connection(&self) -> Option<&ConnectionHandle<S>>;

    /// The request stream, also after the component let go of it.
    fn stream_id(&self) -> Option<StreamId>;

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
    fn needs_driver(&mut self) -> bool;

    /// Moves what the component holds into `local`, and then tells the
    /// connection, in this order: telling it may panic, and what the component
    /// still held then would be dropped while the connection is borrowed.
    /// Without a `driver`, only moves it. [`needs_driver`](Self::needs_driver)
    /// may not have been called before.
    fn prepare_in_driver(
        &mut self,
        driver: Option<&mut ConnectionDriver<S::Composition>>,
        local: &mut Self::LocalDrop,
    );

    /// Resets or stops the stream, and drops what was moved, each as one of
    /// `steps`. Nothing borrows the connection.
    fn finish_outside_driver(local: Self::LocalDrop, steps: &mut Steps);
}

/// The place of a protocol part that puts nothing in the end.
impl<S: SharedConnection> StreamEndPart<S> for () {
    type LocalDrop = ();

    fn connection(&self) -> Option<&ConnectionHandle<S>> {
        None
    }
    fn stream_id(&self) -> Option<StreamId> {
        None
    }
    fn is_exclusive(&self) -> bool {
        true
    }
    fn needs_driver(&mut self) -> bool {
        false
    }
    fn prepare_in_driver(&mut self, _: Option<&mut ConnectionDriver<S::Composition>>, (): &mut ()) {
    }
    fn finish_outside_driver((): (), _: &mut Steps) {}
}

/// The components of an end of a request stream on the connection `S`, all
/// of them together. Implemented for every list of components.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a list of components of an end of a request stream"
)]
pub trait StreamEndParts<S: SharedConnection>: List {
    /// What the components move out of the borrow of the connection.
    type LocalDrops: Default;

    /// The connection, from the first component that has it.
    fn connection(&self) -> Option<&ConnectionHandle<S>>;

    /// Whether nobody else can use what any component holds.
    fn all_exclusive(&self) -> bool;

    /// Whether any component has something to tell the connection.
    fn needs_driver(&mut self) -> bool;

    /// [`StreamEndPart::prepare_in_driver`] of every component of the
    /// connection of `driver`. With the `std` feature, a panic in one of them
    /// goes on after the others.
    fn prepare_all_in_driver(
        &mut self,
        driver: Option<&mut ConnectionDriver<S::Composition>>,
        locals: &mut Self::LocalDrops,
    );

    /// [`StreamEndPart::finish_outside_driver`] of every component.
    fn finish_all_outside_driver(locals: Self::LocalDrops, steps: &mut Steps);
}

impl<S: SharedConnection> StreamEndParts<S> for List0 {
    type LocalDrops = ();

    fn connection(&self) -> Option<&ConnectionHandle<S>> {
        None
    }
    fn all_exclusive(&self) -> bool {
        true
    }
    fn needs_driver(&mut self) -> bool {
        false
    }
    fn prepare_all_in_driver(
        &mut self,
        _: Option<&mut ConnectionDriver<S::Composition>>,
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
    driver: Option<&ConnectionDriver<S::Composition>>,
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
            type LocalDrops = ($($ty::LocalDrop,)+ R::LocalDrops);

            fn connection(&self) -> Option<&ConnectionHandle<S>> {
                [$(self.$at.connection(),)+ self.$length.connection()]
                    .into_iter()
                    .flatten()
                    .next()
            }
            fn all_exclusive(&self) -> bool {
                $(self.$at.is_exclusive() &&)+ self.$length.all_exclusive()
            }
            fn needs_driver(&mut self) -> bool {
                $(self.$at.needs_driver() ||)+ self.$length.needs_driver()
            }
            fn prepare_all_in_driver(
                &mut self,
                mut driver: Option<&mut ConnectionDriver<S::Composition>>,
                locals: &mut Self::LocalDrops,
            ) {
                let mut steps = Steps::new();
                $(steps.run(|| {
                    if belongs_to(&self.$at, driver.as_deref()) {
                        self.$at.prepare_in_driver(driver.as_deref_mut(), &mut locals.$at);
                    }
                });)+
                steps.run(|| self.$length.prepare_all_in_driver(driver, &mut locals.$length));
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

/// Components of which one at least names its connection and its stream
/// ([`StreamEndCapabilities::HasConnection`]).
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

impl<S, P> HasConnectionPart<S> for P
where
    S: SharedConnection,
    P: StreamEndParts<S>
        + Position<Connected>
        + ListSlot<<P as Position<Connected>>::Index, Item: StreamEndPart<S>>,
{
    fn connection_handle(&self) -> &ConnectionHandle<S> {
        // invariant: the component says that it has one.
        self.slot()
            .connection()
            .expect("a component with a connection names it")
    }

    fn stream_id(&self) -> StreamId {
        // invariant: the component says that it has one.
        self.slot()
            .stream_id()
            .expect("a component with a connection names its stream")
    }
}

/// Lets go of all of `parts`: borrows the connection once if any of them has
/// something to tell it, and not at all otherwise. They hold nothing after
/// this, so that dropping them does nothing more, except for those that know
/// their connection ([`connection_identity`](StreamEndPart::connection_identity))
/// and it was not borrowed.
pub(crate) fn finish_parts<S: SharedConnection, P: StreamEndParts<S>>(parts: &mut P) {
    let connection = if parts.needs_driver() {
        parts.connection().cloned()
    } else {
        None
    };
    finish(
        connection.as_ref(),
        |driver, locals| parts.prepare_all_in_driver(driver, locals),
        P::finish_all_outside_driver,
    );
}

/// Lets go of a component that is not in an end: what its destructor does.
pub fn finish_part<S: SharedConnection, P: StreamEndPart<S>>(part: &mut P) {
    let connection = if part.needs_driver() {
        part.connection().cloned()
    } else {
        None
    };
    finish(
        connection.as_ref(),
        |driver, local| part.prepare_in_driver(driver, local),
        P::finish_outside_driver,
    );
}

/// The two steps, of which the first borrows `connection` if there is one.
/// What the first moves is here, outside the borrow, also when it panics or
/// the borrow does, and the second is done all the same.
fn finish<S: SharedConnection, L: Default>(
    connection: Option<&ConnectionHandle<S>>,
    mut prepare: impl FnMut(Option<&mut ConnectionDriver<S::Composition>>, &mut L),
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
