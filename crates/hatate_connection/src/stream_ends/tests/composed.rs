//! The ends of a composition whose parts put components in them.
use hatate_wire::Role;
use nitori_driver::{
    id::{False, Numbered, True},
    nitori_hetero::list::{List1, List2},
};
use nitori_sync::IsExclusive as _;

use super::{Counted, connection, starts};
use crate::{
    ConnectionComposition, ConnectionDriver, ConnectionHandle, Http, HttpReceive, LayerChoices,
    ReceiveEnd, Removed, RequestStreamRole, SendEnd, Server, SharedConnection,
    composition::tests::bare_part::{
        bare_part, bare_part_entry as Linking, bare_part_entry as Silent,
    },
    protocol::{
        TrackRequestStreams,
        stream_ends::{
            MatchCapability, PartStreamEnds, ReceiveParts, ReceiveStart, SendStart,
            StreamEndCapabilities, StreamEndPart, StreamEndsOf,
        },
    },
    quic::{StreamId, StreamIdentity as _},
    test_support::MemoryLayer,
    unwinding::Steps,
};

/// Puts a [`Link`] in both ends.
#[derive(Numbered)]
struct Linking;

bare_part!(Linking);

impl<T: ConnectionComposition> TrackRequestStreams<T> for Linking {}

impl<T: ConnectionComposition> PartStreamEnds<T> for Linking {
    type Ends = Links;
}

/// Puts nothing in the ends.
#[derive(Numbered)]
struct Silent;

bare_part!(Silent);

impl<T: ConnectionComposition> TrackRequestStreams<T> for Silent {}
impl<T: ConnectionComposition> PartStreamEnds<T> for Silent {}

enum Links {}

impl<T: ConnectionComposition> StreamEndsOf<T> for Links {
    type Receive<S, R>
        = Link<S, Role>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    type Send<S, R>
        = Link<S, ()>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    fn receive<S, R>(start: &mut ReceiveStart<S>) -> Link<S, Role>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        Link {
            connection: start.connection().clone(),
            stream: start.stream_id(),
            mark: R::ROLE,
        }
    }
    fn send<S, R>(start: &mut SendStart<S>) -> Link<S, ()>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        Link {
            connection: start.connection().clone(),
            stream: start.stream_id(),
            mark: (),
        }
    }
}

/// A component that only knows its stream.
struct Link<S: SharedConnection, M> {
    connection: ConnectionHandle<S>,
    stream: StreamId,
    mark: M,
}

impl<S: SharedConnection, M> Unpin for Link<S, M> {}

impl<S: SharedConnection, M> StreamEndCapabilities for Link<S, M> {
    type ProvidesReceiveItem = False;
    type ProvidesSendItem = False;
    type HasConnection = True;
}

impl<S: SharedConnection, M> StreamEndPart<S> for Link<S, M> {
    type LocalDrop = ();

    fn connection(&self) -> Option<&ConnectionHandle<S>> {
        Some(&self.connection)
    }
    fn stream_id(&self) -> Option<StreamId> {
        Some(self.stream)
    }
    fn is_exclusive(&self) -> bool {
        false
    }
    fn needs_driver(&mut self) -> bool {
        false
    }
    fn prepare_in_driver(&mut self, _: Option<&mut ConnectionDriver<S::Composition>>, (): &mut ()) {
    }
    fn finish_outside_driver((): (), _: &mut Steps) {}
}

struct Linked;
impl<S: SharedConnection, M> MatchCapability<Link<S, M>> for Linked {}

#[expect(
    dead_code,
    reason = "the views of a driver have methods that nothing here calls"
)]
mod composition {
    use super::*;

    pub(super) struct WithLinks;
    pub(super) struct WithSilent;
    crate::composition!(impl for WithLinks: LayerChoices<MemoryLayer>, [Http, Linking]);
    crate::composition!(impl for WithSilent: LayerChoices<MemoryLayer>, [Http, Silent]);
}
use composition::{WithLinks, WithSilent};

type Shared = Counted<WithLinks>;

#[test]
fn a_complete_end_has_the_component_of_each_part() {
    let (connection, own, _) = connection::<WithLinks>();
    let (mut start, mut send_start) = starts(&connection, &own);
    let id = start.stream_id();
    let mut end = ReceiveEnd::<Shared, Server>::new(&mut start);
    assert_eq!(end.part_end::<Http>().id(), id);
    assert_eq!(end.part_end::<Linking>().mark, Role::Server);
    end.part_end_mut::<Linking>().mark = Role::Client;
    assert_eq!(end.stream_id(), id);
    assert_eq!(end.id(), id);
    assert!(core::ptr::eq(
        end.connection_handle(),
        end.part_end::<Http>().connection_handle()
    ));
    assert!(!end.is_exclusive());

    let Removed { value, rest } = end.take::<Linked, _>();
    assert_eq!(value.mark, Role::Client);
    let rest: ReceiveEnd<Shared, Server, List1<HttpReceive<Shared, Server>>> = rest;
    assert!(rest.is_exclusive());

    let end = SendEnd::<Shared, Server>::new(&mut send_start);
    assert_eq!(end.part_end::<Http>().id(), id);
    let () = end.part_end::<Linking>().mark;
    assert_eq!(end.stream_id(), id);
    assert_eq!(end.id(), id);
    drop(end);
    assert_eq!(connection.borrows.get(), 0);
}

/// Parts that put nothing in the ends leave their places empty.
#[test]
fn the_ends_have_a_place_for_each_part() {
    fn same<T>(_: Option<T>, _: Option<T>) {}
    same::<ReceiveParts<Shared, Server>>(
        None,
        None::<List2<HttpReceive<Shared, Server>, Link<Shared, Role>>>,
    );
    same::<ReceiveParts<Counted, Server>>(None, None::<List1<HttpReceive<Counted, Server>>>);
    same::<ReceiveParts<Counted<WithSilent>, Server>>(
        None,
        None::<List2<HttpReceive<Counted<WithSilent>, Server>, ()>>,
    );
}
