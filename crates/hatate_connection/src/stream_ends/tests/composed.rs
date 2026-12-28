//! The ends of a composition whose parts put components in them.
use hatate_wire::Role;
use nitori_driver::{
    id::Numbered,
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
            PartStreamEnds, ReceiveParts, ReceiveStart, SendStart, StreamEndPart, StreamEndsOf,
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

impl<T: ConnectionComposition> StreamEndsOf<T, Linking> for Links {
    type Receive<S, R>
        = List1<Link<S, Role>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    type Send<S, R>
        = List1<Link<S, ()>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    fn receive<S, R>(start: &mut ReceiveStart<S>) -> List1<Link<S, Role>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        List1(
            Link {
                connection: start.connection().clone(),
                stream: start.stream_id(),
                mark: R::ROLE,
            },
            List0,
        )
    }
    fn send<S, R>(start: &mut SendStart<S>) -> List1<Link<S, ()>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        List1(
            Link {
                connection: start.connection().clone(),
                stream: start.stream_id(),
                mark: (),
            },
            List0,
        )
    }
}

/// A component that only knows its stream.
struct Link<S: SharedConnection, M> {
    connection: ConnectionHandle<S>,
    stream: StreamId,
    mark: M,
}

impl<S: SharedConnection, M> Unpin for Link<S, M> {}

impl<S: SharedConnection, M> StreamEndPart<S> for Link<S, M> {
    type Part = Linking;
    type LocalDrop = ();

    fn connection(&self) -> &ConnectionHandle<S> {
        &self.connection
    }
    fn stream_id(&self) -> StreamId {
        self.stream
    }
    fn is_exclusive(&self) -> bool {
        false
    }
    fn needs_driver(&mut self, _: crate::stream_ends::Dropping<Self>) -> bool {
        false
    }
    fn prepare_in_driver(
        &mut self,
        _: crate::stream_ends::Dropping<Self>,
        _: Option<&mut ConnectionDriver<S::Composition>>,
        (): &mut (),
    ) {
    }
    fn finish_outside_driver((): (), _: &mut Steps) {}
}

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
    assert_eq!(end.part::<Http>().id(), id);
    assert_eq!(end.part::<Linking>().mark, Role::Server);
    end.part_mut::<Linking>().mark = Role::Client;
    assert_eq!(end.stream_id(), id);
    assert_eq!(end.id(), id);
    assert!(core::ptr::eq(
        end.connection_handle(),
        end.part::<Http>().connection_handle()
    ));
    assert!(!end.is_exclusive());

    let pair = end.split_mut::<Linking, Http>();
    assert_eq!(pair.second.id(), id);
    assert_eq!(pair.first.mark, Role::Client);
    let pair = end.split_mut::<Http, Linking>();
    assert_eq!(pair.first.id(), id);
    assert_eq!(pair.second.mark, Role::Client);
    let Removed { value, rest } = end.take::<Linking>();
    assert_eq!(value.mark, Role::Client);
    let rest: ReceiveEnd<Shared, Server, List1<HttpReceive<Shared, Server>>> = rest;
    assert!(rest.is_exclusive());

    let end = SendEnd::<Shared, Server>::new(&mut send_start);
    assert_eq!(end.part::<Http>().id(), id);
    let () = end.part::<Linking>().mark;
    assert_eq!(end.stream_id(), id);
    assert_eq!(end.id(), id);
    assert!(end.is_paired_with(&rest));
    drop(end);
    assert_eq!(connection.borrows.get(), 0);
}

/// Parts that put nothing in the ends occupy no slot.
#[test]
fn the_ends_only_have_places_for_components() {
    fn same<T>(_: Option<T>, _: Option<T>) {}
    same::<ReceiveParts<Shared, Server>>(
        None,
        None::<List2<HttpReceive<Shared, Server>, Link<Shared, Role>>>,
    );
    same::<ReceiveParts<Counted, Server>>(None, None::<List1<HttpReceive<Counted, Server>>>);
    same::<ReceiveParts<Counted<WithSilent>, Server>>(
        None,
        None::<List1<HttpReceive<Counted<WithSilent>, Server>>>,
    );
}

use nitori_driver::nitori_hetero::list::List0;

#[test]
fn pairing_uses_http_even_if_both_lists_start_with_another_part() {
    let (connection, own, _) = connection::<WithLinks>();
    let (mut rx, mut tx) = starts(&connection, &own);
    let List2(http, link, _) = ReceiveEnd::<Shared, Server>::new(&mut rx).into_parts();
    let rx = ReceiveEnd::<Shared, Server, _>::from_parts(List2(link, http, List0));
    let List2(http, link, _) = SendEnd::<Shared, Server>::new(&mut tx).into_parts();
    let tx = SendEnd::<Shared, Server, _>::from_parts(List2(link, http, List0));
    assert!(tx.is_paired_with(&rx));
    let tx = tx.take::<Linking>().rest;
    assert!(tx.is_paired_with(&rx));
    assert_eq!(rx.take::<Http>().rest.into_only().mark, Role::Server);
}
