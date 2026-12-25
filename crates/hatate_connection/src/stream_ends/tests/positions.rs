//! Where a component is found, in lists of every length: those of one segment,
//! and those that go on in another.
use core::fmt::Debug;

use nitori_driver::{
    id::{False, Numbered, True},
    nitori_hetero::{
        List,
        list::{List0, list},
    },
};

use super::{Choices, Counted, connection, handle, stream};
use crate::{
    ConnectionComposition, ConnectionDriver, ConnectionHandle, LookupBy, Removed,
    RequestStreamRole, Server, SharedConnection, SplitHeadAnd, SplitHeadAndBy, TakeBy,
    protocol::{
        positions::{ListSlot, Position},
        stream_ends::{
            FindPartEnd, MatchCapability, PartListStreamEnds, PartStreamEnds, ReceiveStart,
            SendStart, StreamEndCapabilities, StreamEndPart, StreamEndsOf,
        },
    },
    quic::StreamId,
    stream_ends::find::{Connected, ReceivesItems, SendsItems},
    unwinding::Steps,
};

/// The component at the place `N`, which only the tag of that place matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct At<const N: usize>(usize);

struct Place<const N: usize>;

impl<const N: usize> MatchCapability<At<N>> for Place<N> {}

/// Checks each component of the list of the places that are given: it is
/// borrowed, and taken out, which leaves the canonical list of the others.
macro_rules! each_place {
    ([$($before:tt)*] []) => {};
    ([$($before:tt)*] [$at:tt $($after:tt)*]) => {
        let mut all = list![
            $(At::<$before>($before),)* At::<$at>($at) $(, At::<$after>($after))*
        ];
        assert_eq!(LookupBy::<Place<$at>, _>::get_by(&all), &At::<$at>($at));
        LookupBy::<Place<$at>, _>::get_by_mut(&mut all).0 += 100;
        let Removed { value, rest } = TakeBy::<Place<$at>, _>::take_by(all);
        assert_eq!(value, At::<$at>($at + 100));
        let others: List![$(At<$before>,)* $(At<$after>,)*] =
            list![$(At::<$before>($before),)* $(At::<$after>($after),)*];
        assert_eq!(rest, others);
        each_place! { [$($before)* $at] [$($after)*] }
    };
}

/// Checks that the first component is borrowed together with each other one.
macro_rules! each_split {
    ($all:ident $first:tt $($at:tt)*) => {$(
        let SplitHeadAnd { head, other } =
            SplitHeadAndBy::<Place<$at>, _>::split_head_and_mut(&mut $all);
        core::mem::swap(&mut head.0, &mut other.0);
        assert_eq!((head.0, other.0), ($at, $first));
        core::mem::swap(&mut head.0, &mut other.0);
    )*};
}

macro_rules! by_capability {
    ($($name:ident [$($at:tt)+])+) => {$(
        #[test]
        fn $name() {
            each_place! { [] [$($at)+] }
            #[allow(unused_mut, reason = "a list of one component is not divided")]
            let mut all = list![$(At::<$at>($at)),+];
            each_split! { all $($at)+ }
            assert_eq!(all, list![$(At::<$at>($at)),+]);
        }
    )+};
}
by_capability! {
    one_component_is_found [0]
    two_components_are_found [0 1]
    three_components_are_found [0 1 2]
    four_components_are_found [0 1 2 3]
    five_components_are_found [0 1 2 3 4]
    six_components_are_found [0 1 2 3 4 5]
    seven_components_are_found [0 1 2 3 4 5 6]
    components_in_two_segments_are_found [0 1 2 3 4 5 6 7]
    components_far_in_two_segments_are_found [0 1 2 3 4 5 6 7 8]
}

#[test]
fn a_list_is_empty_once_all_components_were_taken() {
    let Removed { rest, .. } = TakeBy::<Place<0>, _>::take_by(list![At::<0>(0), At::<1>(1)]);
    let Removed { value, rest } = TakeBy::<Place<1>, _>::take_by(rest);
    assert_eq!(value, At(1));
    assert_eq!(rest, List0);
}

/// A component that has every capability of a component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Able(usize);

impl StreamEndCapabilities for Able {
    type ProvidesReceiveItem = True;
    type ProvidesSendItem = True;
    type HasConnection = True;
}

/// What the end finds in `list` for each of the capabilities.
fn found<L, I>(list: &L) -> usize
where
    L: Position<Connected, Index = I>
        + Position<ReceivesItems, Index = I>
        + Position<SendsItems, Index = I>
        + ListSlot<I, Item = Able>,
{
    list.slot().0
}

#[test]
fn the_first_component_that_says_yes_is_found() {
    assert_eq!(found(&list![Able(0)]), 0);
    assert_eq!(found(&list![(), Able(1)]), 1);
    assert_eq!(found(&list![(), (), Able(2)]), 2);
    assert_eq!(found(&list![(), (), (), Able(3)]), 3);
    assert_eq!(found(&list![(), (), (), (), Able(4)]), 4);
    assert_eq!(found(&list![(), (), (), (), (), Able(5)]), 5);
    assert_eq!(found(&list![(), (), (), (), (), (), Able(6)]), 6);
    assert_eq!(found(&list![(), (), (), (), (), (), (), Able(7)]), 7);
    assert_eq!(found(&list![(), (), (), (), (), (), (), (), Able(8)]), 8);
    assert_eq!(found(&list![(), Able(1), (), Able(3)]), 1);
}

impl<const N: usize> StreamEndCapabilities for At<N> {
    type ProvidesReceiveItem = False;
    type ProvidesSendItem = False;
    type HasConnection = False;
}

impl<S: SharedConnection, const N: usize> StreamEndPart<S> for At<N> {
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

/// Puts [`At`] the place `N` in either end: `N` in the receiving one, and
/// `N + 100` in the sending one.
enum PutsAt<const N: usize> {}

impl<T: ConnectionComposition, const N: usize> StreamEndsOf<T> for PutsAt<N> {
    type Receive<S, R>
        = At<N>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    type Send<S, R>
        = At<N>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    fn receive<S, R>(_: &mut ReceiveStart<S>) -> At<N>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        At(N)
    }
    fn send<S, R>(_: &mut SendStart<S>) -> At<N>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        At(N + 100)
    }
}

macro_rules! parts {
    ($($name:ident $at:tt)+) => {$(
        #[derive(Numbered)]
        struct $name;

        impl<T: ConnectionComposition> PartStreamEnds<T> for $name {
            type Ends = PutsAt<$at>;
        }
    )+};
}
parts!(P0 0 P1 1 P2 2 P3 3 P4 4 P5 5 P6 6 P7 7 P8 8);

/// Checks that the ends of the parts `L` line up with them: `P` finds its own.
fn check_part<L, P, const N: usize>()
where
    L: FindPartEnd<Choices, P>,
    P: PartStreamEnds<Choices, Ends = PutsAt<N>>,
{
    let (connection, ..) = connection::<Choices>();
    let mut start = ReceiveStart::new(handle(&connection), stream(0));
    let mut ends = <L as PartListStreamEnds<Choices>>::receive::<Counted, Server>(&mut start);
    <L as FindPartEnd<Choices, P>>::receive_mut::<Counted, Server>(&mut ends).0 += 1000;
    let end: &At<N> = <L as FindPartEnd<Choices, P>>::receive::<Counted, Server>(&ends);
    assert_eq!(end.0, N + 1000);

    let mut start = SendStart::new(handle(&connection), stream(0));
    let mut ends = <L as PartListStreamEnds<Choices>>::send::<Counted, Server>(&mut start);
    <L as FindPartEnd<Choices, P>>::send_mut::<Counted, Server>(&mut ends).0 += 1000;
    let end: &At<N> = <L as FindPartEnd<Choices, P>>::send::<Counted, Server>(&ends);
    assert_eq!(end.0, N + 1100);
}

macro_rules! check_parts {
    ($($name:ident [$($part:ident $at:tt)+])+) => {$(
        #[test]
        fn $name() {
            check_parts!(@each [$($part),+] $($part $at)+);
        }
    )+};
    (@each $all:tt $($part:ident $at:tt)+) => {
        $(check_parts!(@one $all $part $at);)+
    };
    (@one [$($all:ident),+] $part:ident $at:tt) => {
        check_part::<List![$($all),+], $part, $at>();
    };
}
check_parts! {
    the_end_of_the_only_part_is_found [P0 0]
    the_ends_of_two_parts_are_found [P0 0 P1 1]
    the_ends_of_three_parts_are_found [P0 0 P1 1 P2 2]
    the_ends_of_four_parts_are_found [P0 0 P1 1 P2 2 P3 3]
    the_ends_of_five_parts_are_found [P0 0 P1 1 P2 2 P3 3 P4 4]
    the_ends_of_six_parts_are_found [P0 0 P1 1 P2 2 P3 3 P4 4 P5 5]
    the_ends_of_seven_parts_are_found [P0 0 P1 1 P2 2 P3 3 P4 4 P5 5 P6 6]
    the_ends_of_parts_in_two_segments_are_found [P0 0 P1 1 P2 2 P3 3 P4 4 P5 5 P6 6 P7 7]
    the_ends_of_parts_far_in_two_segments_are_found
        [P0 0 P1 1 P2 2 P3 3 P4 4 P5 5 P6 6 P7 7 P8 8]
}
