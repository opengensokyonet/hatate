//! A protocol part that takes over the datagrams of its requests, and whose
//! state says whether they are given out.
use core::marker::PhantomData;

use hatate_connection::{
    ConnectionChoices, ConnectionComposition,
    driver_declarations::{Connection, ConnectionStart},
    protocol::{PartKeeps, PartStart, TrackRequestStreams, stream_ends::PartStreamEnds},
};
use hatate_wire::settings::set::SettingList;
use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    driver::ExternalAuthority,
    export_needs,
    id::Numbered,
    need::{Pos, View},
    nitori_hetero::list::List0,
    part,
};

use super::*;

#[path = "../../../../hatate_connection/tests/empty_part/mod.rs"]
mod empty_part;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Numbered)]
pub(crate) struct Owner;

/// Whether the datagrams are given out, as after a handshake.
#[derive(Debug, Default, Numbered)]
pub(crate) struct OwnerState {
    pub(super) delivers: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct OwnerAuthority;

impl ExternalAuthority for OwnerState {
    type Authority = OwnerAuthority;
}

empty_part::no_streams!(Owner);

impl<C: ConnectionChoices, P> hatate_connection::protocol::Part<C, P> for Owner {
    type Output = P;
}

impl<T: ConnectionComposition> TrackRequestStreams<T> for Owner {
    fn uses_datagrams(protocol: &Protocol) -> bool {
        protocol.name() == b"owned"
    }
}
impl<T: ConnectionComposition> PartKeeps<T> for Owner {}
impl<T: ConnectionComposition> PartStreamEnds<T> for Owner {}

impl PartStart for Owner {
    type Wire = empty_part::Wire;
    type Local = ();

    fn local_slots((): (), _: Role) -> <List0 as SettingList>::Slots {
        <List0 as SettingList>::empty()
    }
}

#[derive(Numbered)]
pub(crate) struct OwnerDriverPartTag;

pub(crate) struct OwnerDriverPart<T>(PhantomData<fn() -> T>);

impl<T> Numbered for OwnerDriverPart<T> {
    type Number = <OwnerDriverPartTag as Numbered>::Number;
}

part! {
    impl<T: ConnectionComposition, L> DriverPart<L> for OwnerDriverPart<T> {
        type Args = ();
        components [Connection<T>: [OwnerState]];
    }
}

#[export_needs]
impl<T: ConnectionComposition, L: PartList<L>> Build<OwnerDriverPart<T>, L, Connection<T>>
    for OwnerState
{
    fn build<P: Pos>(
        _: &mut ConnectionStart<T>,
        (): &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self::default()
    }
}

#[export_needs]
impl<T: ConnectionComposition, L: PartList<L>> Component<OwnerDriverPart<T>, L, Connection<T>>
    for OwnerState
{
}

pub(crate) mod declarations {
    #[nitori_driver::reexport_declarations(part)]
    pub(crate) use super::OwnerDriverPart;
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub(crate) use super::OwnerState;
}

macro_rules! owner_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [ext { use $crate::request::tests::owner::declarations::*; } [OwnerDriverPart<T>]]
        }
    };
}
pub(crate) use owner_entry as Owner;
