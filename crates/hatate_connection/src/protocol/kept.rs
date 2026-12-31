//! Per-part records kept outside the live connection tree once the connection
//! ends (`PartKeeps`, `PartListKeeps`, `FindPartKept`).

use super::positions;
use crate::{ConnectionComposition, Http};
use nitori_driver::nitori_hetero::list::{FullList, List, List0, for_list_shapes};

/// What a protocol part keeps outside the connection's tree once the
/// connection ends (`PartKeeps`).
///
/// Parts that need no state outside the tree once it is dropped rely on the
/// default `Kept = ()` and empty [`take_kept`](Self::take_kept). Parts that
/// retain per-part records outside the tree (such as queued datagrams for
/// active receivers) specify a `Kept` type implementing
/// [`RemainsOfPart`](crate::RemainsOfPart) and extract it just before the live
/// tree is dropped.
pub trait PartKeeps<T: ConnectionComposition> {
    /// The record this part keeps outside the tree once the connection ends.
    type Kept: Default + 'static = ();

    /// Extracts the record to keep outside the tree just before the live tree
    /// is dropped.
    fn take_kept(_driver: &mut crate::ConnectionOp<'_, T>) -> Self::Kept {
        Default::default()
    }
}

/// HTTP/3 itself keeps no extension record outside the tree; the core's peer
/// summary is kept directly by the connection driver.
impl<T: ConnectionComposition> PartKeeps<T> for Http {}

/// What the protocol parts of a list keep outside the connection's tree once
/// the connection ends, in protocol order (`PartListKeeps`).
#[doc(hidden)]
pub trait PartListKeeps<T: ConnectionComposition>: List {
    /// The per-part kept records in protocol order.
    type KeptList: List + 'static;

    /// Extracts each part's kept record just before the live tree is dropped.
    fn take_kept_list(driver: &mut crate::ConnectionOp<'_, T>) -> Self::KeptList;

    /// Builds default kept records for every part after a panic dropped the
    /// tree before extraction could run.
    fn empty_kept_list() -> Self::KeptList;
}

impl<T: ConnectionComposition> PartListKeeps<T> for List0 {
    type KeptList = List0;

    fn take_kept_list(_driver: &mut crate::ConnectionOp<'_, T>) -> Self::KeptList {
        List0
    }

    fn empty_kept_list() -> Self::KeptList {
        List0
    }
}

macro_rules! part_list_keeps {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<
            T: ConnectionComposition,
            $head: PartKeeps<T>,
            $($ty: PartKeeps<T>,)*
            $r: FullList + PartListKeeps<T>,
        > PartListKeeps<T> for $krate::list::$shape<$head, $($ty,)* $r>
        where
            $r::KeptList: FullList,
            $krate::list::$shape<$head::Kept, $($ty::Kept,)* $r::KeptList>: List + 'static,
        {
            type KeptList = $krate::list::$shape<$head::Kept, $($ty::Kept,)* $r::KeptList>;

            fn take_kept_list(driver: &mut crate::ConnectionOp<'_,T>) -> Self::KeptList {
                $krate::list::$shape(
                    $head::take_kept(driver),
                    $($ty::take_kept(driver),)*
                    $r::take_kept_list(driver),
                )
            }

            fn empty_kept_list() -> Self::KeptList {
                $krate::list::$shape(
                    Default::default(),
                    $(<$ty::Kept as Default>::default(),)*
                    $r::empty_kept_list(),
                )
            }
        }
    };
}
for_list_shapes!(part_list_keeps);

/// Locates the kept record of protocol part `P` inside `Self::KeptList` at
/// compile time (`FindPartKept`).
///
/// External crates cannot implement `FindPartKept` to forge kept records:
///
/// ```compile_fail,E0119
/// use hatate_connection::{
///     LayerChoices,
///     protocol::{FindPartKept, PartKeeps},
///     test_support::MemoryLayer,
/// };
/// use nitori_driver::nitori_hetero::list::List0;
///
/// struct EvilPart;
/// impl PartKeeps<LayerChoices<MemoryLayer>> for EvilPart {}
///
/// impl FindPartKept<LayerChoices<MemoryLayer>, EvilPart> for List0 {
///     fn get(_: &List0) -> &() { &() }
///     fn get_mut(_: &mut List0) -> &mut () { unreachable!() }
/// }
/// ```
#[doc(hidden)]
pub trait FindPartKept<T: ConnectionComposition, P: PartKeeps<T>>:
    PartListKeeps<T> + positions::Sealed
{
    /// Borrows `P::Kept` from `list`.
    fn get(list: &Self::KeptList) -> &P::Kept;
    /// Mutably borrows `P::Kept` from `list`.
    fn get_mut(list: &mut Self::KeptList) -> &mut P::Kept;
}

impl<T, P, L> FindPartKept<T, P> for L
where
    T: ConnectionComposition,
    P: PartKeeps<T>,
    L: PartListKeeps<T> + positions::Position<positions::ByNumber<P>> + positions::Sealed,
    L::KeptList: positions::ListSlot<L::Index, Item = P::Kept>,
{
    fn get(list: &Self::KeptList) -> &P::Kept {
        <L::KeptList as positions::ListSlot<L::Index>>::slot(list)
    }

    fn get_mut(list: &mut Self::KeptList) -> &mut P::Kept {
        <L::KeptList as positions::ListSlot<L::Index>>::slot_mut(list)
    }
}
