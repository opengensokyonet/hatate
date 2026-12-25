//! Type-level positions in a list: where the element is that a [`Query`] asks
//! for, such as the protocol part with a number, and the element of an aligned
//! list at that position. Sealed, so that other crates cannot forge a
//! position.

use core::marker::PhantomData;
use nitori_driver::{
    id::{False, NumberEq, Numbered, True},
    nitori_hetero::list::{
        FullList, List1, List2, List3, List4, List5, List6, List7, for_list_shapes,
    },
};

pub trait Sealed {}

impl Sealed for True {}
impl Sealed for False {}
impl<R> Sealed for NextSegment<R> {}
impl<H, I, Tail> Sealed for (H, I, Tail) {}

use nitori_driver::nitori_hetero::position::{In, Next as SlotNext};
type Slot0 = In<0>;
type Slot1 = In<1>;
type Slot2 = In<2>;
type Slot3 = In<3>;
type Slot4 = In<4>;
type Slot5 = In<5>;
type Slot6 = In<6>;

/// The element of a list at the position `Idx`. Unlike
/// `nitori_hetero::list::At`, other crates cannot implement it or name it.
pub trait ListSlot<Idx>: Sealed {
    type Item;
    fn slot(&self) -> &Self::Item;
    fn slot_mut(&mut self) -> &mut Self::Item;
}

/// Calls `$callback!` for each shape of a segment with its name, its length,
/// which is the place of its tail, the types of its elements, and each type
/// with its place.
macro_rules! for_positioned_shapes {
    ($callback:ident) => {
        $callback!(List1 1 [A] [(A 0)]);
        $callback!(List2 2 [A B] [(A 0) (B 1)]);
        $callback!(List3 3 [A B C] [(A 0) (B 1) (C 2)]);
        $callback!(List4 4 [A B C D] [(A 0) (B 1) (C 2) (D 3)]);
        $callback!(List5 5 [A B C D E] [(A 0) (B 1) (C 2) (D 3) (E 4)]);
        $callback!(List6 6 [A B C D E F] [(A 0) (B 1) (C 2) (D 3) (E 4) (F 5)]);
        $callback!(List7 7 [A B C D E F G] [(A 0) (B 1) (C 2) (D 3) (E 4) (F 5) (G 6)]);
    };
}
pub(crate) use for_positioned_shapes;

macro_rules! list_slot {
    ($shape:ident $length:tt $all:tt [$(($item:ident $at:tt))+]) => {
        list_slot!(@tail $shape $length $all);
        $(list_slot!(@element $shape $all $item $at);)+
    };
    (@tail $shape:ident $length:tt [$($ty:ident)+]) => {
        impl<$($ty,)+ R: FullList> Sealed for $shape<$($ty,)+ R> {}

        impl<$($ty,)+ R: FullList + ListSlot<I>, I> ListSlot<SlotNext<I>> for $shape<$($ty,)+ R> {
            type Item = R::Item;

            fn slot(&self) -> &Self::Item {
                self.$length.slot()
            }

            fn slot_mut(&mut self) -> &mut Self::Item {
                self.$length.slot_mut()
            }
        }
    };
    (@element $shape:ident [$($ty:ident)+] $item:ident $at:tt) => {
        impl<$($ty,)+ R: FullList> ListSlot<In<$at>> for $shape<$($ty,)+ R> {
            type Item = $item;

            fn slot(&self) -> &Self::Item {
                &self.$at
            }

            fn slot_mut(&mut self) -> &mut Self::Item {
                &mut self.$at
            }
        }
    };
}
for_positioned_shapes!(list_slot);

/// What a search in a list asks of each element `H`.
pub trait Query<H> {
    /// Whether `H` is the one: [`True`] or [`False`].
    type Out;
}

/// The protocol part `P`, by its number.
pub struct ByNumber<P>(PhantomData<P>);

impl<P, H> Query<H> for ByNumber<P>
where
    P: Numbered,
    H: Numbered<Number: NumberEq<P::Number>>,
{
    type Out = <H::Number as NumberEq<P::Number>>::Out;
}

/// The position of the first element of a list that the query `Q` finds.
pub trait Position<Q>: Sealed {
    /// The position in the list and in lists lined up with it.
    type Index;
}

pub trait SegmentPosition<Q>: Sealed {
    type Index;
}

pub struct NextSegment<R>(PhantomData<R>);

impl<Q, R: Position<Q>> SegmentPosition<Q> for NextSegment<R> {
    type Index = SlotNext<R::Index>;
}

impl<Q, H, I, Tail> SegmentPosition<Q> for (H, I, Tail)
where
    Q: Query<H, Out: MatchPosition<Q, I, Tail>>,
{
    type Index = <Q::Out as MatchPosition<Q, I, Tail>>::Index;
}

pub trait MatchPosition<Q, I, Tail>: Sealed {
    type Index;
}

impl<Q, I, Tail> MatchPosition<Q, I, Tail> for True {
    type Index = I;
}

impl<Q, I, Tail: SegmentPosition<Q>> MatchPosition<Q, I, Tail> for False {
    type Index = Tail::Index;
}

macro_rules! part_position {
    (empty $list:path) => {};
    (segment $krate:ident::list::$list:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<Q, $($part,)+ $rest: FullList> Position<Q>
            for $krate::list::$list<$($part,)+ $rest>
        where
            part_position!(@positions $rest [Slot0 Slot1 Slot2 Slot3 Slot4 Slot5 Slot6]; $($part),+): SegmentPosition<Q>,
        {
            type Index = <part_position!(
                @positions $rest [Slot0 Slot1 Slot2 Slot3 Slot4 Slot5 Slot6]; $($part),+
            ) as SegmentPosition<Q>>::Index;
        }
    };
    (@positions $rest:ident [$($unused:ident)*];) => { NextSegment<$rest> };
    (@positions $rest:ident [$slot:ident $($remaining:ident)*]; $head:ident $(, $part:ident)*) => {
        ($head, $slot,
            part_position!(@positions $rest [$($remaining)*]; $($part),*))
    };
}
for_list_shapes!(part_position);
