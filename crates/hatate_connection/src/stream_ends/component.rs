//! Lookup, removal and disjoint borrows on the current list of components.
use super::{StreamEndPart, StreamEndParts};
use crate::{
    SharedConnection,
    protocol::positions::{ListSlot, Position, Query, for_positioned_shapes},
};
use nitori_driver::id::{NumberEq, Numbered};
use nitori_driver::nitori_hetero::{
    list::{FullList, List, List1, List2, List3, List4, List5, List6, List7},
    position::{In, Next},
};

/// A component taken out of a list or an end, and what is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Removed<T, R> {
    /// The component.
    pub value: T,
    /// The others, in their order.
    pub rest: R,
}

/// Two disjoint borrows in the order requested.
#[derive(Debug)]
pub struct Split<A, B> {
    /// The first selected component.
    pub first: A,
    /// The second selected component.
    pub second: B,
}

pub struct ByPart<S, Q>(core::marker::PhantomData<(S, Q)>);
impl<S: SharedConnection, Q: Numbered, H: StreamEndPart<S>> Query<H> for ByPart<S, Q>
where
    <H::Part as Numbered>::Number: NumberEq<Q::Number>,
{
    type Out = <<H::Part as Numbered>::Number as NumberEq<Q::Number>>::Out;
}

// A local connection or protocol part must not let an extension provide
// another lookup implementation for one of the list shapes.
mod sealed {
    pub trait Selected<S, Q> {}
    impl<S, Q, L> Selected<S, Q> for L where L: super::Position<super::ByPart<S, Q>> {}
}

#[doc(hidden)]
pub trait Component<S: SharedConnection, Q>: StreamEndParts<S> + sealed::Selected<S, Q> {
    type Item: StreamEndPart<S, Part = Q>;
    type Rest: StreamEndParts<S>;
    type Index;
    fn part(&self) -> &Self::Item;
    fn part_mut(&mut self) -> &mut Self::Item;
    fn remove(self) -> Removed<Self::Item, Self::Rest>;
}
impl<S: SharedConnection, Q: Numbered, L, I, C> Component<S, Q> for L
where
    L: StreamEndParts<S>
        + Position<ByPart<S, Q>, Index = I>
        + ListSlot<I, Item = C>
        + Remove<I, Item = C, Rest: StreamEndParts<S>>,
    C: StreamEndPart<S, Part = Q>,
{
    type Index = I;
    type Item = C;
    type Rest = <L as Remove<I>>::Rest;
    fn part(&self) -> &C {
        self.slot()
    }
    fn part_mut(&mut self) -> &mut C {
        self.slot_mut()
    }
    fn remove(self) -> Removed<C, Self::Rest> {
        self.remove_at()
    }
}

pub trait Remove<I> {
    type Item;
    type Rest;
    fn remove_at(self) -> Removed<Self::Item, Self::Rest>;
}

pub trait Pair<I, J> {
    type A;
    type B;
    fn pair(&mut self) -> Split<&mut Self::A, &mut Self::B>;
}

// Generate both orders for distinct fields, including a field paired with
// one in the tail. When both indices lie in the tail, recurse as a pair.
// There is deliberately no implementation for two equal indices.
macro_rules! pairs {
    ($shape:ident $len:tt [$($t:ident)+] $indices:tt) => {
        impl<$($t,)+ R: FullList + Pair<I, J>, I, J> Pair<Next<I>, Next<J>> for $shape<$($t,)+ R> {
            type A = R::A;
            type B = R::B;

            fn pair(&mut self) -> Split<&mut Self::A, &mut Self::B> {
                self.$len.pair()
            }
        }
        pairs!(@elements $shape $len [$($t)+] $indices);
    };
    (@elements $shape:ident $len:tt $all:tt []) => {};
    (@elements $shape:ident $len:tt $all:tt [($x:ident $i:tt) $(($y:ident $j:tt))*]) => {
        $(pairs!(@both $shape $all [] [] $x, In<$i>, [$i] $y, In<$j>, [$j]);)*
        pairs!(@both $shape $all [I,] [+ ListSlot<I>]
            $x, In<$i>, [$i] R::Item, Next<I>, [$len.slot_mut()]);
        pairs!(@elements $shape $len $all [$(($y $j))*]);
    };
    (@both $shape:ident $all:tt $args:tt $bound:tt $x:ty, $i:ty, $a:tt $y:ty, $j:ty, $b:tt) => {
        pairs!(@one $shape $all $args $bound $x, $i, $a $y, $j, $b);
        pairs!(@one $shape $all $args $bound $y, $j, $b $x, $i, $a);
    };
    (@one $shape:ident [$($t:ident)+] [$($args:tt)*] [$($bound:tt)*]
        $x:ty, $i:ty, [$a:tt $(.$sub:ident())?]
        $y:ty, $j:ty, [$b:tt $(.$other:ident())?]) => {
        impl<$($t,)+ $($args)* R: FullList $($bound)*> Pair<$i, $j> for $shape<$($t,)+ R> {
            type A = $x;
            type B = $y;

            fn pair(&mut self) -> Split<&mut Self::A, &mut Self::B> {
                Split {
                    first: pairs!(@ref self $a $($sub)?),
                    second: pairs!(@ref self $b $($other)?),
                }
            }
        }
    };
    (@ref $s:ident $field:tt) => { &mut $s.$field };
    (@ref $s:ident $field:tt slot_mut) => { $s.$field.slot_mut() };
}
for_positioned_shapes!(pairs);

/// A first segment one element short of full, which the last element of the
/// segment before it fills up.
pub trait Fill<T>: List {
    type Full: FullList;
    fn fill(self, value: T) -> Self::Full;
}

impl<T, A, B, C, D, E, F, R: FullList> Fill<T> for List6<A, B, C, D, E, F, R> {
    type Full = List7<T, A, B, C, D, E, F, R>;
    fn fill(self, value: T) -> Self::Full {
        self.prepend(value)
    }
}

macro_rules! element {
    ($shape:ident $shorter:ident [$(($before:ident $left:ident $prev:tt))*] []) => {};
    (
        $shape:ident $shorter:ident [$(($before:ident $left:ident $prev:tt))*]
        [($item:ident $value:ident $at:tt) $(($after:ident $right:ident $next:tt))*]
    ) => {
        impl<$($before,)* $item, $($after,)* R:FullList> Remove<In<$at>> for $shape<$($before,)* $item, $($after,)* R>
        {
            type Item = $item;
            type Rest = element!(@short_type $shorter [$($before,)* $($after,)*] R);
            fn remove_at(self) -> Removed<$item, Self::Rest> {
                let $shape($($left,)* $value, $($right,)* tail) = self;
                Removed {
                    value: $value,
                    rest: element!(@short_value $shorter [$($left,)* $($right,)*] tail),
                }
            }
        }

        element! {
            $shape $shorter [$(($before $left $prev))* ($item $value $at)]
            [$(($after $right $next))*]
        }
    };
    (@short_type List0 [] $tail:ty) => { $tail };
    (@short_type $shape:ident [$($item:ty,)+] $tail:ty) => { $shape<$($item,)+ $tail> };
    (@short_value List0 [] $tail:expr) => { $tail };
    (@short_value $shape:ident [$($item:expr,)+] $tail:expr) => { $shape($($item,)+ $tail) };
}

macro_rules! segment {
    (
        $shape:ident $shorter:ident $length:tt [$(($item:ident $value:ident $at:tt))+]
        [$($kept:ident $left:ident),*] ($last:ident $end:ident)
    ) => {
        // The rest stays canonical: the last element of this segment moves to
        // the front of the next.
        impl<I, $($item,)+ R: FullList> Remove<Next<I>> for $shape<$($item,)+ R>
        where
            R: Remove<I, Rest: Fill<$last>>,
        {
            type Item = R::Item;
            type Rest = element!(@short_type $shorter [$($kept,)*] <R::Rest as Fill<$last>>::Full);
            fn remove_at(self) -> Removed<Self::Item, Self::Rest> {
                let $shape($($left,)* $end, tail) = self;
                let Removed { value, rest } = tail.remove_at();
                Removed {
                    value,
                    rest: element!(@short_value $shorter [$($left,)*] rest.fill($end)),
                }
            }
        }

        element!($shape $shorter [] [$(($item $value $at))+]);
    };
}

segment!(List1 List0 1 [(A a 0)] [] (A a));
segment!(List2 List1 2 [(A a 0) (B b 1)] [A a] (B b));
segment!(List3 List2 3 [(A a 0) (B b 1) (C c 2)] [A a, B b] (C c));
segment!(List4 List3 4 [(A a 0) (B b 1) (C c 2) (D d 3)] [A a, B b, C c] (D d));
segment!(
    List5 List4 5 [(A a 0) (B b 1) (C c 2) (D d 3) (E e 4)] [A a, B b, C c, D d] (E e)
);
segment!(
    List6 List5 6 [(A a 0) (B b 1) (C c 2) (D d 3) (E e 4) (F f 5)]
    [A a, B b, C c, D d, E e] (F f)
);
segment!(
    List7 List6 7 [(A a 0) (B b 1) (C c 2) (D d 3) (E e 4) (F f 5) (G g 6)]
    [A a, B b, C c, D d, E e, F f] (G g)
);
