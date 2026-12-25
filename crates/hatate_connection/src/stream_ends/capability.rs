//! Borrows a component of an end, or takes it out, by what it can do instead of
//! by its type.
//!
//! A capability is a tag type. The package that defines the tag says which
//! components match it ([`MatchCapability`]), and the compiler finds the one
//! that does and its position `I`. This works as long as one component of an
//! end matches the tag.
use nitori_driver::nitori_hetero::{
    list::{FullList, List, List1, List2, List3, List4, List5, List6, List7, NonEmpty},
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

/// Says that the component `T` has the capability of this tag. Only the
/// package that defines a tag implements it, for every type with the traits
/// that make up the capability.
pub trait MatchCapability<T> {}

/// Borrows the component with the capability `Tag`, at the position `I`, which
/// the compiler infers.
///
/// ```
/// use hatate_connection::{LookupBy, protocol::stream_ends::MatchCapability};
/// use nitori_driver::nitori_hetero::list::list;
///
/// struct Number;
/// impl MatchCapability<u8> for Number {}
///
/// let components = list!["a", 7_u8];
/// assert_eq!(*LookupBy::<Number, _>::get_by(&components), 7);
/// ```
///
/// One component must match:
///
/// ```compile_fail,E0277
/// # use hatate_connection::{LookupBy, protocol::stream_ends::MatchCapability};
/// # use nitori_driver::nitori_hetero::list::list;
/// # struct Number;
/// # impl MatchCapability<u8> for Number {}
/// let components = list!["a", "b"];
/// LookupBy::<Number, _>::get_by(&components);
/// ```
///
/// With several that match, the compiler cannot infer the position:
///
/// ```compile_fail,E0283
/// # use hatate_connection::{LookupBy, protocol::stream_ends::MatchCapability};
/// # use nitori_driver::nitori_hetero::list::list;
/// # struct Number;
/// # impl MatchCapability<u8> for Number {}
/// let components = list![7_u8, 8_u8];
/// LookupBy::<Number, _>::get_by(&components);
/// ```
#[diagnostic::on_unimplemented(
    message = "no component of `{Self}` has the capability `{Tag}`",
    label = "the end has no such component"
)]
pub trait LookupBy<Tag, I>: Sized {
    /// The component.
    type Item;
    /// Borrows it.
    fn get_by(&self) -> &Self::Item;
    /// Borrows it to change it.
    fn get_by_mut(&mut self) -> &mut Self::Item;
}

/// Takes the component with the capability `Tag` out, at the position `I`,
/// which the compiler infers as for [`LookupBy`].
#[diagnostic::on_unimplemented(
    message = "no component of `{Self}` has the capability `{Tag}`",
    label = "the end has no such component"
)]
pub trait TakeBy<Tag, I>: Sized {
    /// The component.
    type Item;
    /// What is left without it.
    type Rest;
    /// Takes it out.
    fn take_by(self) -> Removed<Self::Item, Self::Rest>;
}

/// The first component of an end and another one, borrowed together.
#[derive(Debug)]
pub struct SplitHeadAnd<'a, Head, Other> {
    /// The first component.
    pub head: &'a mut Head,
    /// The other one.
    pub other: &'a mut Other,
}

/// Borrows the first component together with the one that has the capability
/// `Tag`, at the position `I` behind it, which the compiler infers as for
/// [`LookupBy`].
#[diagnostic::on_unimplemented(
    message = "no component of `{Self}` after the first has the capability `{Tag}`",
    label = "the end has no such component"
)]
pub trait SplitHeadAndBy<Tag, I>: NonEmpty {
    /// The other component.
    type Other;
    /// Borrows both.
    fn split_head_and_mut(&mut self) -> SplitHeadAnd<'_, Self::Head, Self::Other>;
}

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
        impl<Tag, $($before,)* $item, $($after,)* R: FullList> LookupBy<Tag, In<$at>>
            for $shape<$($before,)* $item, $($after,)* R>
        where
            Tag: MatchCapability<$item>,
        {
            type Item = $item;
            fn get_by(&self) -> &$item {
                &self.$at
            }
            fn get_by_mut(&mut self) -> &mut $item {
                &mut self.$at
            }
        }

        impl<Tag, $($before,)* $item, $($after,)* R: FullList> TakeBy<Tag, In<$at>>
            for $shape<$($before,)* $item, $($after,)* R>
        where
            Tag: MatchCapability<$item>,
        {
            type Item = $item;
            type Rest = element!(@short_type $shorter [$($before,)* $($after,)*] R);
            fn take_by(self) -> Removed<$item, Self::Rest> {
                let $shape($($left,)* $value, $($right,)* tail) = self;
                Removed {
                    value: $value,
                    rest: element!(@short_value $shorter [$($left,)* $($right,)*] tail),
                }
            }
        }

        element!(@split $shape [$($before)*] $item $at [$($after)*]);
        element! {
            $shape $shorter [$(($before $left $prev))* ($item $value $at)]
            [$(($after $right $next))*]
        }
    };
    (@split $shape:ident [] $item:ident $at:tt [$($after:ident)*]) => {};
    (@split $shape:ident [$first:ident $($before:ident)*] $item:ident $at:tt [$($after:ident)*]) => {
        impl<Tag, $first, $($before,)* $item, $($after,)* R: FullList> SplitHeadAndBy<Tag, In<$at>>
            for $shape<$first, $($before,)* $item, $($after,)* R>
        where
            Tag: MatchCapability<$item>,
        {
            type Other = $item;
            fn split_head_and_mut(&mut self) -> SplitHeadAnd<'_, $first, $item> {
                SplitHeadAnd {
                    head: &mut self.0,
                    other: &mut self.$at,
                }
            }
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
        impl<Tag, I, $($item,)+ R: FullList + LookupBy<Tag, I>> LookupBy<Tag, Next<I>>
            for $shape<$($item,)+ R>
        {
            type Item = R::Item;
            fn get_by(&self) -> &Self::Item {
                self.$length.get_by()
            }
            fn get_by_mut(&mut self) -> &mut Self::Item {
                self.$length.get_by_mut()
            }
        }

        // The rest stays canonical: the last element of this segment moves to
        // the front of the next.
        impl<Tag, I, $($item,)+ R: FullList> TakeBy<Tag, Next<I>> for $shape<$($item,)+ R>
        where
            R: TakeBy<Tag, I, Rest: Fill<$last>>,
        {
            type Item = R::Item;
            type Rest = element!(@short_type $shorter [$($kept,)*] <R::Rest as Fill<$last>>::Full);
            fn take_by(self) -> Removed<Self::Item, Self::Rest> {
                let $shape($($left,)* $end, tail) = self;
                let Removed { value, rest } = tail.take_by();
                Removed {
                    value,
                    rest: element!(@short_value $shorter [$($left,)*] rest.fill($end)),
                }
            }
        }

        impl<Tag, I, $($item,)+ R: FullList + LookupBy<Tag, I>> SplitHeadAndBy<Tag, Next<I>>
            for $shape<$($item,)+ R>
        {
            type Other = R::Item;
            fn split_head_and_mut(&mut self) -> SplitHeadAnd<'_, Self::Head, R::Item> {
                SplitHeadAnd {
                    head: &mut self.0,
                    other: self.$length.get_by_mut(),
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
