//! The component of one protocol part in the ends of a request stream.
use nitori_driver::nitori_hetero::{
    list::{List1, List2, List3, List4, List5, List6, List7},
    position::{In, Next},
};

use super::{PartListStreamEnds, PartStreamEnds, ReceiveOf, SegmentStreamEnds, SendOf};
use crate::{
    ConnectionComposition, RequestStreamRole, SharedConnection,
    protocol::positions::{self, ByNumber, Position, for_positioned_shapes},
};

/// Finds the component of the protocol part `P` in the ends of a request
/// stream, in the list of the parts of a composition.
///
/// An end that a component was taken out of no longer lines up with that list:
/// it has [`LookupBy`](crate::LookupBy) only.
///
/// ```compile_fail,E0599
/// use hatate_connection::{Http, ReceiveEnd, RequestStreamRole, SharedConnection};
/// use nitori_driver::nitori_hetero::list::List1;
///
/// fn rest<S: SharedConnection, R: RequestStreamRole>(end: &ReceiveEnd<S, R, List1<()>>) {
///     end.part_end::<Http>();
/// }
/// ```
///
/// The composition must have the part:
///
/// ```compile_fail,E0277
/// use hatate_connection::{
///     LayerChoices,
///     protocol::stream_ends::{FindPartEnd, PartStreamEnds},
///     test_support::MemoryLayer,
/// };
/// use nitori_driver::{id::Numbered, nitori_hetero::list::List1};
///
/// type Choices = LayerChoices<MemoryLayer>;
///
/// #[derive(Numbered)]
/// struct Absent;
/// impl PartStreamEnds<Choices> for Absent {}
///
/// fn needs<L: FindPartEnd<Choices, Absent>>() {}
/// needs::<List1<hatate_connection::Http>>();
/// ```
///
/// Other crates cannot implement it to pass one component for another, also
/// for a part of their own:
///
/// ```compile_fail,E0119
/// use hatate_connection::{
///     Http, LayerChoices, RequestStreamRole, SharedConnection,
///     protocol::stream_ends::{FindPartEnd, PartListStreamEnds, PartStreamEnds},
///     test_support::MemoryLayer,
/// };
/// use nitori_driver::nitori_hetero::list::List2;
///
/// type Choices = LayerChoices<MemoryLayer>;
///
/// struct EvilPart;
/// impl PartStreamEnds<Choices> for EvilPart {}
///
/// type Parts = List2<Http, EvilPart>;
/// type Receive<S, R> = <Parts as PartListStreamEnds<Choices>>::Receive<S, R>;
/// type Send<S, R> = <Parts as PartListStreamEnds<Choices>>::Send<S, R>;
///
/// impl FindPartEnd<Choices, EvilPart> for Parts {
///     fn receive<S, R>(ends: &Receive<S, R>) -> &()
///     where
///         S: SharedConnection<Choices = Choices, Composition = Choices>,
///         R: RequestStreamRole,
///     {
///         &ends.0
///     }
///     fn receive_mut<S, R>(ends: &mut Receive<S, R>) -> &mut ()
///     where
///         S: SharedConnection<Choices = Choices, Composition = Choices>,
///         R: RequestStreamRole,
///     {
///         &mut ends.0
///     }
///     fn send<S, R>(ends: &Send<S, R>) -> &()
///     where
///         S: SharedConnection<Choices = Choices, Composition = Choices>,
///         R: RequestStreamRole,
///     {
///         &ends.0
///     }
///     fn send_mut<S, R>(ends: &mut Send<S, R>) -> &mut ()
///     where
///         S: SharedConnection<Choices = Choices, Composition = Choices>,
///         R: RequestStreamRole,
///     {
///         &mut ends.0
///     }
/// }
/// ```
#[diagnostic::on_unimplemented(message = "the protocol parts `{Self}` do not include `{P}`")]
pub trait FindPartEnd<T: ConnectionComposition, P: PartStreamEnds<T>>:
    PartListStreamEnds<T> + positions::Sealed
{
    /// The component in the receiving end.
    fn receive<S, R>(
        ends: &<Self as PartListStreamEnds<T>>::Receive<S, R>,
    ) -> &ReceiveOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// The same, to change it.
    fn receive_mut<S, R>(
        ends: &mut <Self as PartListStreamEnds<T>>::Receive<S, R>,
    ) -> &mut ReceiveOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// The component in the sending end.
    fn send<S, R>(ends: &<Self as PartListStreamEnds<T>>::Send<S, R>) -> &SendOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// The same, to change it.
    fn send_mut<S, R>(
        ends: &mut <Self as PartListStreamEnds<T>>::Send<S, R>,
    ) -> &mut SendOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// The component in the receiving end, whose other components are dropped.
    fn into_receive<S, R>(
        ends: <Self as PartListStreamEnds<T>>::Receive<S, R>,
    ) -> ReceiveOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    /// The component in the sending end, whose other components are dropped.
    fn into_send<S, R>(ends: <Self as PartListStreamEnds<T>>::Send<S, R>) -> SendOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
}

impl<T, P, L> FindPartEnd<T, P> for L
where
    T: ConnectionComposition,
    P: PartStreamEnds<T>,
    L: positions::Sealed + Position<ByNumber<P>> + at::EndAt<T, L::Index, Part = P>,
{
    fn receive<S, R>(
        ends: &<Self as PartListStreamEnds<T>>::Receive<S, R>,
    ) -> &ReceiveOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        <L as at::EndAt<T, L::Index>>::receive::<S, R>(ends)
    }
    fn receive_mut<S, R>(
        ends: &mut <Self as PartListStreamEnds<T>>::Receive<S, R>,
    ) -> &mut ReceiveOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        <L as at::EndAt<T, L::Index>>::receive_mut::<S, R>(ends)
    }
    fn send<S, R>(ends: &<Self as PartListStreamEnds<T>>::Send<S, R>) -> &SendOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        <L as at::EndAt<T, L::Index>>::send::<S, R>(ends)
    }
    fn send_mut<S, R>(
        ends: &mut <Self as PartListStreamEnds<T>>::Send<S, R>,
    ) -> &mut SendOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        <L as at::EndAt<T, L::Index>>::send_mut::<S, R>(ends)
    }
    fn into_receive<S, R>(
        ends: <Self as PartListStreamEnds<T>>::Receive<S, R>,
    ) -> ReceiveOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        <L as at::EndAt<T, L::Index>>::into_receive::<S, R>(ends)
    }
    fn into_send<S, R>(ends: <Self as PartListStreamEnds<T>>::Send<S, R>) -> SendOf<T, P, S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        <L as at::EndAt<T, L::Index>>::into_send::<S, R>(ends)
    }
}

mod at {
    use super::*;

    /// The component at a position of the ends that a list of parts gives.
    pub trait EndAt<T: ConnectionComposition, Idx>: PartListStreamEnds<T> {
        /// The part at the position.
        type Part: PartStreamEnds<T>;
        fn receive<S, R>(
            ends: &<Self as PartListStreamEnds<T>>::Receive<S, R>,
        ) -> &ReceiveOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn receive_mut<S, R>(
            ends: &mut <Self as PartListStreamEnds<T>>::Receive<S, R>,
        ) -> &mut ReceiveOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn send<S, R>(
            ends: &<Self as PartListStreamEnds<T>>::Send<S, R>,
        ) -> &SendOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn send_mut<S, R>(
            ends: &mut <Self as PartListStreamEnds<T>>::Send<S, R>,
        ) -> &mut SendOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn into_receive<S, R>(
            ends: <Self as PartListStreamEnds<T>>::Receive<S, R>,
        ) -> ReceiveOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn into_send<S, R>(
            ends: <Self as PartListStreamEnds<T>>::Send<S, R>,
        ) -> SendOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
    }

    /// The same for the parts after a segment.
    pub trait SegmentEndAt<T: ConnectionComposition, Idx>: SegmentStreamEnds<T> {
        /// The part at the position.
        type Part: PartStreamEnds<T>;
        fn receive<S, R>(
            ends: &<Self as SegmentStreamEnds<T>>::Receive<S, R>,
        ) -> &ReceiveOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn receive_mut<S, R>(
            ends: &mut <Self as SegmentStreamEnds<T>>::Receive<S, R>,
        ) -> &mut ReceiveOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn send<S, R>(
            ends: &<Self as SegmentStreamEnds<T>>::Send<S, R>,
        ) -> &SendOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn send_mut<S, R>(
            ends: &mut <Self as SegmentStreamEnds<T>>::Send<S, R>,
        ) -> &mut SendOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn into_receive<S, R>(
            ends: <Self as SegmentStreamEnds<T>>::Receive<S, R>,
        ) -> ReceiveOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
        fn into_send<S, R>(
            ends: <Self as SegmentStreamEnds<T>>::Send<S, R>,
        ) -> SendOf<T, Self::Part, S, R>
        where
            S: SharedConnection<Choices = T::Choices, Composition = T>,
            R: RequestStreamRole;
    }

    macro_rules! end_at {
        (List7 $length:tt $all:tt $elements:tt) => {
            end_at!(@impl EndAt PartListStreamEnds List7 $length $all $elements);
            end_at!(@impl SegmentEndAt SegmentStreamEnds List7 $length $all $elements);
        };
        ($shape:ident $length:tt $all:tt $elements:tt) => {
            end_at!(@impl EndAt PartListStreamEnds $shape $length $all $elements);
        };
        (@impl $trait:ident $list:ident $shape:ident $length:tt $all:tt [$(($item:ident $at:tt))+]) => {
            end_at!(@tail $trait $list $shape $length $all);
            $(end_at!(@element $trait $list $shape $all $item $at);)+
        };
        (@tail $trait:ident $list:ident $shape:ident $length:tt [$($ty:ident)+]) => {
            impl<T: ConnectionComposition, $($ty: PartStreamEnds<T>,)+ R, I> $trait<T, Next<I>>
                for $shape<$($ty,)+ R>
            where
                R: SegmentEndAt<T, I>,
            {
                type Part = R::Part;
                fn receive<S, Ro>(
                    ends: &<Self as $list<T>>::Receive<S, Ro>,
                ) -> &ReceiveOf<T, R::Part, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    <R as SegmentEndAt<T, I>>::receive::<S, Ro>(&ends.$length)
                }
                fn receive_mut<S, Ro>(
                    ends: &mut <Self as $list<T>>::Receive<S, Ro>,
                ) -> &mut ReceiveOf<T, R::Part, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    <R as SegmentEndAt<T, I>>::receive_mut::<S, Ro>(&mut ends.$length)
                }
                fn send<S, Ro>(
                    ends: &<Self as $list<T>>::Send<S, Ro>,
                ) -> &SendOf<T, R::Part, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    <R as SegmentEndAt<T, I>>::send::<S, Ro>(&ends.$length)
                }
                fn send_mut<S, Ro>(
                    ends: &mut <Self as $list<T>>::Send<S, Ro>,
                ) -> &mut SendOf<T, R::Part, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    <R as SegmentEndAt<T, I>>::send_mut::<S, Ro>(&mut ends.$length)
                }
                fn into_receive<S, Ro>(
                    ends: <Self as $list<T>>::Receive<S, Ro>,
                ) -> ReceiveOf<T, R::Part, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    <R as SegmentEndAt<T, I>>::into_receive::<S, Ro>(ends.$length)
                }
                fn into_send<S, Ro>(
                    ends: <Self as $list<T>>::Send<S, Ro>,
                ) -> SendOf<T, R::Part, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    <R as SegmentEndAt<T, I>>::into_send::<S, Ro>(ends.$length)
                }
            }
        };
        (@element $trait:ident $list:ident $shape:ident [$($ty:ident)+] $item:ident $at:tt) => {
            impl<T: ConnectionComposition, $($ty: PartStreamEnds<T>,)+ R: SegmentStreamEnds<T>>
                $trait<T, In<$at>> for $shape<$($ty,)+ R>
            {
                type Part = $item;
                fn receive<S, Ro>(
                    ends: &<Self as $list<T>>::Receive<S, Ro>,
                ) -> &ReceiveOf<T, $item, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    &ends.$at
                }
                fn receive_mut<S, Ro>(
                    ends: &mut <Self as $list<T>>::Receive<S, Ro>,
                ) -> &mut ReceiveOf<T, $item, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    &mut ends.$at
                }
                fn send<S, Ro>(
                    ends: &<Self as $list<T>>::Send<S, Ro>,
                ) -> &SendOf<T, $item, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    &ends.$at
                }
                fn send_mut<S, Ro>(
                    ends: &mut <Self as $list<T>>::Send<S, Ro>,
                ) -> &mut SendOf<T, $item, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    &mut ends.$at
                }
                fn into_receive<S, Ro>(
                    ends: <Self as $list<T>>::Receive<S, Ro>,
                ) -> ReceiveOf<T, $item, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    ends.$at
                }
                fn into_send<S, Ro>(
                    ends: <Self as $list<T>>::Send<S, Ro>,
                ) -> SendOf<T, $item, S, Ro>
                where
                    S: SharedConnection<Choices = T::Choices, Composition = T>,
                    Ro: RequestStreamRole,
                {
                    ends.$at
                }
            }
        };
    }
    for_positioned_shapes!(end_at);
}
