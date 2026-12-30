//! What each part makes of the start of a stream the peer opened.
//!
//! A stream of each class of QUIC stream ([`class`](super::class)) starts
//! with a variable-length integer: the type of a unidirectional stream, or
//! the type of the first frame of a bidirectional one, after any reserved
//! frames (and, on a client-initiated bidirectional stream, any unclaimed
//! unknown frames). Each part gives its verdict on the value ([`StreamPart::judge`]);
//! the part that claims it then reads what follows the value and gives its
//! own stream ([`StreamPart::read`]). A part never touches a stream that is
//! not its own.
use super::class::StreamClass;
use core::future::Future;
use nitori_call::ReceiverAccess;
use nitori_hetero::{
    list::{FullList, List0, NonEmpty, for_list_shapes},
    sum::{Sum, Sum0},
};
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField};

/// A part's verdict on the value at the start of a stream: `T` is the value
/// in the form of the part, `R` why the part rejects the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamVerdict<T, R> {
    /// The value opens a stream of this part, in the form of this part.
    Claimed(T),
    /// The value is none of this part's.
    NotClaimed,
    /// The value belongs to this part, and a stream of this class that
    /// starts with it is a connection error, for this reason.
    Error(R),
    /// A connection error, for this reason, unless another part claims the
    /// value; HTTP/3 gives it on server-initiated bidirectional streams,
    /// which extensions may use, and on a client-initiated one that starts
    /// with a frame type another part has for other streams.
    ErrorUnlessClaimed(R),
}

/// What a part makes of the start of a stream of class `C`, in a
/// connection whose list of parts is `L`.
///
/// It is implemented by the marker type of each part, for each of the four
/// classes; a part that opens no stream of a class gives
/// [`StreamVerdict::NotClaimed`] there. Use `Sum0` for an empty stream
/// alternative and `!` for a rejection or read failure that cannot occur:
/// the latter implements [`core::error::Error`] in a sum of failures.
#[diagnostic::on_unimplemented(
    message = "the part `{Self}` does not say what it makes of streams of class `{C}`",
    label = "implement `StreamPart<{C}, L>` for it, claiming nothing if it opens no stream of this class"
)]
pub trait StreamPart<C: StreamClass, L> {
    /// A value this part claims, in the form of this part: obtained only
    /// from [`judge`](Self::judge).
    type Claimed: Copy;
    /// Why this part rejects a stream of this class at its start, with
    /// [`ErrorCodeOf`](crate::error_code::ErrorCodeOf) giving the
    /// connection error. Use `!` for a part that rejects none.
    type Rejection;
    /// A stream of this part, on the access `I`, whose bytes carry the
    /// metadata `M`.
    type Stream<I, M>;
    /// The failures of reading what follows the value, from a source whose
    /// failures are `E`.
    type ReadError<E>;
    /// The future returned by [`read`](Self::read) on access `I` with metadata `M`.
    type Reading<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>: Future<
        Output = Result<Self::Stream<I, M>, Self::ReadError<<I::Family as Read>::Error>>,
    >;

    /// Replaces the IO of the part's stream while keeping its state.
    fn map_stream_io<I, U, M>(
        stream: Self::Stream<I, M>,
        map: impl FnOnce(I) -> U,
    ) -> Self::Stream<U, M>;

    /// The verdict on `value` at the start of a stream of class `C`.
    /// `skipped` tells whether any reserved frames (or, on a client-initiated
    /// bidirectional stream, any unclaimed unknown frames) preceded it.
    ///
    /// A part gives [`StreamVerdict::Claimed`] or [`StreamVerdict::Error`]
    /// only for values of its own: on a unidirectional stream the stream
    /// types it declares ([`StreamTypePart::STREAM_TYPES`]), on a
    /// bidirectional one frame types it declares or values no other part
    /// declares. The list does not check this.
    ///
    /// [`StreamTypePart::STREAM_TYPES`]: crate::stream_type::StreamTypePart::STREAM_TYPES
    fn judge(value: VarInt, skipped: bool) -> StreamVerdict<Self::Claimed, Self::Rejection>;

    /// Reads what follows the value `claimed`, read as `field` with the
    /// metadata of its bytes, from `io`, and gives the stream of this part.
    ///
    /// A stream that carries frames reads their heads as
    /// `nitori_codec::Whole` values on a poison state of its own
    /// (`nitori_codec::Poisonable`), which `io` need not keep.
    fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
        claimed: Self::Claimed,
        field: Value<VarIntField<VarInt>, M>,
        io: I,
    ) -> Self::Reading<I, M>;
}

/// What a list of parts makes of the start of a stream of class `C`.
/// The claims, rejections, streams and failures are sums in list order.
///
/// The verdicts combine thus: values are claimed by at most one part, so at
/// most one part gives [`StreamVerdict::Claimed`] or [`StreamVerdict::Error`]
/// for a value, and that is the verdict of the list. If every other part
/// gives [`StreamVerdict::NotClaimed`], a [`StreamVerdict::ErrorUnlessClaimed`]
/// is the verdict; otherwise no part claims the value.
pub trait StreamSet<C: StreamClass, L> {
    /// A value a part of this list claims.
    type Claimed: Copy;
    /// Why a part of this list rejects a stream.
    type Rejection;
    /// A stream of a part of this list.
    type Stream<I, M>: Sum;
    /// A failure of a part of this list.
    type ReadError<E>: Sum;
    /// The future returned by [`read`](Self::read) on access `I` with metadata `M`.
    type Reading<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>: Future<
        Output = Result<Self::Stream<I, M>, Self::ReadError<<I::Family as Read>::Error>>,
    >;

    /// Replaces the IO of the claimed stream while keeping its state.
    fn map_stream_io<I, U, M>(
        stream: Self::Stream<I, M>,
        map: impl FnOnce(I) -> U,
    ) -> Self::Stream<U, M>;

    /// The verdict of the list on `value`.
    fn judge(value: VarInt, skipped: bool) -> StreamVerdict<Self::Claimed, Self::Rejection>;

    /// Reads what follows `claimed`, as the part that claims it does.
    fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
        claimed: Self::Claimed,
        field: Value<VarIntField<VarInt>, M>,
        io: I,
    ) -> Self::Reading<I, M>;
}

impl<C: StreamClass, L> StreamSet<C, L> for List0 {
    type Claimed = Sum0;
    type Rejection = Sum0;
    type Stream<I, M> = Sum0;
    type ReadError<E> = Sum0;

    fn map_stream_io<I, U, M>(stream: Sum0, _map: impl FnOnce(I) -> U) -> Sum0 {
        match stream {}
    }

    fn judge(_value: VarInt, _skipped: bool) -> StreamVerdict<Sum0, Sum0> {
        StreamVerdict::NotClaimed
    }

    type Reading<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone> =
        core::future::Ready<Result<Sum0, Sum0>>;

    fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
        claimed: Sum0,
        _field: Value<VarIntField<VarInt>, M>,
        _io: I,
    ) -> Self::Reading<I, M> {
        match claimed {}
    }
}

// Split at the first part. The sum operations keep every result in the
// canonical segmented layout, including when a returned stream changes IO.
macro_rules! stream_set {
    (empty $empty:path) => {};
    (segment $root:ident::list::$list:ident; $rest:ident $tail:ident;
        ($head:ident $first:ident) $(($item:ident $value:ident))*) => {
        impl<Class, L, $head, $($item,)* $rest, Tail> StreamSet<Class, L>
            for $root::list::$list<$head, $($item,)* $rest>
        where
            Class: StreamClass,
            $head: StreamPart<Class, L>,
            $rest: FullList,
            Self: NonEmpty<Tail = Tail>,
            Tail: StreamSet<Class, L, Claimed: Sum, Rejection: Sum>,
            <Tail::Claimed as Sum>::Prepended<$head::Claimed>: Copy,
        {
            type Claimed = <Tail::Claimed as Sum>::Prepended<$head::Claimed>;
            type Rejection = <Tail::Rejection as Sum>::Prepended<$head::Rejection>;
            type Stream<I, M> =
                <Tail::Stream<I, M> as Sum>::Prepended<$head::Stream<I, M>>;
            type ReadError<Failure> =
                <Tail::ReadError<Failure> as Sum>::Prepended<$head::ReadError<Failure>>;

            fn map_stream_io<I, U, M>(
                stream: Self::Stream<I, M>,
                map: impl FnOnce(I) -> U,
            ) -> Self::Stream<U, M> {
                match Tail::Stream::<I, M>::split_head::<$head::Stream<I, M>>(stream) {
                    Ok(first) => Tail::Stream::<U, M>::inject_head($head::map_stream_io(first, map)),
                    Err(rest) => Tail::map_stream_io(rest, map).inject_tail::<$head::Stream<U, M>>(),
                }
            }

            fn judge(value: VarInt, skipped: bool) -> StreamVerdict<Self::Claimed, Self::Rejection> {
                use StreamVerdict::{Claimed, Error, ErrorUnlessClaimed, NotClaimed};
                match ($head::judge(value, skipped), Tail::judge(value, skipped)) {
                    (Claimed(claimed), _) => Claimed(Tail::Claimed::inject_head(claimed)),
                    (_, Claimed(claimed)) => Claimed(claimed.inject_tail::<$head::Claimed>()),
                    (Error(rejection), _) => Error(Tail::Rejection::inject_head(rejection)),
                    (_, Error(rejection)) => Error(rejection.inject_tail::<$head::Rejection>()),
                    (ErrorUnlessClaimed(rejection), _) => {
                        ErrorUnlessClaimed(Tail::Rejection::inject_head(rejection))
                    }
                    (_, ErrorUnlessClaimed(rejection)) => {
                        ErrorUnlessClaimed(rejection.inject_tail::<$head::Rejection>())
                    }
                    (NotClaimed, NotClaimed) => NotClaimed,
                }
            }

            type Reading<
                I: ReceiverAccess<Family: Read<Metadata = M>>,
                M: Combine + Unpin + Clone,
            > = impl Future<Output = Result<
                Self::Stream<I, M>, Self::ReadError<<I::Family as Read>::Error>
            >>;

            fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
                claimed: Self::Claimed,
                field: Value<VarIntField<VarInt>, M>,
                io: I,
            ) -> Self::Reading<I, M> {
                async move {
                    match Tail::Claimed::split_head::<$head::Claimed>(claimed) {
                        Ok(first) => $head::read(first, field, io).await
                            .map(Tail::Stream::<I, M>::inject_head)
                            .map_err(Tail::ReadError::<<I::Family as Read>::Error>::inject_head),
                        Err(rest) => Tail::read(rest, field, io).await
                            .map(Sum::inject_tail::<$head::Stream<I, M>>)
                            .map_err(Sum::inject_tail::<$head::ReadError<<I::Family as Read>::Error>>),
                    }
                }
            }
        }
    };
}
for_list_shapes!(stream_set);
