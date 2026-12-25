//! The frame types of a list of parts, and of the kinds of stream they are on.
//!
//! Each part claims numbers in the frame type registry ([`FramePart`]).
//! Some identify frames with a Length and others signal the start of a
//! bidirectional stream. Only the former can occur on a stream that
//! carries frames. Each part says which of them occur on each kind of
//! stream ([`FramePartOn`]). A list of parts combines the claims
//! ([`FrameSet`]) and the types on each kind of stream ([`FrameSetOn`]).
//! A frame on a stream of kind `K` has a type of the sum on `K`, or is
//! reserved or unknown ([`FrameType`](super::FrameType)). A value claimed
//! by the list but not on `K` is a connection error there.
use crate::{Role, registry::ClaimedValue, registry::ClaimedValues, stream::kind::StreamKind};
use nitori_hetero::{
    for_list_sum_shapes,
    list::{FullList, List0, NonEmpty},
    sum::{FullSum, Sum0, for_sum_shapes},
};
use sakuya_var_int::VarInt;

/// The properties of a frame type that the role rules of HTTP/3 ask about.
/// They hold without any connection state.
///
/// The frame types of each part on each kind of stream implement it, and so
/// do their sums.
pub trait FrameKind: Copy {
    /// Whether an endpoint of role `role` may receive a frame of this type;
    /// otherwise it is a connection error of type H3_FRAME_UNEXPECTED.
    fn receivable_by(self, role: Role) -> bool;
}

impl FrameKind for Sum0 {
    fn receivable_by(self, _role: Role) -> bool {
        match self {}
    }
}

macro_rules! frame_kind {
    (empty $empty:path) => {};
    (segment $root:ident::sum::$shape:ident; $rest:ident $next:ident;
        $(($item:ident $value:ident $variant:ident))+) => {
        impl<$($item: FrameKind,)+ $rest: FullSum + FrameKind> FrameKind
            for $root::sum::$shape<$($item,)+ $rest>
        {
            fn receivable_by(self, role: Role) -> bool {
                match self {
                    $(Self::$variant($value) => $value.receivable_by(role),)+
                    Self::$next(rest) => rest.receivable_by(role),
                }
            }
        }
    };
}
for_sum_shapes!(frame_kind);

/// One part of the frame types of a connection: the frame types defined by
/// RFC 9114, or those of one extension.
///
/// It is implemented by the marker type of each part. A list of parts
/// implements [`FrameSet`].
pub trait FramePart {
    /// The frame types this part claims that have a Length, across all
    /// kinds of stream.
    const FRAME_TYPES: &'static ClaimedValues;

    /// Values in the same registry that only signal the start of a
    /// bidirectional stream. Each is followed by the fields of that
    /// stream, with no Length. Leave these out of [`Self::FRAME_TYPES`].
    ///
    /// [`StreamPart`](crate::stream::part::StreamPart) decides whether to
    /// take a new stream. On a stream already carrying frames, a signal
    /// is rejected as soon as its Type has been read.
    const STREAM_SIGNALS: &'static ClaimedValues = &ClaimedValues::NONE;
}

/// The frame types a part has on streams of kind `K`.
///
/// Every part of a list implements it for each kind of stream that carries
/// frames, with [`Sum0`] where it has none, so that the list can sum them.
#[diagnostic::on_unimplemented(
    message = "the part `{Self}` does not say which of its frame types appear on streams of kind `{K}`",
    label = "implement `FramePartOn<{K}>` for it, with `FrameType = Sum0` if it has none there"
)]
pub trait FramePartOn<K: StreamKind>: FramePart {
    /// The frame types of this part that may appear on a stream of kind `K`,
    /// a subset of [`FRAME_TYPES`](FramePart::FRAME_TYPES).
    type FrameType: ClaimedValue + FrameKind + Send + Sync;
}

/// The frame type registry of a list of parts.
pub trait FrameSet {
    /// All values claimed in the frame type registry, including the
    /// [`STREAM_SIGNALS`](Self::STREAM_SIGNALS) of this list.
    const FRAME_TYPES: &'static ClaimedValues;

    /// The union of the parts' [`FramePart::STREAM_SIGNALS`]. A list
    /// with no such parts may use the empty default.
    const STREAM_SIGNALS: &'static ClaimedValues = &ClaimedValues::NONE;

    /// Whether frame and signal claims are disjoint within and across
    /// parts, and none of the claimed values are
    /// reserved ([`is_reserved`](crate::registry::is_reserved)) or left
    /// by HTTP/2 ([`Http2FrameType`](super::Http2FrameType)).
    const CLAIMS_VALID: bool;
}

impl FrameSet for List0 {
    const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
    const CLAIMS_VALID: bool = true;
}

/// Test the syntax of a Type before attempting to read its Length.
#[inline]
pub(crate) fn is_stream_signal<L: FrameSet>(value: VarInt) -> bool {
    if const { L::STREAM_SIGNALS.is_empty() } {
        false
    } else if let Some(only) = const { L::STREAM_SIGNALS.single_point() } {
        value == only
    } else {
        L::STREAM_SIGNALS.contains(value)
    }
}

/// The sum of the frame types on a stream of kind `K`, in the order of
/// the parts in the list ([`FramePartOn::FrameType`]).
pub trait FrameSetOn<K: StreamKind>: FrameSet {
    /// A frame type a part of the list has on a stream of kind `K`. It is a
    /// plain value, so what holds one is `Send` in code that is generic over
    /// the list.
    type FrameType: ClaimedValue + FrameKind + Send + Sync;
}

impl<K: StreamKind> FrameSetOn<K> for List0 {
    type FrameType = Sum0;
}

// Claims are combined one part at a time. The types on a particular
// stream can be combined a whole segment at a time in list order.
macro_rules! frame_set {
    (empty $empty:path, $never:path) => {};
    (segment $l:ident::list::$list:ident, $s:ident::sum::$sum:ident;
     $rest:ident $tail:ident, $remaining:ident $next:ident;
     ($first:ident $ft:ident $fv:ident $variant:ident $pos:literal)
     $(($item:ident $ty:ident $value:ident $other:ident $index:literal))*) => {
        impl<$first: FramePart, $($item,)* $rest: FullList, Tail: FrameSet> FrameSet
            for $l::list::$list<$first, $($item,)* $rest>
        where
            Self: NonEmpty<Tail = Tail>,
        {
            const FRAME_TYPES: &'static ClaimedValues = if $first::STREAM_SIGNALS.is_empty() {
                &ClaimedValues::join($first::FRAME_TYPES, Tail::FRAME_TYPES)
            } else if $first::FRAME_TYPES.is_empty() {
                &ClaimedValues::join($first::STREAM_SIGNALS, Tail::FRAME_TYPES)
            } else {
                &ClaimedValues::join(
                    const { &ClaimedValues::join($first::FRAME_TYPES, $first::STREAM_SIGNALS) },
                    Tail::FRAME_TYPES,
                )
            };

            // A single signal anywhere in the list remains one comparison.
            const STREAM_SIGNALS: &'static ClaimedValues = if $first::STREAM_SIGNALS.is_empty() {
                Tail::STREAM_SIGNALS
            } else if Tail::STREAM_SIGNALS.is_empty() {
                $first::STREAM_SIGNALS
            } else {
                &ClaimedValues::join($first::STREAM_SIGNALS, Tail::STREAM_SIGNALS)
            };

            const CLAIMS_VALID: bool = {
                let claims = ClaimedValues::join($first::FRAME_TYPES, $first::STREAM_SIGNALS);
                Tail::CLAIMS_VALID
                    && $first::FRAME_TYPES.is_disjoint($first::STREAM_SIGNALS)
                    && claims.is_disjoint(Tail::FRAME_TYPES)
                    && claims.is_disjoint(&super::HTTP2_FRAME_TYPES)
                    && claims.avoids_reserved()
            };
        }

        impl<K, $first, $($item,)* $rest> FrameSetOn<K>
            for $l::list::$list<$first, $($item,)* $rest>
        where
            K: StreamKind,
            $first: FramePartOn<K>,
            $($item: FramePartOn<K>,)*
            $rest: FullList + FrameSetOn<K, FrameType: FullSum>,
            Self: FrameSet,
        {
            type FrameType =
                $s::sum::$sum<$first::FrameType, $($item::FrameType,)* $rest::FrameType>;
        }
    };
}
for_list_sum_shapes!(frame_set);
