//! Unidirectional stream types ([RFC 9114 §6.2]).
//!
//! A unidirectional stream starts with its type, a variable-length integer.
//! The types of a connection are those of a list of parts, as for frames:
//! each part claims its types ([`StreamTypePart`]), checked at compile time
//! to be disjoint and not reserved, and says what it reads from a stream of
//! each ([`StreamPart`](crate::stream::part::StreamPart)). A type no part
//! claims gives an [`UnknownStream`](crate::stream::UnknownStream), which the
//! receiver discards or stops reading ([RFC 9114 §9]). Read the start of a
//! stream with
//! [`ReceivedUnidirectionalStream`](crate::stream::codec::ReceivedUnidirectionalStream);
//! write the type with `io.encode(field)` of `nitori_codec`.
//!
//! [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
//! [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
use crate::registry::{ClaimedValue, ClaimedValues, UnclaimedValueError};
use hatate_wire_qpack::QpackStreamType;
use nitori_hetero::list::{FullList, List0, for_list_shapes};
use sakuya_var_int::VarInt;

/// One part of the unidirectional stream types of a connection.
pub trait StreamTypePart {
    /// The stream type values this part claims.
    const STREAM_TYPES: &'static ClaimedValues;
}

/// The unidirectional stream types of a list of parts.
pub trait StreamTypeSet {
    /// The stream type values the parts of this list claim.
    const STREAM_TYPES: &'static ClaimedValues;
    /// Whether the parts claim disjoint stream types, none of them reserved
    /// ([`is_reserved`](crate::registry::is_reserved)).
    const CLAIMS_VALID: bool;
}

impl StreamTypeSet for List0 {
    const STREAM_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
    const CLAIMS_VALID: bool = true;
}

macro_rules! stream_type_set {
    (empty $empty:path) => {};
    (@join $rest:ident;) => { $rest::STREAM_TYPES };
    (@join $rest:ident; $head:ident $($item:ident)*) => {
        const { &ClaimedValues::join($head::STREAM_TYPES, stream_type_set!(@join $rest; $($item)*)) }
    };
    (@check $rest:ident;) => { $rest::CLAIMS_VALID };
    (@check $rest:ident; $head:ident $($item:ident)*) => {
        $head::STREAM_TYPES.avoids_reserved()
            && $head::STREAM_TYPES.is_disjoint(stream_type_set!(@join $rest; $($item)*))
            && stream_type_set!(@check $rest; $($item)*)
    };
    (segment $root:ident::list::$shape:ident; $rest:ident $tail:ident;
        $(($item:ident $value:ident))+) => {
        impl<$($item: StreamTypePart,)+ $rest: FullList + StreamTypeSet>
            StreamTypeSet for $root::list::$shape<$($item,)+ $rest>
        {
            const STREAM_TYPES: &'static ClaimedValues = stream_type_set!(@join $rest; $($item)+);
            const CLAIMS_VALID: bool = stream_type_set!(@check $rest; $($item)+);
        }
    };
}
for_list_shapes!(stream_type_set);

/// A unidirectional stream type that the HTTP/3 part takes: RFC 9114's own
/// and QPACK's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Http3StreamType {
    /// A control stream (0x00, [RFC 9114 §6.2.1]).
    ///
    /// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
    Control,
    /// A push stream (0x01, [RFC 9114 §6.2.2]), which a server opens; its
    /// Push ID follows the type.
    ///
    /// [RFC 9114 §6.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.2
    Push,
    /// A stream of QPACK.
    Qpack(QpackStreamType),
}

impl Http3StreamType {
    /// The four types.
    pub const ALL: [Self; 4] = [
        Self::Control,
        Self::Push,
        Self::Qpack(QpackStreamType::Encoder),
        Self::Qpack(QpackStreamType::Decoder),
    ];

    /// The stream type on the wire.
    pub const fn value(self) -> VarInt {
        match self {
            Self::Control => VarInt::from_u32(0x00),
            Self::Push => VarInt::from_u32(0x01),
            Self::Qpack(stream_type) => stream_type.value(),
        }
    }

    /// The stream type `value`, if the HTTP/3 part takes it.
    pub const fn of(value: VarInt) -> Option<Self> {
        match value.get() {
            0x00 => Some(Self::Control),
            0x01 => Some(Self::Push),
            _ => match QpackStreamType::of(value) {
                Some(stream_type) => Some(Self::Qpack(stream_type)),
                None => None,
            },
        }
    }
}

impl ClaimedValue for Http3StreamType {
    fn value(self) -> VarInt {
        Self::value(self)
    }

    fn of(value: VarInt) -> Option<Self> {
        Self::of(value)
    }
}

impl From<Http3StreamType> for VarInt {
    fn from(stream_type: Http3StreamType) -> Self {
        stream_type.value()
    }
}

impl TryFrom<VarInt> for Http3StreamType {
    type Error = UnclaimedValueError;

    fn try_from(value: VarInt) -> Result<Self, UnclaimedValueError> {
        Self::of(value).ok_or(UnclaimedValueError::new(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nitori_hetero::List;

    struct Claim<const N: u32>;
    impl<const N: u32> StreamTypePart for Claim<N> {
        const STREAM_TYPES: &'static ClaimedValues =
            &ClaimedValues::new(&[VarInt::from_u32(N)..=VarInt::from_u32(N)]);
    }

    #[test]
    fn checks_claims_across_segment_boundaries() {
        type Parts<Last> = List![
            Claim<0>,
            Claim<1>,
            Claim<2>,
            Claim<3>,
            Claim<4>,
            Claim<5>,
            Claim<6>,
            Last
        ];
        const {
            assert!(Parts::<Claim<7>>::CLAIMS_VALID);
            assert!(!Parts::<Claim<0>>::CLAIMS_VALID);
            assert!(!Parts::<Claim<0x21>>::CLAIMS_VALID);
        }
        for value in 0..8 {
            assert!(Parts::<Claim<7>>::STREAM_TYPES.contains(VarInt::from_u32(value)));
        }
    }
}
