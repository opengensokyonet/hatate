//! What the parts of a list make of the first value of a stream: how the
//! verdicts of the parts combine, and what the parts of HTTP/3 judge in each
//! class of stream, with the reasons they give for rejecting it.
use hatate_wire::{
    Part,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::codec::UnexpectedFrameTypeError,
    stream::{
        class::{
            ClientInitiatedBidirectional, ClientInitiatedUnidirectional,
            ServerInitiatedBidirectional, ServerInitiatedUnidirectional, StreamClass,
        },
        http3::{ClientPushStreamError, ServerBidirectionalStreamError},
        part::{StreamPart, StreamSet, StreamVerdict},
    },
};
use nitori_call::ReceiverAccess;
use nitori_hetero::{
    List,
    sum::{Sum0, Sum1, Sum2, Sum3},
};
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField};

type Plain = List![Part];

/// Why a part of these tests rejects a stream: with this code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reason(ErrorCode);

impl core::fmt::Display for Reason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "rejected with {:?}", self.0)
    }
}

impl core::error::Error for Reason {}

impl ErrorCodeOf<ErrorCode> for Reason {
    fn error_code(&self) -> Option<ErrorCode> {
        Some(self.0)
    }
}

/// A part that gives one fixed verdict on one value, in any class.
struct Says<const VALUE: u32, const VERDICT: u8>;

const FIRST: Reason = Reason(ErrorCode::new(VarInt::from_u32(0x2001)));
const WEAK: Reason = Reason(ErrorCode::new(VarInt::from_u32(0x2002)));

impl<const VALUE: u32, const VERDICT: u8, C: StreamClass, L> StreamPart<C, L>
    for Says<VALUE, VERDICT>
{
    type Claimed = ();
    type Rejection = Reason;
    type Stream<I, M> = ();
    type ReadError<E> = Sum0;

    fn map_stream_io<I, U, M>((): (), _map: impl FnOnce(I) -> U) {}

    fn judge(value: VarInt, _skipped: bool) -> StreamVerdict<(), Reason> {
        if value.get() != u64::from(VALUE) {
            return StreamVerdict::NotClaimed;
        }
        match VERDICT {
            0 => StreamVerdict::Claimed(()),
            1 => StreamVerdict::Error(FIRST),
            _ => StreamVerdict::ErrorUnlessClaimed(WEAK),
        }
    }

    type Reading<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone> =
        core::future::Ready<Result<(), Sum0>>;

    fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
        (): (),
        _field: Value<VarIntField<VarInt>, M>,
        _io: I,
    ) -> Self::Reading<I, M> {
        core::future::ready(Ok(()))
    }
}

type Claimed<const VALUE: u32> = Says<VALUE, 0>;
type Errors<const VALUE: u32> = Says<VALUE, 1>;
type Weak<const VALUE: u32> = Says<VALUE, 2>;

fn judge<C: StreamClass, L: StreamSet<C, L>>(value: u32) -> StreamVerdict<L::Claimed, L::Rejection>
where
    L::Claimed: core::fmt::Debug,
    L::Rejection: core::fmt::Debug,
{
    L::judge(VarInt::from_u32(value), false)
}

#[test]
fn the_verdicts_of_the_parts_of_a_list_combine_by_the_rules_of_the_set() {
    use StreamVerdict::{Claimed as Yes, Error, ErrorUnlessClaimed, NotClaimed};
    // A rejection is the injection of the rejecting part, as a claim is.
    type Uni = ClientInitiatedUnidirectional;
    // The list's own verdict on a value no part has an opinion on.
    assert_eq!(judge::<Uni, List![]>(7), NotClaimed);
    assert_eq!(
        judge::<Uni, List![Claimed<1>, Errors<2>, Weak<3>]>(9),
        NotClaimed
    );

    // One part's verdict is the list's, wherever it is in the list, and
    // a claim is given as the injection of the claiming part.
    type A = List![Claimed<1>, Errors<2>, Weak<3>];
    assert_eq!(judge::<Uni, A>(1), Yes(Sum3::V0(())));
    assert_eq!(judge::<Uni, A>(2), Error(Sum3::V1(FIRST)));
    assert_eq!(judge::<Uni, A>(3), ErrorUnlessClaimed(Sum3::V2(WEAK)));
    type B = List![Weak<3>, Errors<2>, Claimed<1>];
    assert_eq!(judge::<Uni, B>(1), Yes(Sum3::V2(())));
    assert_eq!(judge::<Uni, B>(2), Error(Sum3::V1(FIRST)));
    assert_eq!(judge::<Uni, B>(3), ErrorUnlessClaimed(Sum3::V0(WEAK)));

    // A weak error gives way to a claim by another part, in either order,
    // and an error is stronger than a weak error.
    type C1 = List![Weak<5>, Claimed<5>];
    type C2 = List![Claimed<5>, Weak<5>];
    assert_eq!(judge::<Uni, C1>(5), Yes(Sum2::V1(())));
    assert_eq!(judge::<Uni, C2>(5), Yes(Sum2::V0(())));
    type D1 = List![Weak<6>, Errors<6>];
    type D2 = List![Errors<6>, Weak<6>];
    assert_eq!(judge::<Uni, D1>(6), Error(Sum2::V1(FIRST)));
    assert_eq!(judge::<Uni, D2>(6), Error(Sum2::V0(FIRST)));
    // Two weak errors are still one weak error: the first part's.
    assert_eq!(
        judge::<Uni, List![Weak<6>, Weak<6>]>(6),
        ErrorUnlessClaimed(Sum2::V0(WEAK))
    );

    // The same in the other three classes.
    assert_eq!(
        judge::<ServerInitiatedUnidirectional, C2>(5),
        Yes(Sum2::V0(()))
    );
    assert_eq!(
        judge::<ClientInitiatedBidirectional, D1>(6),
        Error(Sum2::V1(FIRST))
    );
    assert_eq!(
        judge::<ServerInitiatedBidirectional, List![Weak<6>]>(6),
        ErrorUnlessClaimed(Sum1::V0(WEAK))
    );
}

#[test]
fn the_parts_of_http3_judge_each_class_by_its_own_rules() {
    use StreamVerdict::{Claimed as Yes, Error, ErrorUnlessClaimed, NotClaimed};
    type L = Plain;
    // Unidirectional, a client opens: everything but push, which is a
    // client's push stream.
    for value in [0, 2, 3] {
        assert!(matches!(
            judge::<ClientInitiatedUnidirectional, L>(value),
            Yes(_)
        ));
    }
    let verdict = judge::<ClientInitiatedUnidirectional, L>(1);
    assert_eq!(verdict, Error(Sum1::V0(ClientPushStreamError)));
    let Error(Sum1::V0(rejection)) = verdict else {
        unreachable!()
    };
    assert_eq!(
        rejection.error_code(),
        Some(ErrorCode::H3_STREAM_CREATION_ERROR)
    );
    // A server opens: all four.
    for value in 0..4 {
        assert!(matches!(
            judge::<ServerInitiatedUnidirectional, L>(value),
            Yes(_)
        ));
    }
    for value in [4, 0x21, 0x40, 0x3fff] {
        assert_eq!(judge::<ClientInitiatedUnidirectional, L>(value), NotClaimed);
        assert_eq!(judge::<ServerInitiatedUnidirectional, L>(value), NotClaimed);
    }
    // A client opens a bidirectional stream: a frame type of the request
    // stream is a request stream, and no more.
    for value in [0, 1] {
        assert!(matches!(
            judge::<ClientInitiatedBidirectional, L>(value),
            Yes(_)
        ));
    }
    // The types of HTTP/2, PUSH_PROMISE, which a server does not receive,
    // and the frames of HTTP/3 for other streams are errors, each of the
    // rule it breaks.
    for value in [2, 3, 4, 5, 6, 7, 8, 9, 0x0d] {
        let Error(Sum1::V0(rejection)) = judge::<ClientInitiatedBidirectional, L>(value) else {
            panic!("{value} is not an error");
        };
        assert_eq!(
            rejection.error_code(),
            Some(ErrorCode::H3_FRAME_UNEXPECTED),
            "{value}"
        );
        match value {
            2 | 6 | 8 | 9 => assert!(
                matches!(rejection, UnexpectedFrameTypeError::Http2Type { .. }),
                "{value}"
            ),
            5 => assert!(
                matches!(
                    rejection,
                    UnexpectedFrameTypeError::NotReceivableByRole { .. }
                ),
                "{value}"
            ),
            _ => assert!(
                matches!(
                    rejection,
                    UnexpectedFrameTypeError::NotAllowedOnStream { .. }
                ),
                "{value}"
            ),
        }
    }
    for value in [0x0a, 0x0b, 0x0c, 0x0e, 0x20, 0x33] {
        assert_eq!(judge::<ClientInitiatedBidirectional, L>(value), NotClaimed);
    }
    // A server opens one: HTTP/3 leaves it to an extension.
    for value in [0, 1, 0x33, 0x41] {
        assert_eq!(
            judge::<ServerInitiatedBidirectional, L>(value),
            ErrorUnlessClaimed(Sum1::V0(ServerBidirectionalStreamError))
        );
    }
    assert_eq!(
        ServerBidirectionalStreamError.error_code(),
        Some(ErrorCode::H3_STREAM_CREATION_ERROR)
    );
}

#[test]
fn crossing_a_segment_preserves_the_first_strongest_verdict_and_its_error() {
    use hatate_wire::parts::PartsError;
    use nitori_hetero::sum::Sum7;
    type Parts<Last> = List![
        Weak<9>,
        Claimed<1>,
        Claimed<2>,
        Claimed<3>,
        Claimed<4>,
        Claimed<5>,
        Claimed<6>,
        Last
    ];
    type Class = ClientInitiatedBidirectional;
    let verdict = judge::<Class, Parts<Claimed<9>>>(9);
    assert_eq!(verdict, StreamVerdict::Claimed(Sum1::Next(Sum7::V6(()))));
    let StreamVerdict::Error(error) = judge::<Class, Parts<Errors<9>>>(9) else {
        panic!("the last part vetoes the fallback")
    };
    assert_eq!(error, Sum1::Next(Sum7::V6(FIRST)));
    let error = PartsError::new(error);
    assert_eq!(error.error_code(), Some(FIRST.0));
    assert_eq!(error.to_string(), FIRST.to_string());
    assert_eq!(
        judge::<Class, Parts<Weak<9>>>(9),
        StreamVerdict::ErrorUnlessClaimed(Sum1::V0(WEAK))
    );
}

#[test]
fn the_original_stream_type_width_goes_to_a_later_segment() {
    use hatate_wire::stream::{TypedStream, UnidirectionalStream};
    use nitori_hetero::{Sum, sum::Sum7};
    use sakuya_var_int::VarIntWidth;

    struct Stream(VarInt);
    impl TypedStream for Stream {
        fn stream_type(&self) -> VarInt {
            self.0
        }
    }
    type Streams = Sum![
        Stream, Stream, Stream, Stream, Stream, Stream, Stream, Stream
    ];
    let choice: Streams = Sum1::Next(Sum7::V6(Stream(VarInt::from_u32(9))));
    let stream = UnidirectionalStream::new(choice, VarIntWidth::Four).unwrap();
    let original = stream.type_field();
    let Sum1::Next(Sum7::V6(last)) = stream.transpose() else {
        panic!("the selected part changed")
    };
    assert_eq!(last.type_field(), original);
    assert_eq!(last.width(), VarIntWidth::Four);
}
