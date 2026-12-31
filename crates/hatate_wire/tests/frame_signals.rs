#![feature(impl_trait_in_assoc_type)]
//! Stream signals share frame type numbers but have no Length.
mod common;

use common::run;
use core::{
    pin::pin,
    task::{Context, Waker},
};
use hatate_wire::{
    Part as Http, Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        Http3FrameType,
        codec::{ReadFrameError, ReadFrameHeadError, UnexpectedFrameTypeError},
        set::{FramePart, FramePartOn, FrameSet},
    },
    registry::ClaimedValues,
    stream::{
        NextFrameError,
        kind::{ControlStreamKind, PushStreamKind, RequestStreamKind, StreamKind},
    },
    test_support::{BorrowedFrames, PacedSlice},
};
use nitori_hetero::{List, sum::Sum0};
use sakuya_var_int::{VarInt, VarIntField};

const fn number(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

struct Signal<const N: u32>;
impl<const N: u32> FramePart for Signal<N> {
    const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
    const STREAM_SIGNALS: &'static ClaimedValues = &ClaimedValues::new(&[number(N)..=number(N)]);
}
impl<K: StreamKind, const N: u32> FramePartOn<K> for Signal<N> {
    type FrameType = Sum0;
}

// An ordinary frame on another stream kind and two disjoint groups of signals.
struct Mixed<const FRAME: u32>;
impl<const FRAME: u32> FramePart for Mixed<FRAME> {
    const FRAME_TYPES: &'static ClaimedValues =
        &ClaimedValues::new(&[number(FRAME)..=number(FRAME)]);
    const STREAM_SIGNALS: &'static ClaimedValues = &ClaimedValues::new(&[
        number(0x42)..=number(0x44),
        number(0x46)..=number(0x45), // empty
        VarInt::MAX..=VarInt::MAX,
    ]);
}
impl<const FRAME: u32> FramePartOn<RequestStreamKind> for Mixed<FRAME> {
    type FrameType = Sum0;
}

type Parts = List![Http, Signal<0x48>, Mixed<0x4a>];
type Request<L> = BorrowedFrames<L, RequestStreamKind>;

#[test]
fn signals_conflict_with_frames_and_other_signals_in_either_order() {
    const {
        assert!(!<List![Mixed<0x43>] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![Http, Signal<4>] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![Signal<4>, Http] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![Mixed<0x4a>, Signal<0x44>] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![Signal<0x44>, Mixed<0x4a>] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![Signal<2>] as FrameSet>::CLAIMS_VALID); // HTTP/2 PRIORITY
        assert!(!<List![Signal<0x21>] as FrameSet>::CLAIMS_VALID); // reserved
    }
}

#[test]
fn only_signals_are_rejected_before_length() {
    type Reversed = List![Mixed<0x4a>, Signal<0x48>, Http];
    const {
        assert!(Parts::CLAIMS_VALID);
        assert!(Reversed::CLAIMS_VALID);
    }
    for value in (0x41..=0x4b).map(number).chain([VarInt::MAX, number(4)]) {
        let signal = matches!(value.get(), 0x42..=0x44 | 0x48) || value == VarInt::MAX;
        let claimed = signal || value == number(0x4a) || value == number(4);
        assert!(!Http::STREAM_SIGNALS.contains(value));
        assert_eq!(Parts::STREAM_SIGNALS.contains(value), signal);
        assert_eq!(Reversed::STREAM_SIGNALS.contains(value), signal);
        assert_eq!(Parts::FRAME_TYPES.contains(value), claimed);
        assert_eq!(Reversed::FRAME_TYPES.contains(value), claimed);

        let bytes = VarIntField::shortest(value).to_encoding();
        let mut io = PacedSlice::new(bytes.as_bytes());
        let (Err(error), _) = run(Request::<Parts>::read(&mut io, Role::Server)) else {
            panic!("unexpected success for bare type {value:?}")
        };
        if signal {
            assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
            assert!(matches!(
                error,
                ReadFrameHeadError::Unexpected {
                    source: UnexpectedFrameTypeError::NotAllowedOnStream { frame_type }
                } if frame_type == value
            ));
        } else {
            // Even SETTINGS on a request stream must first have a Length.
            assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
            assert!(matches!(
                error,
                ReadFrameHeadError::Frame {
                    source: ReadFrameError::Length { .. }
                }
            ));
        }
    }
}

#[test]
fn a_signal_after_headers_leaves_the_following_bytes_unread() {
    // HEADERS, a four-byte encoding of 0x48, then bytes that would
    // otherwise be a length, a payload and an empty DATA frame.
    let wire = [1, 0, 0x80, 0, 0, 0x48, 1, b'x', 0, 0];
    let mut io = PacedSlice::new(&wire);
    let mut frames = run(Request::<Parts>::read(&mut io, Role::Server))
        .0
        .unwrap()
        .unwrap();
    let (Err(error), _) = run(frames.next_known_frame()) else {
        panic!("a stream signal cannot be skipped as an unknown frame")
    };
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    assert!(matches!(
        run(frames.next_frame()).0,
        Err(NextFrameError::Rejected)
    ));
    assert_eq!(frames.into_io().rest(), &wire[6..]);

    let mut io = PacedSlice::new(&wire);
    let mut frames = run(Request::<List![Http]>::read(&mut io, Role::Server))
        .0
        .unwrap()
        .unwrap();
    let data = run(frames.next_known_frame()).0.unwrap().unwrap();
    assert_eq!(data.frame_type().value(), Http3FrameType::Data.value());
    assert!(frames.into_io().rest().is_empty());
}

#[test]
fn a_signal_on_any_frame_stream_ends_at_the_type() {
    fn on<K: StreamKind>()
    where
        Http: FramePartOn<K>,
    {
        let wire = [0x40, 0x48, 0xaa];
        let mut io = PacedSlice::dribbling(&wire, 1).failing_at(2);
        type WithSignal = List![Signal<0x48>, Http];
        let (Err(error), _) = run(BorrowedFrames::<WithSignal, K>::read(&mut io, Role::Client))
        else {
            panic!("a signal cannot start a frame")
        };
        assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
        assert_eq!(io.rest(), &[0xaa]);
    }
    on::<RequestStreamKind>();
    on::<ControlStreamKind>();
    on::<PushStreamKind>();
}

#[test]
fn cancelling_before_a_signal_can_resume_but_cancelling_inside_it_cannot() {
    type WithSignal = List![Http, Signal<0x48>];
    // HEADERS followed by a signal in four bytes. Each byte waits once.
    let wire = [1, 0, 0x80, 0, 0, 0x48, 0xaa];
    for consumed in 0..4 {
        let mut io = PacedSlice::dribbling(&wire, 1);
        let mut frames = run(Request::<WithSignal>::read(&mut io, Role::Server))
            .0
            .unwrap()
            .unwrap();
        {
            let mut next = pin!(frames.next_frame());
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..=consumed {
                assert!(next.as_mut().poll(&mut cx).is_pending());
            }
        }
        let (Err(error), _) = run(frames.next_frame()) else {
            panic!("unexpected frame after cancelling at byte {consumed}")
        };
        if consumed == 0 {
            assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
            assert_eq!(frames.into_io().rest(), &[0xaa]);
        } else {
            assert!(matches!(error, NextFrameError::Refused { .. }));
            assert_eq!(frames.into_io().rest(), &wire[2 + consumed..]);
        }
    }
}

#[test]
fn a_later_segment_keeps_its_frame_classification_and_checks_the_first_segment() {
    use hatate_wire::frame::{FrameType, RequestFrameType};
    use nitori_hetero::sum::{Sum1, Sum7};

    // Seven signals and then HTTP/3. The last alternative of the
    // trailing segment owns HEADERS and enforces who can receive PUSH_PROMISE.
    type Group<First> = List![
        First,
        Signal<0x43>,
        Signal<0x44>,
        Signal<0x45>,
        Signal<0x46>,
        Signal<0x47>,
        Signal<0x48>,
        Http
    ];
    type Combined = Group<Signal<0x42>>;
    const {
        assert!(Combined::CLAIMS_VALID);
        assert!(!Group::<Signal<0x01>>::CLAIMS_VALID);
        assert!(!Group::<Signal<0x48>>::CLAIMS_VALID);
        assert!(Combined::STREAM_SIGNALS.contains(number(0x48)));
        assert!(!Combined::STREAM_SIGNALS.contains(number(1)));
        assert!(Combined::FRAME_TYPES.contains(number(1)));
    }
    let mut input = PacedSlice::new(&[1, 0, 5, 0]);
    let mut frames = run(Request::<Combined>::read(&mut input, Role::Server))
        .0
        .unwrap()
        .unwrap();
    assert_eq!(
        frames.frame_ref().frame_type(),
        FrameType::Known(Sum1::Next(Sum7::V6(RequestFrameType::Headers)))
    );
    let (Err(error), _) = run(frames.next_frame()) else {
        panic!("a server cannot receive PUSH_PROMISE")
    };
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}
