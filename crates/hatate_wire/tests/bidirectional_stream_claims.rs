#![feature(impl_trait_in_assoc_type)]
//! A part that uses a frame type as a bidirectional stream signal, as
//! WebTransport uses 0x41: HTTP/3's verdict on a client's stream that starts
//! with it gives way to the part's claim, and stands if no part claims it.
use hatate_wire::test_support::{PacedSlice, PacedSliceError};
use hatate_wire::{
    Part,
    error_code::{ErrorCode, ErrorCodeOf as _},
    frame::{
        codec::UnexpectedFrameTypeError,
        set::{FramePart, FramePartOn},
    },
    registry::ClaimedValues,
    stream::{
        ReceivedStream,
        class::{ClientInitiatedBidirectional, ServerInitiatedBidirectional},
        codec::{ReadBidirectionalStreamError, ReceivedBidirectionalStream},
        kind::StreamKind,
        part::{StreamPart, StreamVerdict},
    },
};
use nitori_call::{ReceiverAccess, call};
use nitori_codec::DecodeFrom as _;
use nitori_hetero::{
    List,
    sum::{Sum0, Sum1, Sum2},
};
use nitori_io::{Combine, Read, Skip, Value};
use sakuya_var_int::{VarInt, VarIntField};

const TYPE: u32 = 0x41;
static TYPES: ClaimedValues =
    ClaimedValues::new(&[VarInt::from_u32(TYPE)..=VarInt::from_u32(TYPE)]);

/// Has 0x41 as a frame type, and claims the client's bidirectional streams
/// that start with it.
#[derive(Clone, Copy)]
struct Claiming;

/// Has 0x41 as a frame type, but takes no bidirectional stream.
#[derive(Clone, Copy)]
struct Listing;

#[derive(Debug, PartialEq, Eq)]
struct Taken;

macro_rules! parts {
    ($part:ty, $claims:expr) => {
        impl FramePart for $part {
            const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
            const STREAM_SIGNALS: &'static ClaimedValues = &TYPES;
        }

        impl<K: StreamKind> FramePartOn<K> for $part {
            type FrameType = Sum0;
        }

        impl<L> StreamPart<ClientInitiatedBidirectional, L> for $part {
            type Claimed = ();
            type Rejection = Sum0;
            type Stream<I, M> = Taken;
            type ReadError<E> = Sum0;

            fn map_stream_io<I, U, M>(stream: Taken, _map: impl FnOnce(I) -> U) -> Taken {
                stream
            }

            fn judge(value: VarInt, _skipped: bool) -> StreamVerdict<(), Sum0> {
                if $claims && value.get() == u64::from(TYPE) {
                    StreamVerdict::Claimed(())
                } else {
                    StreamVerdict::NotClaimed
                }
            }

            type Reading<
                I: ReceiverAccess<Family: Read<Metadata = M>>,
                M: Combine + Unpin + Clone,
            > = core::future::Ready<Result<Taken, Sum0>>;

            fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
                _claimed: (),
                _field: Value<VarIntField<VarInt>, M>,
                _io: I,
            ) -> Self::Reading<I, M> {
                core::future::ready(Ok(Taken))
            }
        }

        impl<L> StreamPart<ServerInitiatedBidirectional, L> for $part {
            type Claimed = ();
            type Rejection = Sum0;
            type Stream<I, M> = Taken;
            type ReadError<E> = Sum0;

            fn map_stream_io<I, U, M>(stream: Taken, _map: impl FnOnce(I) -> U) -> Taken {
                stream
            }

            fn judge(_value: VarInt, _skipped: bool) -> StreamVerdict<(), Sum0> {
                StreamVerdict::NotClaimed
            }

            type Reading<
                I: ReceiverAccess<Family: Read<Metadata = M>>,
                M: Combine + Unpin + Clone,
            > = core::future::Ready<Result<Taken, Sum0>>;

            fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
                _claimed: (),
                _field: Value<VarIntField<VarInt>, M>,
                _io: I,
            ) -> Self::Reading<I, M> {
                core::future::ready(Ok(Taken))
            }
        }
    };
}

parts!(Claiming, true);
parts!(Listing, false);

/// Whose stream the first value gave.
#[derive(Debug, PartialEq, Eq)]
enum Whose {
    Http3,
    Claiming,
    Empty,
    Rejected(u64, ErrorCode, Rule),
}

/// Which rule of the frame types rejected the value.
#[derive(Debug, PartialEq, Eq)]
enum Rule {
    Http2Type,
    NotAllowedOnStream,
    NotReceivableByRole,
}

fn rule(error: &UnexpectedFrameTypeError) -> Rule {
    match error {
        UnexpectedFrameTypeError::Http2Type { .. } => Rule::Http2Type,
        UnexpectedFrameTypeError::NotAllowedOnStream { .. } => Rule::NotAllowedOnStream,
        UnexpectedFrameTypeError::NotReceivableByRole { .. } => Rule::NotReceivableByRole,
    }
}

macro_rules! start {
    ($name:ident, $list:ty, |$known:ident| $whose:expr) => {
        #[call(sync)]
        async fn $name<
            F: Read<Error = PacedSliceError, Metadata = ()> + Skip<Count = usize, Metadata = ()>,
            A: ReceiverAccess<Family = F>,
        >(
            io: &mut A,
        ) -> Whose {
            match ReceivedBidirectionalStream::<$list, ClientInitiatedBidirectional, _, ()>::decode_from(
                &mut *io,
            )
            .await
            {
                Ok(ReceivedStream::Known(known)) => {
                    let $known = known.into_stream();
                    $whose
                }
                Ok(ReceivedStream::Unknown(_)) => {
                    unreachable!("client-initiated streams skip unclaimed frames")
                }
                Err(ReadBidirectionalStreamError::EndedBeforeType) => Whose::Empty,
                Err(ReadBidirectionalStreamError::Rejected { value, source }) => {
                    let code: Option<ErrorCode> = source.error_code();
                    let code = code.expect("a rejection has a code");
                    // HTTP/3's part is the first of every list here.
                    let Some(reason) = nitori_hetero::sum::get::<UnexpectedFrameTypeError,_,_>(source.get()) else {
                        panic!("another part rejected")
                    };
                    Whose::Rejected(value.get(), code, rule(reason))
                }
                Err(_) => panic!("another failure"),
            }
        }
    };
}

start!(
    read_with_claiming,
    List![Part, Claiming],
    |known| match known {
        Sum2::V0(_) => Whose::Http3,
        Sum2::V1(Taken) => Whose::Claiming,
        Sum2::Next(none) => match none {},
    }
);
start!(
    read_with_listing,
    List![Part, Listing],
    |known| match known {
        Sum2::V0(_) => Whose::Http3,
        Sum2::V1(Taken) => Whose::Claiming,
        Sum2::Next(none) => match none {},
    }
);
start!(read_alone, List![Part], |known| match known {
    Sum1::V0(_) => Whose::Http3,
    Sum1::Next(none) => match none {},
});

/// The stream starts with the signal 0x41 in two bytes, then two bytes
/// for the part taking the stream.
const WIRE: [u8; 4] = [0x40, 0x41, 0x00, 0xaa];

#[test]
fn a_stream_that_starts_with_a_frame_of_another_part_is_its_stream_if_it_claims_it() {
    let mut input = PacedSlice::new(&WIRE);
    assert_eq!(input.sync_read_with_claiming_unpin(), Whose::Claiming);
    // Only the value was read.
    assert_eq!(input.rest().len(), 2);
    // A frame of another stream of HTTP/3 is no one's: still the error.
    for value in [0x03, 0x04, 0x07, 0x0d] {
        let bytes = [value, 0x00];
        let mut input = PacedSlice::new(&bytes);
        assert_eq!(
            input.sync_read_with_claiming_unpin(),
            Whose::Rejected(
                u64::from(value),
                ErrorCode::H3_FRAME_UNEXPECTED,
                Rule::NotAllowedOnStream
            )
        );
    }
}

#[test]
fn a_frame_type_a_part_has_but_no_part_claims_is_h3_frame_unexpected() {
    let mut input = PacedSlice::new(&WIRE);
    assert_eq!(
        input.sync_read_with_listing_unpin(),
        Whose::Rejected(
            0x41,
            ErrorCode::H3_FRAME_UNEXPECTED,
            Rule::NotAllowedOnStream
        )
    );
    // Only the value was read.
    assert_eq!(input.rest().len(), 2);
}

#[test]
fn the_frames_of_http3_and_of_http2_keep_their_verdicts_beside_a_claiming_part() {
    for value in [0x00, 0x01] {
        let bytes = [value, 0x00];
        let mut input = PacedSlice::new(&bytes);
        assert_eq!(input.sync_read_with_claiming_unpin(), Whose::Http3);
    }
    // HTTP/2's types, and a type nothing has.
    for value in [0x02, 0x06, 0x08, 0x09] {
        let bytes = [value, 0x00];
        let mut input = PacedSlice::new(&bytes);
        assert_eq!(
            input.sync_read_with_claiming_unpin(),
            Whose::Rejected(
                u64::from(value),
                ErrorCode::H3_FRAME_UNEXPECTED,
                Rule::Http2Type
            )
        );
    }
    // An unclaimed frame type is skipped on a client-initiated stream.
    let mut input = PacedSlice::new(&[0x33, 0x00, 0x01, 0x00]);
    assert_eq!(input.sync_read_with_claiming_unpin(), Whose::Http3);
    let mut input = PacedSlice::new(&[0x33, 0x00]);
    assert_eq!(input.sync_read_with_claiming_unpin(), Whose::Empty);
    // Without the part, 0x41 is an unknown frame type: skipped as a frame
    // before HEADERS (RFC 9114 §4.1, §9).
    let mut input = PacedSlice::new(&[0x40, 0x41, 0x01, 0xaa, 0x01, 0x00]);
    assert_eq!(input.sync_read_alone_unpin(), Whose::Http3);
    let mut input = PacedSlice::new(&[0x40, 0x41, 0x01, 0xaa]);
    assert_eq!(input.sync_read_alone_unpin(), Whose::Empty);
}
