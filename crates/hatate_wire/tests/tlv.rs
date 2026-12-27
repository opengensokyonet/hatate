//! Ordinary frame decoding and its boundary with the generic TLV codec.

use core::{
    error::Error,
    marker::PhantomPinned,
    pin::pin,
    task::{Context, Poll, Waker},
};
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        DataFrameType, Frame, FrameHeader, HeadersFrameType, NewFrameError,
        codec::{DecodeFrameError, DecodeTlvError, DecodeWholeFrameError, ReadHeaderError},
        payload::FramePayload,
    },
    test_support::PacedSlice,
};
use nitori_call::DirectAccess;
use nitori_codec::{payload::PayloadAccess, prelude::*, staged::MapOk};
use nitori_io::{Combine, KnownLen, Value};
use sakuya_var_int::{TypeFieldError, VarInt, VarIntField, VarIntWidth};

fn run_ready<F: Future>(future: F) -> F::Output {
    let Poll::Ready(result) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("an in-memory frame did not complete")
    };
    result
}

type Source = DirectAccess<&'static [u8]>;
type Access<'v, 't, 'a, 'x> = PayloadAccess<'v, 't, 'a, &'x mut Source, VarInt>;

#[derive(Debug, PartialEq, Eq)]
struct Byte([u8; 1]);

// This decoder deliberately accepts only the access lent by Tlv itself.
impl<'i, 'v, 't, 'a, 'x> DecodeOn<&'i mut Access<'v, 't, 'a, 'x>> for Byte {
    type Error = <[u8; 1] as DecodeOn<&'i mut Access<'v, 't, 'a, 'x>>>::Error;
    type DecodingOn = MapOk<
        <[u8; 1] as DecodeOn<&'i mut Access<'v, 't, 'a, 'x>>>::DecodingOn,
        fn([u8; 1]) -> Self,
    >;

    fn decode_on(io: &'i mut Access<'v, 't, 'a, 'x>) -> Self::DecodingOn {
        MapOk::new(<[u8; 1]>::decode_on(io), Self)
    }
}

#[test]
fn new_frames_shorten_even_a_length_already_supplied_as_a_field() {
    struct Empty;

    impl KnownLen for Empty {
        type Length = VarIntField<VarInt>;

        fn known_len(&self) -> Self::Length {
            VarIntField::new(VarInt::ZERO, VarIntWidth::Two).unwrap()
        }
    }

    let frame = Frame::new(DataFrameType, Empty).unwrap();
    assert_eq!(frame.length().get(), VarInt::ZERO);
    assert_eq!(frame.length().width(), VarIntWidth::One);

    let frame = run_ready(Frame::new_async(DataFrameType, DirectAccess(Empty))).unwrap();
    assert_eq!(frame.length().get(), VarInt::ZERO);
    assert_eq!(frame.length().width(), VarIntWidth::One);
}

#[test]
fn whole_frame_lends_the_original_access() {
    let mut input: Source = DirectAccess(&[0, 1, 42, 1, 0]);
    let frame = run_ready(Frame::<DataFrameType, Byte>::decode_on(&mut input)).unwrap();
    assert_eq!(frame.into_payload(), Byte([42]));
    assert_eq!(input.0, [1, 0]);
}

#[derive(Default)]
struct Positions(Vec<usize>, PhantomPinned);

impl Combine for Positions {
    fn combine(mut self, next: Self) -> Self {
        self.0.extend(next.0);
        self
    }
}

#[derive(Clone, Copy)]
struct Changed;

impl From<VarInt> for Changed {
    fn from(_: VarInt) -> Self {
        Self
    }
}
impl From<Changed> for VarInt {
    fn from(_: Changed) -> Self {
        Self::ZERO
    }
}

fn rejection<V, E: Error>(result: Result<V, E>) -> E {
    match result {
        Ok(_) => panic!("expected rejection"),
        Err(error) => error,
    }
}

#[test]
fn rejection_keeps_the_complete_header_without_debug_or_unpin_metadata() {
    type Head = FrameHeader<Changed, Positions>;
    type Staged = Frame<Changed, FramePayload<PacedSlice<'static, Positions>>, Positions>;
    type Whole = Frame<Changed, Value<[u8; 1], Positions>, Positions>;
    let input = || {
        PacedSlice::new(&[0x40, 7, 0x40, 1, 42])
            .with_metadata(|i| Positions(vec![i], PhantomPinned))
    };
    let mut io = input();
    let error = rejection(io.sync_decode_unpin::<Head>());
    assert_eq!(io.rest(), [42]);
    assert!(
        error
            .source()
            .unwrap()
            .source()
            .unwrap()
            .is::<TypeFieldError<!>>()
    );
    let staged = rejection(run_ready(Staged::decode_from(input())));
    for error in [error, staged] {
        let DecodeFrameError::Header {
            source: ReadHeaderError::InvalidType { source, header },
        } = error
        else {
            panic!("{error:?}")
        };
        assert_eq!(header.r#type.metadata.0, [0, 1]);
        assert_eq!(header.length.metadata.0, [2, 3]);
        assert_eq!(header.r#type.value.width(), VarIntWidth::Two);
        assert_eq!(header.length.value.width(), VarIntWidth::Two);
        assert_eq!(
            source,
            TypeFieldError::Changed {
                value: VarInt::from_u32(7),
                converted: VarInt::ZERO
            }
        );
    }
    let error = rejection(input().sync_decode_unpin::<Whole>());
    assert!(
        error
            .source()
            .unwrap()
            .source()
            .unwrap()
            .source()
            .unwrap()
            .is::<TypeFieldError<!>>()
    );
    assert!(matches!(
        error,
        DecodeWholeFrameError::Tlv {
            source: DecodeTlvError::Header {
                source: ReadHeaderError::InvalidType { .. }
            }
        }
    ));
}

#[test]
fn a_forbidden_type_is_rejected_only_after_length() {
    for ty in [2, 6, 8, 9] {
        let mut input = &[ty, 0x40][..];
        let error = input
            .sync_decode_unpin::<FrameHeader<VarInt>>()
            .unwrap_err();
        assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
        assert!(matches!(error,
                DecodeFrameError::Header { source: ReadHeaderError::Length { source } }
                    if source.completed() == 1));
        let mut input = &[ty, 0x40, 1, 42][..];
        let error = input
            .sync_decode_unpin::<FrameHeader<VarInt>>()
            .unwrap_err();
        assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
        assert!(matches!(error,
                DecodeFrameError::Http2Type { source, header }
                    if source.frame_type().value().get() == u64::from(ty)
                        && header.length.value.width() == VarIntWidth::Two));
        assert_eq!(input, [42]);
    }
}

#[test]
fn retyping_preserves_widths_and_owned_payload_on_failure() {
    let wire = &[0x40, 1, 0x40, 1, 42, 0, 0];
    let raw = run_ready(Frame::<VarInt, FramePayload<_>>::decode_from(
        PacedSlice::new(wire),
    ))
    .unwrap();
    let error = raw.try_into_type::<DataFrameType>().unwrap_err();
    assert!(matches!(error.source, TypeFieldError::Unrecognized { .. }));
    let frame = error.original.try_into_type::<HeadersFrameType>().unwrap();
    let mut header = Vec::new();
    header.sync_encode_unpin(*frame.header()).unwrap();
    assert_eq!(header, wire[..4]);
    let source = run_ready(frame.into_payload().finish()).unwrap();
    assert_eq!(source.rest(), [0, 0]);
}

#[test]
fn total_length_includes_both_fields_even_at_the_wire_limit() {
    struct NotCopy;
    fn known<T: KnownLen<Length = u64>>() {}
    known::<FrameHeader<NotCopy>>();
    known::<Frame<NotCopy, NotCopy>>();

    struct Count(u64);
    impl KnownLen for Count {
        type Length = u64;
        fn known_len(&self) -> u64 {
            self.0
        }
    }
    let max = VarInt::MAX.get();
    let frame = Frame::new(VarInt::MAX, Count(max)).unwrap();
    assert_eq!(frame.known_len(), max + 16);
    let error = rejection(Frame::new(DataFrameType, Count(max + 1)));
    assert!(matches!(error, NewFrameError::TooLong { source } if source.value() == max + 1));
}

#[test]
fn only_eof_before_type_is_a_clean_boundary() {
    for (wire, code) in [
        (&[][..], None),
        (&[0x40], Some(ErrorCode::H3_FRAME_ERROR)),
        (&[0], Some(ErrorCode::H3_FRAME_ERROR)),
        (&[0, 0x40], Some(ErrorCode::H3_FRAME_ERROR)),
    ] {
        let header = rejection(PacedSlice::new(wire).sync_decode_unpin::<FrameHeader<VarInt>>());
        let staged = rejection(run_ready(Frame::<VarInt, FramePayload<_>>::decode_from(
            PacedSlice::new(wire),
        )));
        let whole = rejection(PacedSlice::new(wire).sync_decode_unpin::<Frame<VarInt, VarInt>>());
        assert_eq!(header.error_code(), code);
        assert_eq!(staged.error_code(), code);
        assert_eq!(whole.error_code(), code);
        let DecodeFrameError::Header { source } = header else {
            panic!("partial header")
        };
        match source {
            ReadHeaderError::Type { source } => {
                assert!(wire.is_empty() || wire == [0x40]);
                assert_eq!(source.completed(), wire.len());
            }
            ReadHeaderError::Length { source } => {
                assert_eq!(wire[0], 0);
                assert_eq!(source.completed(), wire.len() - 1);
            }
            ReadHeaderError::InvalidType { .. } => panic!("no complete header"),
        }
    }
}
