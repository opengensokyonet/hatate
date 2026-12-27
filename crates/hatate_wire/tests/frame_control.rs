#![feature(impl_trait_in_assoc_type)]
//! CANCEL_PUSH, GOAWAY and MAX_PUSH_ID (RFC 9114 §7.2.3, §7.2.6, §7.2.7).
mod common;

use common::{field_bytes, frame_bytes, run};

use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        CancelPushFrameType, Frame, FrameTypeMismatchError, FrameWidths, GoawayFrameType, GoawayId,
        Http2FrameType, Http3FrameType, MaxPushIdFrameType, PushId,
        codec::{
            DecodeTlvError, DecodeToEndError, DecodeWholeFrameError, EncodePayloadError,
            EncodeTlvError, ReadHeaderError,
        },
        control::{CancelPushFrame, GoawayFrame, MaxPushIdFrame},
        payload::{FramePayload, PayloadError},
    },
    test_support::PacedSlice,
};
use nitori_call::{ReceiverAccess, call};
use nitori_codec::prelude::*;
use nitori_io::{Read, Value};
use sakuya_var_int::{
    VarInt, VarIntField, VarIntWidth,
    stream::{ReadVarIntError, WriteVarIntError},
};

/// The failures of reading a whole frame of one integer from a source whose
/// failures are `E`.
type Error<E> =
    DecodeWholeFrameError<E, FrameTypeMismatchError, ReadVarIntError<PayloadError<E, VarInt>>>;

macro_rules! frame_reader {
    ($name:ident, $frame:ty) => {
        /// Reads one whole frame of the kind from the source.
        #[call(sync)]
        async fn $name<F: Read<Metadata = ()>, A: ReceiverAccess<Family = F>>(
            io: &mut A,
        ) -> Result<$frame, Error<F::Error>> {
            <$frame>::decode_from(&mut *io).await
        }
    };
}

frame_reader!(read_cancel_push, CancelPushFrame);
frame_reader!(read_goaway, GoawayFrame);
frame_reader!(read_max_push_id, MaxPushIdFrame);

fn field<T: Copy + Into<VarInt> + TryFrom<VarInt>>(value: u64, width: VarIntWidth) -> VarIntField<T>
where
    <T as TryFrom<VarInt>>::Error: core::fmt::Debug,
{
    VarIntField::new(T::try_from(VarInt::new(value).unwrap()).unwrap(), width).unwrap()
}

/// Every width of Type, Length and integer, each frame type.
fn wire(kind: Http3FrameType, widths: FrameWidths, value: u64, width: VarIntWidth) -> Vec<u8> {
    frame_bytes(
        kind.value(),
        widths,
        &field_bytes(field::<VarInt>(value, width)),
    )
}

#[test]
fn goaway_keeps_every_width() {
    for type_width in VarIntWidth::ALL {
        for length_width in VarIntWidth::ALL {
            for width in VarIntWidth::ALL {
                let widths = FrameWidths::new(type_width, length_width);
                let bytes = wire(Http3FrameType::Goaway, widths, 4, width);
                let mut frame = PacedSlice::new(&bytes).sync_read_goaway_unpin().unwrap();
                assert_eq!(frame.widths(), widths);
                let id = frame.payload().value;
                assert_eq!(id.get().get().get(), 4);
                assert_eq!(id.width(), width);
                let mut written = Vec::new();
                written.sync_encode_unpin(frame).unwrap();
                assert_eq!(written, bytes);
            }
        }
    }
}

#[test]
fn cancel_push_and_max_push_id_keep_their_widths() {
    let widths = FrameWidths::new(VarIntWidth::Two, VarIntWidth::Four);
    let bytes = wire(Http3FrameType::CancelPush, widths, 9, VarIntWidth::Eight);
    let mut frame = PacedSlice::new(&bytes)
        .sync_read_cancel_push_unpin()
        .unwrap();
    assert_eq!(frame.widths(), widths);
    let id = frame.payload().value;
    assert_eq!(id.get(), PushId::new(VarInt::from_u32(9)));
    assert_eq!(id.width(), VarIntWidth::Eight);
    let mut written = Vec::new();
    written.sync_encode_unpin(frame).unwrap();
    assert_eq!(written, bytes);

    let bytes = wire(
        Http3FrameType::MaxPushId,
        widths,
        1 << 40,
        VarIntWidth::Eight,
    );
    let mut frame = PacedSlice::new(&bytes)
        .sync_read_max_push_id_unpin()
        .unwrap();
    assert_eq!(frame.widths(), widths);
    assert_eq!(frame.payload().value.get().get().get(), 1 << 40);
    let mut written = Vec::new();
    written.sync_encode_unpin(frame).unwrap();
    assert_eq!(written, bytes);
}

fn payload_of<T>(value: T) -> Value<VarIntField<T>, ()>
where
    T: Copy + Into<VarInt> + TryFrom<VarInt>,
{
    Value {
        value: VarIntField::shortest(value),
        metadata: (),
    }
}

#[derive(Debug)]
struct CancelledError;

impl ErrorCodeOf<ErrorCode> for CancelledError {
    fn error_code(&self) -> Option<ErrorCode> {
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    }
}

/// Accept the frame header and part of the ID, then fail the write.
struct CancelAfter(usize);

nitori_call::family_receiver!(impl [] for CancelAfter);

impl nitori_io::Write<()> for CancelAfter {
    type Error = CancelledError;
    type Report = ();

    fn poll_write<'v, B: bytes::Buf + ?Sized>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        _: &mut core::task::Context<'_>,
        input: &mut B,
        _: &(),
    ) -> core::task::Poll<nitori_io::WriteResult<Self, ()>>
    where
        Self: 'v,
    {
        use core::task::Poll;
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        let room = &mut host.get_pin_mut().get_mut().0;
        let Some(count) = core::num::NonZeroUsize::new((*room).min(input.remaining())) else {
            return Poll::Ready(Err(CancelledError));
        };
        *room -= count.get();
        input.advance(count.get());
        Poll::Ready(Ok(Some(nitori_io::WriteSegment { count, report: () })))
    }
}

#[test]
fn goaway_encoding_forwards_only_the_receivers_code() {
    let frame = || {
        Frame::new(
            GoawayFrameType,
            payload_of(GoawayId::new(VarInt::from_u32(300))),
        )
        .unwrap()
    };
    let error = CancelAfter(3).sync_encode_unpin(frame()).unwrap_err();
    assert_eq!(error.error_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    assert!(matches!(error, EncodeTlvError::Payload {
        source: EncodePayloadError::Value {
            source: WriteVarIntError::Receiver { source: CancelledError, completed },
        },
    } if completed.get() == 1));

    let mut bytes = [0; 3];
    let error = bytes.as_mut_slice().sync_encode_unpin(frame()).unwrap_err();
    assert_eq!(error.error_code(), None);
    assert!(matches!(error, EncodeTlvError::Payload {
        source: EncodePayloadError::Value {
            source: WriteVarIntError::WriteZero { source },
        },
    } if source.completed == 1));
    assert_eq!(bytes, [0x07, 0x02, 0x41]);
}

#[test]
fn new_writes_the_shortest_widths() {
    let mut out = Vec::new();
    let frame = Frame::new(
        GoawayFrameType,
        payload_of(GoawayId::new(VarInt::from_u32(300))),
    )
    .unwrap();
    assert_eq!(frame.widths(), FrameWidths::SHORTEST);
    out.sync_encode_unpin(frame).unwrap();
    assert_eq!(out, [0x07, 0x02, 0x41, 0x2c]);

    let mut out = Vec::new();
    let frame = Frame::new(
        CancelPushFrameType,
        payload_of(PushId::new(VarInt::from_u32(5))),
    )
    .unwrap();
    out.sync_encode_unpin(frame).unwrap();
    assert_eq!(out, [0x03, 0x01, 0x05]);

    let mut out = Vec::new();
    let frame = Frame::new(
        MaxPushIdFrameType,
        payload_of(PushId::new(VarInt::from_u32(1 << 20))),
    )
    .unwrap();
    out.sync_encode_unpin(frame).unwrap();
    assert_eq!(out, [0x0d, 0x04, 0x80, 0x10, 0x00, 0x00]);
}

#[test]
fn a_payload_shorter_than_its_integer_is_a_frame_error() {
    // Length 0; Length 1 with a two-byte integer.
    for bytes in [
        &[0x07, 0x00][..],
        &[0x07, 0x01, 0x40],
        &[0x07, 0x03, 0x80, 0, 0],
    ] {
        let error = PacedSlice::new(bytes).sync_read_goaway_unpin().unwrap_err();
        assert!(
            matches!(
                &error,
                DecodeWholeFrameError::Tlv {source:DecodeTlvError::Payload {source:DecodeToEndError::Value { source }}} if source.is_incomplete()
            ),
            "{error:?}"
        );
        assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
    }
    let error = PacedSlice::new(&[0x03, 0x00])
        .sync_read_cancel_push_unpin()
        .unwrap_err();
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
    let error = PacedSlice::new(&[0x0d, 0x00])
        .sync_read_max_push_id_unpin()
        .unwrap_err();
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
}

#[test]
fn bytes_after_the_integer_are_a_frame_error() {
    // The integer ends before the Length does: one and three bytes follow.
    let error = PacedSlice::new(&[0x07, 0x02, 0x04, 0xff, 0xee])
        .sync_read_goaway_unpin()
        .unwrap_err();
    assert!(
        matches!(
            &error,
            DecodeWholeFrameError::Tlv {source:DecodeTlvError::Payload {source:DecodeToEndError::Unread { left }}}
                if left.get().get() == 1
        ),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
    let error = PacedSlice::new(&[0x0d, 0x04, 0x04, 1, 2, 3])
        .sync_read_max_push_id_unpin()
        .unwrap_err();
    assert!(
        matches!(
            &error,
            DecodeWholeFrameError::Tlv {source:DecodeTlvError::Payload {source:DecodeToEndError::Unread { left }}}
                if left.get().get() == 3
        ),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
    // A payload that is exactly the integer is fine, in any width.
    let mut frame = PacedSlice::new(&[0x03, 0x02, 0x40, 0x04])
        .sync_read_cancel_push_unpin()
        .unwrap();
    assert_eq!(frame.payload().value.width(), VarIntWidth::Two);
    let error = PacedSlice::new(&[0x03, 0x03, 0x05, 0x40, 0x04])
        .sync_read_cancel_push_unpin()
        .unwrap_err();
    assert!(
        matches!(
            error,
            DecodeWholeFrameError::Tlv {
                source: DecodeTlvError::Payload {
                    source: DecodeToEndError::Unread { .. }
                }
            }
        ),
        "{error:?}"
    );
}

#[test]
fn a_frame_of_another_type_is_not_the_frame() {
    // MAX_PUSH_ID where GOAWAY is read: the type is not the field's.
    let error = PacedSlice::new(&[0x0d, 0x01, 0x08])
        .sync_read_goaway_unpin()
        .unwrap_err();
    let DecodeWholeFrameError::Tlv {
        source:
            DecodeTlvError::Header {
                source:
                    ReadHeaderError::InvalidType {
                        source: sakuya_var_int::TypeFieldError::Unrecognized { source, .. },
                        ..
                    },
            },
    } = &error
    else {
        panic!("{error:?}");
    };
    assert_eq!(source.expected(), Http3FrameType::Goaway);
    assert_eq!(source.frame_type(), Http3FrameType::MaxPushId.value());
    assert_eq!(error.error_code(), None);
}

#[test]
fn a_type_of_http2_is_rejected() {
    let error = PacedSlice::new(&[0x02, 0x01, 0x04])
        .sync_read_goaway_unpin()
        .unwrap_err();
    let DecodeWholeFrameError::Http2Type { source, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(source.frame_type(), Http2FrameType::Priority);
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn a_stream_that_ends_inside_the_payload_is_a_frame_error() {
    let error = PacedSlice::new(&[0x07, 0x02, 0x40])
        .sync_read_goaway_unpin()
        .unwrap_err();
    assert!(
        matches!(
            &error,
            DecodeWholeFrameError::Tlv {source:DecodeTlvError::Payload {source:DecodeToEndError::Value { source }}} if matches!(source.host_error(), Some(PayloadError::Truncated { .. }))
        ),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
}

#[test]
fn the_next_frame_is_left_unread() {
    let mut input = PacedSlice::new(&[0x07, 0x01, 0x04, 0x0d, 0x01, 0x08]);
    assert_eq!(
        input
            .sync_read_goaway_unpin()
            .unwrap()
            .into_payload()
            .value
            .get()
            .get()
            .get(),
        4
    );
    assert_eq!(input.rest(), [0x0d, 0x01, 0x08]);
    assert_eq!(
        input
            .sync_read_max_push_id_unpin()
            .unwrap()
            .into_payload()
            .value
            .get()
            .get()
            .get(),
        8
    );
    assert!(input.rest().is_empty());
}

#[test]
fn a_pending_between_every_byte_changes_nothing() {
    let bytes = wire(
        Http3FrameType::Goaway,
        FrameWidths::new(VarIntWidth::Two, VarIntWidth::Two),
        1 << 30,
        VarIntWidth::Eight,
    );
    let mut host = PacedSlice::dribbling(&bytes, 1);
    let (frame, pending) = run(host.read_goaway_unpin());
    let id = frame.unwrap().into_payload().value;
    assert_eq!(id.get().get().get(), 1 << 30);
    assert_eq!(id.width(), VarIntWidth::Eight);
    assert!(pending >= bytes.len(), "{pending}");
    assert!(host.rest().is_empty());
}

/// Reads the integer of a GOAWAY from the payload of its frame, twice.
#[call(sync)]
async fn goaway_twice<F: Read<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
) -> [Result<
    Value<VarIntField<GoawayId>, ()>,
    DecodeToEndError<ReadVarIntError<PayloadError<F::Error, VarInt>>, VarInt>,
>; 2]
where
    <F as Read>::Error: core::fmt::Debug,
{
    let mut frame = Frame::<GoawayFrameType, FramePayload<_>, ()>::decode_from(&mut *io)
        .await
        .unwrap();
    let first = frame
        .payload()
        .decode_to_end::<Value<VarIntField<GoawayId>, ()>, _>()
        .await;
    let second = frame
        .payload()
        .decode_to_end::<Value<VarIntField<GoawayId>, ()>, _>()
        .await;
    [first, second]
}

#[test]
fn the_error_code_follows_the_failure_of_the_payload() {
    // A failing stream has no code of its own, and neither has the read
    // after it.
    let mut host = PacedSlice::new(&[0x07, 0x01]).failing_at(2);
    let (results, _) = run(host.goaway_twice_unpin());
    let [first, second] = results;
    let error = first.unwrap_err();
    assert!(
        matches!(
            &error,
            DecodeToEndError::Value { source }
                if matches!(source.host_error(), Some(PayloadError::Host { .. }))
        ),
        "{error:?}"
    );
    assert_eq!(error.error_code(), None);
    let error = second.unwrap_err();
    assert!(
        matches!(
            &error,
            DecodeToEndError::Value { source }
                if matches!(source.host_error(), Some(PayloadError::Failed))
        ),
        "{error:?}"
    );
    assert_eq!(error.error_code(), None);
    // Bytes after the integer are a frame error, however many are counted.
    let [first, _] = PacedSlice::new(&[0x07, 2, 1, 2]).sync_goaway_twice_unpin();
    let error = first.unwrap_err();
    assert!(matches!(error, DecodeToEndError::Unread {left} if left.get().get() == 1));
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
}

#[test]
fn a_stream_that_ends_inside_the_integer_of_each_frame_is_a_frame_error() {
    for (bytes, name) in [
        (&[0x03, 0x02, 0x40][..], "CANCEL_PUSH"),
        (&[0x07, 0x04, 0x80, 0x00, 0x00][..], "GOAWAY"),
        (&[0x0d, 0x08, 0xc0][..], "MAX_PUSH_ID"),
    ] {
        let error = match name {
            "CANCEL_PUSH" => PacedSlice::new(bytes)
                .sync_read_cancel_push_unpin()
                .unwrap_err()
                .error_code(),
            "GOAWAY" => PacedSlice::new(bytes)
                .sync_read_goaway_unpin()
                .unwrap_err()
                .error_code(),
            _ => PacedSlice::new(bytes)
                .sync_read_max_push_id_unpin()
                .unwrap_err()
                .error_code(),
        };
        assert_eq!(error, Some(ErrorCode::H3_FRAME_ERROR), "{name}");
    }
}
