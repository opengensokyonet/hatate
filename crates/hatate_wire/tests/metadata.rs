#![feature(impl_trait_in_assoc_type)]
//! The metadata of the bytes a frame, a stream type and a Push ID are read
//! from: a source whose first bytes arrived early (as in 0-RTT) marks the
//! fields made of them, and the payload's own reads report theirs.
use bytes::{Buf, BufMut};
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use hatate_wire::test_support::{BorrowedFrames, PacedSlice, PacedSliceError};
use hatate_wire::{
    Part, Role,
    frame::{
        Frame, GoawayFrameType, Http3FrameType, SettingsFrameType, control::GoawayFrame,
        payload::FramePayload,
    },
    settings::{
        Setting, UnknownSetting,
        codec::{SettingParameter, SettingsPayload},
        set::{Settings, SettingsOf},
    },
    stream::{
        FrameStream, FrameStreamParts, ReceivedStream,
        class::{ClientInitiatedBidirectional, ServerInitiatedUnidirectional},
        codec::{ReceivedBidirectionalStream, ReceivedUnidirectionalStream},
        http3::Http3UnidirectionalStream,
        kind::RequestStreamKind,
    },
};
use nitori_call::{OnReceiver, ReceiverAccess, call, family_receiver};
use nitori_codec::Poisonable;
use nitori_codec::{DecodeOn, prelude::*};
use nitori_hetero::{List, sum::Sum1};
use nitori_io::{
    Combine, Read, ReadSegment, Value, Write, WriteSegment, calls::ReadArrayError, prelude::*,
};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};

type Parts = List![Part];

/// Whether any of the bytes arrived early.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Early(bool);

impl Combine for Early {
    fn combine(self, next: Self) -> Self {
        Self(self.0 || next.0)
    }
}

struct PayloadBytes<const N: usize>(Value<[u8; N], Early>);

impl<'x, A: ReceiverAccess<Family: Read<Metadata = Early>>, const N: usize> DecodeOn<&'x mut A>
    for PayloadBytes<N>
{
    type Error = ReadArrayError<<A::Family as Read>::Error>;

    type DecodingOn = impl Future<Output = Result<Self, Self::Error>>;
    fn decode_on(io: &'x mut A) -> Self::DecodingOn {
        async move { io.read_array::<N>().await.map(Self) }
    }
}

/// Whether the byte at `position` is among the first `EARLY`.
fn early<const EARLY: usize>(position: usize) -> Early {
    Early(position < EARLY)
}

/// A stream that hands out one byte at a time; its first `EARLY` bytes
/// arrived early.
fn arrival<const EARLY: usize>(data: &[u8]) -> PacedSlice<'_, Early> {
    PacedSlice::new(data).with_metadata(early::<EARLY>)
}

fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    nitori_call::__private::run_sync(future)
}

type GoawayError = hatate_wire::frame::codec::DecodeWholeFrameError<
    PacedSliceError,
    hatate_wire::frame::FrameTypeMismatchError,
    sakuya_var_int::stream::ReadVarIntError<
        hatate_wire::frame::payload::PayloadError<PacedSliceError, VarInt>,
    >,
    Early,
>;

#[call(sync)]
async fn read_goaway<A: ReceiverAccess<Family: Read<Metadata = Early, Error = PacedSliceError>>>(
    io: &mut A,
) -> Result<GoawayFrame<Early>, GoawayError> {
    GoawayFrame::<Early>::decode_from(io).await
}

#[test]
fn a_frame_borrows_non_clone_metadata_and_resumes_the_payload() {
    #[derive(Default)]
    struct Positions(Vec<usize>);

    impl Combine for Positions {
        fn combine(mut self, next: Self) -> Self {
            self.0.extend(next.0);
            self
        }
    }

    let wire = [0x40, 0, 0x80, 0, 0, 2, 5, 6];
    let mut io = Poisonable::new(PacedSlice::new(&wire).with_metadata(|i| Positions(vec![i])));
    let state = run(
        FrameStream::<Parts, RequestStreamKind, _, Positions>::read::<OnReceiver, _>(
            &mut io,
            Role::Server,
        ),
    )
    .unwrap()
    .unwrap();
    let mut frames = FrameStream::from_parts(FrameStreamParts { io, state });
    for (position, expected) in [(6, 5), (7, 6)] {
        let mut frame = frames.frame_ref();
        assert_eq!(frame.r#type().width(), VarIntWidth::Two);
        assert_eq!(frame.length().width(), VarIntWidth::Four);
        assert_eq!(frame.type_metadata().0, [0, 1]);
        assert_eq!(frame.length_metadata().0, [2, 3, 4, 5]);
        let next = run(frame
            .payload()
            .decode::<Value<VarInt, Positions>, OnReceiver>())
        .unwrap();
        assert_eq!(next.value.get(), expected);
        assert_eq!(next.metadata.0, [position]);
    }
    assert_eq!(frames.payload_remaining(), 0);
}

#[test]
fn a_frame_stream_keeps_the_metadata_of_each_head() {
    // DATA "ab", HEADERS "c"; the first byte arrived early.
    let wire = [0x00, 0x02, b'a', b'b', 0x01, 0x01, b'c'];
    let mut io = arrival::<1>(&wire);
    let mut stream = run(BorrowedFrames::<Parts, RequestStreamKind>::read(
        &mut io,
        Role::Server,
    ))
    .unwrap()
    .unwrap();
    let mut frame = stream.frame();
    assert_eq!(frame.type_metadata(), &Early(true));
    assert_eq!(frame.length_metadata(), &Early(false));
    let both = run(frame.payload().decode::<PayloadBytes<2>, _>())
        .unwrap()
        .0;
    assert_eq!(both.value, *b"ab");
    assert_eq!(both.metadata, Early(false));
    // The next head arrived after it.
    let frame = run(stream.next_frame()).unwrap().unwrap();
    assert_eq!(frame.type_metadata(), &Early(false));
    assert_eq!(frame.length_metadata(), &Early(false));
}

#[test]
fn the_metadata_of_a_payload_read_is_that_of_its_bytes() {
    // The whole first frame arrived early but its last byte.
    let wire = [0x00, 0x02, b'a', b'b', 0x01, 0x00];
    let mut io = arrival::<3>(&wire);
    let mut stream = run(BorrowedFrames::<Parts, RequestStreamKind>::read(
        &mut io,
        Role::Server,
    ))
    .unwrap()
    .unwrap();
    let mut frame = stream.frame();
    assert_eq!(frame.type_metadata(), &Early(true));
    assert_eq!(frame.length_metadata(), &Early(true));
    let first = run(frame.payload().decode::<PayloadBytes<1>, _>())
        .unwrap()
        .0;
    assert_eq!(first.metadata, Early(true));
    let second = run(frame.payload().decode::<PayloadBytes<1>, _>())
        .unwrap()
        .0;
    assert_eq!(second.metadata, Early(false));
    // Both, as one read.
    let mut io = arrival::<3>(&wire);
    let mut stream = run(BorrowedFrames::<Parts, RequestStreamKind>::read(
        &mut io,
        Role::Server,
    ))
    .unwrap()
    .unwrap();
    let both = run(stream.frame().payload().decode::<PayloadBytes<2>, _>())
        .unwrap()
        .0;
    assert_eq!((both.value, both.metadata), (*b"ab", Early(true)));
}

#[test]
fn a_whole_frame_keeps_the_metadata_of_its_fields() {
    // GOAWAY 4 in two bytes; only its Type arrived early.
    let wire = [0x07, 0x02, 0x40, 0x04];
    let mut io = arrival::<1>(&wire);
    let mut frame = io.sync_read_goaway_unpin().unwrap();
    assert_eq!(frame.type_metadata(), &Early(true));
    assert_eq!(frame.length_metadata(), &Early(false));
    let id = frame.payload();
    assert_eq!(id.value.get().get().get(), 4);
    assert_eq!(id.metadata, Early(false));
    // In stages, the head only.
    let mut io = arrival::<2>(&wire);
    let frame =
        run(Frame::<GoawayFrameType, FramePayload<_>, Early>::decode_from(&mut io)).unwrap();
    assert_eq!(frame.type_metadata(), &Early(true));
    assert_eq!(frame.length_metadata(), &Early(true));
    assert_eq!(frame.length().get().get(), 2);
}

#[test]
fn a_setting_parameter_keeps_the_metadata_of_its_fields() {
    // Identifier 0x21, value 1; only the identifier arrived early.
    let wire = [0x21, 0x01];
    let mut io = arrival::<1>(&wire);
    let parameter = io.sync_decode_unpin::<SettingParameter<Early>>().unwrap();
    assert_eq!(parameter.identifier.metadata, Early(true));
    assert_eq!(parameter.value.metadata, Early(false));
    let mut settings = Settings::<<Parts as SettingsOf>::Settings>::new();
    let Ok(Setting::Unknown(unknown)) = settings.insert(parameter) else {
        panic!("an unknown setting");
    };
    assert_eq!(unknown.identifier().get().get(), 0x21);
    assert_eq!(unknown.value().get().get(), 1);
}

#[test]
fn the_value_identifying_a_request_stream_is_the_first_frame_type() {
    #[derive(Clone, Default)]
    struct Offsets(Vec<usize>);

    impl Combine for Offsets {
        fn combine(mut self, next: Self) -> Self {
            self.0.extend(next.0);
            self
        }
    }

    // Reserved and unknown payloads repeat the HEADERS type. The HEADERS payload
    // and the following empty DATA frame also have identical bytes.
    let reserved = [0x21, 2, 0x40, 1];
    let unknown = [0x2a, 2, 0x40, 1];
    let frames = [0x40, 1, 0x80, 0, 0, 2, 0, 0, 0, 0];
    for prefix in [&[][..], &reserved[..], &unknown[..]] {
        let start = prefix.len();
        let wire = [prefix, &frames].concat();
        let io = PacedSlice::new(&wire).with_metadata(|i| Offsets(vec![i]));
        let stream = run(<ReceivedBidirectionalStream<
            Parts,
            ClientInitiatedBidirectional,
            _,
            Offsets,
        > as DecodeFrom<_, OnReceiver>>::decode_from(io))
        .unwrap();
        let ReceivedStream::Known(known) = stream else {
            panic!("expected a request stream")
        };
        let Sum1::V0(mut request) = known.into_stream();
        let mut head = request.frame_ref();
        assert_eq!(head.frame_type().value(), Http3FrameType::Headers.value());
        assert_eq!(head.r#type().width(), VarIntWidth::Two);
        assert_eq!(head.length().width(), VarIntWidth::Four);
        assert_eq!(head.length().get().get(), 2);
        assert_eq!(head.type_metadata().0, [start, start + 1]);
        assert_eq!(
            head.length_metadata().0,
            [start + 2, start + 3, start + 4, start + 5]
        );
        let first = run(head
            .payload()
            .decode::<Value<VarInt, Offsets>, OnReceiver>())
        .unwrap();
        assert_eq!(first.value.get(), 0);
        assert_eq!(first.metadata.0, [start + 6]);
        assert_eq!(request.payload_remaining(), 1);

        let data = run(request.next_frame::<OnReceiver, _>()).unwrap().unwrap();
        assert_eq!(data.frame_type().value(), Http3FrameType::Data.value());
        assert_eq!(data.type_metadata().0, [start + 8]);
        assert_eq!(data.length_metadata().0, [start + 9]);
        assert_eq!(data.length().get().get(), 0);
        assert!(
            run(request.next_frame::<OnReceiver, _>())
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn a_unidirectional_stream_keeps_the_metadata_of_its_type_and_first_frame() {
    // A control stream: its type byte, then SETTINGS without settings; the
    // type and the Type of the frame arrived early.
    let wire = [0x00, 0x04, 0x00];
    let mut io = arrival::<2>(&wire);
    io.sync_check_control_metadata_unpin();
}

#[call(sync)]
async fn check_control_metadata<
    A: ReceiverAccess<Family: Read<Metadata = Early, Error = PacedSliceError>>,
>(
    io: &mut A,
) {
    let stream = ReceivedUnidirectionalStream::<
        Parts,
        ServerInitiatedUnidirectional,
        _,
        Early,
    >::decode_from(io)
    .await
    .unwrap();
    assert_eq!(stream.type_metadata(), &Early(true));
    let ReceivedStream::Known(known) = stream.transpose() else {
        panic!("a stream of a part");
    };
    assert_eq!(known.type_metadata(), &Early(true));
    let http3 = known.transpose().extract();
    let Http3UnidirectionalStream::Control(control) = http3.transpose() else {
        panic!("a control stream");
    };
    assert_eq!(control.type_metadata(), &Early(true));
    let mut control = control.into_stream().read_first_frame().await.unwrap();
    let frame = control.frame();
    assert_eq!(frame.frame_type().value(), Http3FrameType::Settings.value());
    assert_eq!(frame.type_metadata(), &Early(true));
    assert_eq!(frame.length_metadata(), &Early(false));
}

#[test]
fn a_push_stream_keeps_the_metadata_of_its_push_id() {
    // A push stream: its type, the Push ID 7 in two bytes, a DATA frame; the
    // type and the Push ID arrived early, the frame after them.
    let wire = [0x01, 0x40, 0x07, 0x00, 0x01, b'x'];
    let mut io = arrival::<3>(&wire);
    io.sync_check_push_metadata_unpin();
}

#[call(sync)]
async fn check_push_metadata<
    A: ReceiverAccess<Family: Read<Metadata = Early, Error = PacedSliceError>>,
>(
    io: &mut A,
) {
    let stream = ReceivedUnidirectionalStream::<
        Parts,
        ServerInitiatedUnidirectional,
        _,
        Early,
    >::decode_from(io)
    .await
    .unwrap();
    let ReceivedStream::Known(known) = stream.transpose() else {
        panic!("a stream of a part");
    };
    let http3 = known.transpose().extract();
    let Http3UnidirectionalStream::Push(push) = http3.transpose() else {
        panic!("a push stream");
    };
    assert_eq!(push.type_metadata(), &Early(true));
    let push = push.into_stream().read_push_id().await.unwrap();
    assert_eq!(push.push_id().get().get().get(), 7);
    assert_eq!(push.push_id_metadata(), &Early(true));
    let mut frames = push.read_first_frame().await.unwrap().expect("a frame");
    assert_eq!(frames.frame().type_metadata(), &Early(false));
    assert_eq!(frames.frame().length().get().get(), 1);
}

/// What the sink counts of the writes it accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Writes(u32);

impl Combine for Writes {
    fn combine(self, next: Self) -> Self {
        Self(self.0 + next.0)
    }
}

/// A sink that accepts one byte at a time and reports one write for each.
#[derive(Default)]
struct Tally<O = ()> {
    bytes: Vec<u8>,
    options: Vec<O>,
}

family_receiver!(impl [O] for Tally<O>);

impl<O: Copy + Unpin> Write<O> for Tally<O> {
    type Error = !;
    type Report = Writes;
    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        input: &mut B,
        options: &O,
    ) -> Poll<Result<Option<WriteSegment<Writes>>, !>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        this.bytes.push(input.get_u8());
        this.options.push(*options);
        Poll::Ready(Ok(Some(WriteSegment {
            count: NonZeroUsize::MIN,
            report: Writes(1),
        })))
    }
}

#[test]
fn a_written_settings_frame_reports_what_all_of_it_took() {
    let setting = Setting::Unknown(
        UnknownSetting::new(
            VarIntField::shortest(VarInt::from_u32(0x21)),
            VarIntField::shortest(VarInt::from_u32(1)),
        )
        .unwrap(),
    );
    let frame = Frame::new(
        SettingsFrameType,
        SettingsPayload::<<Parts as SettingsOf>::Settings>::new(vec![setting]).unwrap(),
    )
    .unwrap();
    let mut sink = Tally::default();
    let output = sink.sync_encode_unpin(frame).unwrap();
    let report = output.header.combine(output.payload);
    // Type, Length, identifier and value: four bytes, a write each.
    assert_eq!(sink.bytes, [0x04, 0x02, 0x21, 0x01]);
    assert_eq!(report, Writes(4));
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Mark(u8);

impl Combine for Mark {
    fn combine(self, next: Self) -> Self {
        Self(self.0 | next.0)
    }
}

struct Marked<'a>(&'a [(u8, Mark)]);

family_receiver!(impl ['a] for Marked<'a>);

impl Read for Marked<'_> {
    type Error = !;
    type Metadata = Mark;

    fn poll_read<'v, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        out: &mut B,
    ) -> Poll<Result<Option<ReadSegment<Mark>>, !>>
    where
        Self: 'v,
    {
        let source = host.get_pin_mut().get_mut();
        let Some((&(byte, metadata), rest)) =
            source.0.split_first().filter(|_| out.has_remaining_mut())
        else {
            return Poll::Ready(Ok(None));
        };
        out.put_u8(byte);
        source.0 = rest;
        Poll::Ready(Ok(Some(ReadSegment {
            count: NonZeroUsize::MIN,
            metadata,
        })))
    }
}

#[call(sync)]
async fn copy_goaway<
    R: Read<Metadata = Mark, Error = !>,
    W: Write<Mark, Report = Writes, Error = !>,
>(
    source: &mut impl ReceiverAccess<Family = R>,
    sink: &mut impl ReceiverAccess<Family = W>,
) {
    let frame = GoawayFrame::<Mark>::decode_from(source).await.unwrap();
    sink.encode(frame).await.unwrap();
}

#[test]
fn frame_type_length_and_value_write_with_their_own_options() {
    let bytes = [0x40, 0x07, 0x40, 0x02, 0x40, 0x04];
    let wire = [
        (bytes[0], Mark(1)),
        (bytes[1], Mark(2)),
        (bytes[2], Mark(4)),
        (bytes[3], Mark(8)),
        (bytes[4], Mark(16)),
        (bytes[5], Mark(32)),
    ];
    let mut source = Marked(&wire);
    let mut sink = Tally::<Mark>::default();
    (&mut source, &mut sink).sync_copy_goaway_unpin();
    assert_eq!(sink.bytes, bytes);
    assert_eq!(
        sink.options,
        [Mark(3), Mark(3), Mark(12), Mark(12), Mark(48), Mark(48)]
    );
}
