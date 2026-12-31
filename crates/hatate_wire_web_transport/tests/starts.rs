//! Wire examples for the WebTransport part's two stream starts.
use hatate_wire::{
    Part as Http, Role,
    error_code::{ErrorCode, ErrorCodeOf},
    stream::{
        FrameStream, ReceivedStream,
        class::{
            ClientInitiatedBidirectional as CB, ClientInitiatedUnidirectional as CU,
            ServerInitiatedBidirectional as SB, ServerInitiatedUnidirectional as SU,
        },
        codec::{ReceivedBidirectionalStream as Bi, ReceivedUnidirectionalStream as Uni},
        kind::{ControlStreamKind, PushStreamKind, RequestStreamKind},
    },
    test_support::PacedSlice,
};
use hatate_wire_web_transport::{
    Part as Wt, SessionId, StreamHeader, StreamStart, WriteStreamHeaderError,
};
use nitori_call::OnReceiver;
use nitori_codec::Poisonable;
use nitori_codec::{DecodeFrom, host::EncodeHostExt as _};
use nitori_hetero::{List, sum::Sum2};
use nitori_io::{
    Combine, KnownLen as _,
    adapters::{MapOptions, MappedOptions},
};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use std::{
    pin::pin,
    task::{Context, Poll, Waker},
};

const SIGNAL: VarInt = VarInt::from_u32(0x41);
const STREAM: VarInt = VarInt::from_u32(0x54);
type Parts = List![Http, Wt];
type Reverse = List![Wt, Http];
type Plain = List![Http];

#[derive(Default)]
struct WriteMarks(Vec<Vec<usize>>);

impl MapOptions<Marks> for WriteMarks {
    type Options = ();
    fn map_options<'a>(&'a mut self, options: &'a Marks) -> &'a () {
        self.0.push(options.0.clone());
        &()
    }
}

#[derive(Debug, Default)]
struct Marks(Vec<usize>);

thread_local! {
    static COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Clone for Marks {
    fn clone(&self) -> Self {
        COPIES.set(COPIES.get() + 1);
        Self(self.0.clone())
    }
}

impl Combine for Marks {
    fn combine(mut self, next: Self) -> Self {
        self.0.extend(next.0);
        self
    }
}

fn source(input: &[u8]) -> PacedSlice<'_, Marks> {
    PacedSlice::dribbling(input, 1).with_metadata(|pos| Marks(vec![pos]))
}

fn run<F: Future>(future: F) -> F::Output {
    let mut task = pin!(future);
    for _ in 0..256 {
        if let Poll::Ready(got) = task.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            return got;
        }
    }
    panic!("dribbling input never completed")
}

fn wire(field: VarIntField<VarInt>, id: VarIntField<VarInt>) -> Vec<u8> {
    let mut v = Vec::new();
    let bytes = field.to_encoding();
    v.extend_from_slice(bytes.as_bytes());
    let bytes = id.to_encoding();
    v.extend_from_slice(bytes.as_bytes());
    v.extend(b"body");
    v
}

macro_rules! ur {
    ($list:ty,$class:ty,$input:expr) => {
        run(<Uni<$list, $class, _, Marks> as DecodeFrom<
            _,
            OnReceiver,
        >>::decode_from(source($input)))
    };
}

macro_rules! br {
    ($list:ty,$class:ty,$input:expr) => {
        run(<Bi<$list, $class, _, Marks> as DecodeFrom<_, OnReceiver>>::decode_from(source($input)))
    };
}

fn first<T, R>(part: Sum2<T, R>) -> T {
    let Sum2::V0(item) = part else {
        panic!("the wrong part took the stream")
    };
    item
}

fn second<H, T>(part: Sum2<H, T>) -> T {
    let Sum2::V1(item) = part else {
        panic!("the wrong part took the stream")
    };
    item
}

#[test]
fn every_direction_and_original_width() {
    use VarIntWidth::*;
    let mut cases = 0;
    for start in [Two, Four, Eight] {
        for width in [One, Two, Four, Eight] {
            for raw in [
                0,
                60,
                64,
                16380,
                16384,
                (1 << 30) - 4,
                1 << 30,
                (1u64 << 62) - 4,
            ] {
                let Ok(id) = VarIntField::new(VarInt::new(raw).unwrap(), width) else {
                    continue;
                };
                let offset = start.encoded_len();
                let end = offset + width.encoded_len();
                let un = wire(VarIntField::new(STREAM, start).unwrap(), id);
                let bi = wire(VarIntField::new(SIGNAL, start).unwrap(), id);
                macro_rules! verify {
                    ($decoded:expr, $select:ident, $signal:expr) => {{
                        let ReceivedStream::Known(known) = $decoded else {
                            panic!("unclaimed stream")
                        };
                        let stream = $select(known.into_stream());
                        assert_eq!(stream.header().signal.value.get().value(), $signal);
                        let stream = stream.into_parts();
                        assert_eq!(stream.header.signal.value.width(), start);
                        assert_eq!(
                            stream.header.signal.metadata.0,
                            (0..offset).collect::<Vec<_>>()
                        );
                        assert_eq!(stream.header.session.value.get().get(), id.get());
                        assert_eq!(stream.header.session.value.width(), width);
                        assert_eq!(
                            stream.header.session.metadata.0,
                            (offset..end).collect::<Vec<_>>()
                        );
                        assert_eq!(stream.io.rest(), b"body");
                        assert_eq!(stream.header.known_len(), end);
                        let mut copy = MappedOptions::new(Vec::<u8>::new(), WriteMarks::default());
                        copy.sync_encode_unpin(stream.header).unwrap();
                        let copied = copy.into_parts();
                        let original = if $signal == SIGNAL { &bi } else { &un };
                        assert_eq!(copied.io, original[..end]);
                        assert_eq!(
                            copied.map.0,
                            [
                                (0..offset).collect::<Vec<_>>(),
                                (offset..end).collect::<Vec<_>>()
                            ]
                        );
                        cases += 1;
                    }};
                }
                macro_rules! both_directions {
                    ($list:ty, $select:ident) => {{
                        for_uni!($list, CU, $select);
                        for_uni!($list, SU, $select);
                        verify!(br!($list, CB, &bi).unwrap(), $select, SIGNAL);
                        verify!(br!($list, SB, &bi).unwrap(), $select, SIGNAL);
                    }};
                }
                macro_rules! for_uni {
                    ($list:ty, $class:ty, $select:ident) => {{
                        let decoded = ur!($list, $class, &un).unwrap();
                        assert_eq!(decoded.width(), start);
                        assert_eq!(decoded.type_metadata().0, (0..offset).collect::<Vec<_>>());
                        verify!(decoded.into_stream(), $select, STREAM);
                    }};
                }
                both_directions!(Parts, second);
                both_directions!(Reverse, first);
            }
        }
    }
    assert_eq!(cases, 480);
}

#[test]
fn only_complete_invalid_ids_are_id_errors() {
    macro_rules! errors {
        ($list:ty, $id:expr, $expected:expr) => {{
            let mut bytes = vec![0x40, 0x41];
            bytes.extend_from_slice($id);
            assert_eq!(br!($list, CB, &bytes).unwrap_err().error_code(), $expected);
            assert_eq!(br!($list, SB, &bytes).unwrap_err().error_code(), $expected);
            bytes[1] = 0x54;
            assert_eq!(ur!($list, CU, &bytes).unwrap_err().error_code(), $expected);
            assert_eq!(ur!($list, SU, &bytes).unwrap_err().error_code(), $expected);
        }};
    }
    for invalid in [1, 2, 3, 5, 6, 7, 63] {
        errors!(Parts, &[invalid], Some(ErrorCode::H3_ID_ERROR));
        errors!(Reverse, &[invalid], Some(ErrorCode::H3_ID_ERROR));
    }
    let long_id = [0xc0, 0, 0, 0, 0, 0, 0, 3];
    for n in 0..long_id.len() {
        errors!(Parts, &long_id[..n], None);
        errors!(Reverse, &long_id[..n], None);
    }
    errors!(Parts, &long_id, Some(ErrorCode::H3_ID_ERROR));
    errors!(Reverse, &long_id, Some(ErrorCode::H3_ID_ERROR));
}

#[test]
fn a_server_stream_needs_a_signal_at_byte_zero() {
    // A HEADERS frame (even an incomplete one) cannot open a server
    // stream. A later WT signal cannot retroactively claim that stream.
    for bytes in [&[1][..], &[1, 0, 0x40, 0x41, 0], &[0x40, 0x54, 0]] {
        for error in [
            br!(Parts, SB, bytes).unwrap_err().error_code(),
            br!(Reverse, SB, bytes).unwrap_err().error_code(),
        ] {
            assert_eq!(error, Some(ErrorCode::H3_STREAM_CREATION_ERROR));
        }
    }
    let unidirectional = [0x40, 0x41, 0];
    assert!(matches!(
        ur!(Reverse, CU, &unidirectional).unwrap().into_stream(),
        ReceivedStream::Unknown(_)
    ));
    assert!(matches!(
        ur!(Parts, SU, &unidirectional).unwrap().into_stream(),
        ReceivedStream::Unknown(_)
    ));
    // 0x54 is a unidirectional stream type, not a frame type or bidirectional
    // signal: on a client-initiated bidirectional stream it is skipped as an
    // unknown frame (Length = 0 then EOF -> EndedBeforeType; followed by
    // HEADERS -> HTTP request stream).
    assert!(matches!(
        br!(Reverse, CB, &[0x40, 0x54, 0]),
        Err(hatate_wire::stream::codec::ReadBidirectionalStreamError::EndedBeforeType)
    ));
    assert!(matches!(
        ur!(Parts, CU, &unidirectional).unwrap().into_stream(),
        ReceivedStream::Unknown(_)
    ));
    assert!(matches!(
        ur!(Reverse, SU, &unidirectional).unwrap().into_stream(),
        ReceivedStream::Unknown(_)
    ));
    assert!(matches!(
        br!(Parts, CB, &[0x40, 0x54, 0]),
        Err(hatate_wire::stream::codec::ReadBidirectionalStreamError::EndedBeforeType)
    ));
    assert!(matches!(
        br!(Parts, CB, &[0x40, 0x54, 0, 1, 0]),
        Ok(ReceivedStream::Known(_))
    ));
}

#[test]
fn signal_only_at_beginning_and_only_when_selected() {
    let at_start = [0x40, 0x41, 0, 0xaa];
    assert!(matches!(
        br!(Parts, CB, &at_start),
        Ok(ReceivedStream::Known(_))
    ));
    assert!(matches!(
        br!(Parts, SB, &at_start),
        Ok(ReceivedStream::Known(_))
    ));
    assert!(matches!(
        br!(Reverse, SB, &at_start),
        Ok(ReceivedStream::Known(_))
    ));
    // Without WebTransport selected, 0x41 on a client-initiated bidirectional
    // stream is skipped as an unknown frame (RFC 9114 §4.1, §9).
    let as_unknown_then_headers = [0x40, 0x41, 1, 0xaa, 1, 0];
    assert!(matches!(
        br!(Plain, CB, &as_unknown_then_headers),
        Ok(ReceivedStream::Known(_))
    ));
    assert!(matches!(
        br!(Plain, CB, &[0x40, 0x41, 1, 0xaa]),
        Err(hatate_wire::stream::codec::ReadBidirectionalStreamError::EndedBeforeType)
    ));
    assert_eq!(
        br!(Plain, CB, &[0x40, 0x41, 2, 0xaa])
            .unwrap_err()
            .error_code(),
        Some(ErrorCode::H3_FRAME_ERROR)
    );
    assert_eq!(
        br!(Plain, SB, &at_start).unwrap_err().error_code(),
        Some(ErrorCode::H3_STREAM_CREATION_ERROR)
    );
    // A reserved or unknown payload must be skipped. The signal alone then
    // suffices to reject the stream, even without a Session ID.
    let after_reserved = [0x21, 1, 1, 0x40, 0x41];
    for error in [
        br!(Parts, CB, &after_reserved).unwrap_err().error_code(),
        br!(Parts, SB, &after_reserved).unwrap_err().error_code(),
        br!(Reverse, CB, &after_reserved).unwrap_err().error_code(),
        br!(Reverse, SB, &after_reserved).unwrap_err().error_code(),
    ] {
        assert_eq!(error, Some(ErrorCode::H3_FRAME_UNEXPECTED))
    }
    let after_unknown = [0x2a, 1, 1, 0x40, 0x41];
    for error in [
        br!(Parts, CB, &after_unknown).unwrap_err().error_code(),
        br!(Reverse, CB, &after_unknown).unwrap_err().error_code(),
    ] {
        assert_eq!(error, Some(ErrorCode::H3_FRAME_UNEXPECTED))
    }
    macro_rules! invalid {
        ($list:ty,$k:ty,$role:expr) => {{
            let mut stream = Poisonable::new(source(&at_start[..2]));
            let got = run(FrameStream::<$list, $k, _, Marks>::read::<OnReceiver, _>(
                &mut stream,
                $role,
            ));
            let Err(error) = got else {
                panic!("accepted signal as a frame")
            };
            assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
        }};
    }
    for role in [Role::Server, Role::Client] {
        invalid!(Parts, ControlStreamKind, role);
        invalid!(Reverse, ControlStreamKind, role);
        invalid!(Parts, RequestStreamKind, role);
        invalid!(Reverse, RequestStreamKind, role);
    }
    invalid!(Parts, PushStreamKind, Role::Client);
    invalid!(Reverse, PushStreamKind, Role::Client);
}

#[test]
fn no_read_beyond_the_signal_and_no_change_without_it() {
    use hatate_wire::stream::NextFrameError;
    let contents = [1, 0, 0x40, 0x41, 0xde, 0xad, 0xbe, 0xef];
    let ReceivedStream::Known(s) = br!(Parts, CB, &contents).unwrap() else {
        panic!("missing request")
    };
    let Sum2::V0(mut frames) = s.into_stream() else {
        panic!("missing request")
    };
    let Err(error) = run(frames.next_known_frame::<OnReceiver, _>()) else {
        panic!("accepted extra signal")
    };
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    assert!(matches!(
        run(frames.next_frame::<OnReceiver, _>()),
        Err(NextFrameError::Rejected)
    ));
    let mut parts = frames.into_parts();
    assert!(parts.io.check().is_ok());
    assert_eq!(parts.io.get_mut().rest(), &contents[4..]);
    let mut without = Poisonable::new(source(&contents[2..4]));
    let Err(error) = run(FrameStream::<Plain, ControlStreamKind, _, Marks>::read::<
        OnReceiver,
        _,
    >(&mut without, Role::Client)) else {
        panic!("missing length")
    };
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
    let mut normal = Poisonable::new(source(&[4]));
    let Err(error) = run(FrameStream::<Parts, RequestStreamKind, _, Marks>::read::<
        OnReceiver,
        _,
    >(&mut normal, Role::Client)) else {
        panic!("missing length")
    };
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
}

#[test]
fn signal_obeys_whole_and_never_touches_failing_length() {
    use hatate_wire::stream::ReadFirstFrameError;
    use nitori_codec::PoisonError;
    type Reader<'a> = FrameStream<Parts, RequestStreamKind, PacedSlice<'a, Marks>, Marks>;
    let contents = [0x40, 0x41, 0x00];
    let mut cx = Context::from_waker(Waker::noop());
    let mut input = Poisonable::new(source(&contents));
    {
        let mut f = pin!(Reader::read::<OnReceiver, _>(&mut input, Role::Server));
        assert!(f.as_mut().poll(&mut cx).is_pending());
    }
    assert!(input.check().is_ok());
    assert_eq!(input.get_mut().rest(), contents);
    let mut input = Poisonable::new(source(&contents));
    {
        let mut f = pin!(Reader::read::<OnReceiver, _>(&mut input, Role::Server));
        assert!(f.as_mut().poll(&mut cx).is_pending());
        assert!(f.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(input.check(), Err(PoisonError::Midway));
    assert!(matches!(
        run(Reader::read::<OnReceiver, _>(&mut input, Role::Server)),
        Err(ReadFirstFrameError::Refused { .. })
    ));
    assert_eq!(input.get_mut().rest(), &contents[1..]);
    let mut input = Poisonable::new(source(&contents).failing_at(2));
    let Err(error) = run(Reader::read::<OnReceiver, _>(&mut input, Role::Server)) else {
        panic!("not rejected")
    };
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    assert!(input.check().is_ok());
    assert_eq!(input.get_mut().rest(), &contents[2..]);
}

#[test]
fn a_session_id_uses_the_whole_stream_number_and_checks_the_low_bits() {
    for group in [
        0,
        15,
        16,
        4095,
        4096,
        (1u64 << 28) - 1,
        1 << 28,
        (1u64 << 60) - 1,
    ] {
        let base = group * 4;
        for bits in 0..4 {
            let raw = VarInt::new(base + bits).unwrap();
            if bits != 0 {
                assert_eq!(SessionId::try_from(raw).unwrap_err().value(), raw);
                continue;
            }
            let session = SessionId::try_from(raw).unwrap();
            assert_eq!(VarInt::from(session), raw);
            for start in [StreamStart::Unidirectional, StreamStart::Bidirectional] {
                let value = StreamHeader::new(start, session);
                assert_eq!(value.signal.value.width(), VarIntWidth::Two);
                assert_eq!(value.session.value.width(), VarIntWidth::shortest(raw));
                let mut bytes = Vec::<u8>::new();
                let length = value.known_len();
                bytes.sync_encode_unpin(value).unwrap();
                assert_eq!(bytes.len(), length);
                assert_eq!(
                    bytes,
                    wire(
                        VarIntField::shortest(start.value()),
                        VarIntField::shortest(raw)
                    )[..length]
                );
            }
        }
    }
    for raw in (0..=0xff).map(VarInt::from_u32).chain([VarInt::MAX]) {
        match StreamStart::try_from(raw) {
            Ok(kind) => assert_eq!(kind.value(), raw),
            Err(error) => assert_eq!(error.value(), raw),
        }
        assert_eq!(
            StreamStart::try_from(raw).is_ok(),
            raw == SIGNAL || raw == STREAM
        );
    }
}

#[test]
fn a_short_write_reports_progress_in_the_incomplete_field() {
    let session = SessionId::try_from(VarInt::from_u32(64)).unwrap();
    let header = StreamHeader::new(StreamStart::Bidirectional, session);
    let wire = [0x40, 0x41, 0x40, 0x40];
    for capacity in 0..wire.len() {
        let mut storage = [0; 4];
        let mut sink = &mut storage[..capacity];
        match sink.sync_encode_unpin(header).unwrap_err() {
            WriteStreamHeaderError::Signal { source } => {
                assert!(capacity < 2);
                assert_eq!(source.completed(), capacity);
            }
            WriteStreamHeaderError::Session { source } => {
                assert!(capacity >= 2);
                assert_eq!(source.completed(), capacity - 2);
            }
        }
        assert_eq!(storage[..capacity], wire[..capacity]);
    }
}

#[test]
fn dispatch_moves_the_original_type_metadata_to_the_claiming_part() {
    use hatate_wire::stream::codec::DispatchedUnidirectionalStream as Routed;
    let raw = [0x80, 0, 0, 0x54, 0x40, 0, b'p'];
    COPIES.set(0);
    let full = ur!(Parts, CU, &raw).unwrap();
    assert_eq!(full.type_metadata().0, [0, 1, 2, 3]);
    assert_eq!(COPIES.replace(0), 1);

    let routed =
        run(<Routed<Parts, CU, _, Marks> as DecodeFrom<_, OnReceiver>>::decode_from(source(&raw)))
            .unwrap();
    let ReceivedStream::Known(known) = routed else {
        panic!("expected a WebTransport stream")
    };
    assert_eq!(known.width(), VarIntWidth::Four);
    let stream = second(known.transpose()).into_stream();
    assert_eq!(stream.header().signal.value.get().value(), STREAM);
    let parts = stream.into_parts();
    assert_eq!(parts.header.signal.value.width(), VarIntWidth::Four);
    assert_eq!(parts.header.signal.metadata.0, [0, 1, 2, 3]);
    assert_eq!(parts.header.session.value.width(), VarIntWidth::Two);
    assert_eq!(parts.header.session.metadata.0, [4, 5]);
    assert_eq!(parts.io.rest(), b"p");
    assert_eq!(COPIES.get(), 0);
}

#[test]
fn an_unknown_unidirectional_stream_retains_its_type_and_untouched_body() {
    use nitori_codec::staged::MapIo as _;
    let raw = [0x40, 0x55, b'?'];
    let received = ur!(Parts, SU, &raw).unwrap();
    assert_eq!(received.width(), VarIntWidth::Two);
    assert_eq!(received.type_metadata().0, [0, 1]);
    let ReceivedStream::Unknown(other) = received.into_stream() else {
        panic!("claimed unknown type")
    };
    assert_eq!(other.value().get(), 0x55);
    let _ = other.map_io(|io| assert_eq!(io.rest(), b"?"));

    use hatate_wire::stream::codec::DispatchedUnidirectionalStream as Routed;
    COPIES.set(0);
    let routed =
        run(<Routed<Parts, SU, _, Marks> as DecodeFrom<_, OnReceiver>>::decode_from(source(&raw)))
            .unwrap();
    let ReceivedStream::Unknown(other) = routed else {
        panic!("dispatch claimed an unknown type")
    };
    assert_eq!(other.width(), VarIntWidth::Two);
    assert_eq!(other.type_metadata().0, [0, 1]);
    let other = other.into_stream();
    assert_eq!(other.value().get(), 0x55);
    let _ = other.map_io(|io| assert_eq!(io.rest(), b"?"));
    assert_eq!(COPIES.get(), 0);
}

#[test]
fn a_claim_for_one_direction_cannot_be_used_to_read_the_other() {
    use hatate_wire::stream::part::StreamPart;
    use hatate_wire_web_transport::ReadStreamHeaderError;
    use nitori_call::DirectAccess;
    use nitori_io::Value;
    macro_rules! mismatch {
        ($class:ty, $signal:expr) => {{
            let mut data = DirectAccess(&b"contents"[..]);
            let field = Value {
                value: VarIntField::shortest($signal),
                metadata: (),
            };
            let result = run(<Wt as StreamPart<$class, Parts>>::read((), field, &mut data));
            assert!(matches!(
                result,
                Err(ReadStreamHeaderError::WrongStart { source }) if source.value() == $signal
            ));
            assert_eq!(data.0, b"contents");
        }};
    }
    mismatch!(CU, SIGNAL);
    mismatch!(SU, SIGNAL);
    mismatch!(CB, STREAM);
    mismatch!(SB, STREAM);
}

#[test]
fn a_caller_can_name_and_bound_both_read_futures() {
    use hatate_wire::stream::part::{StreamPart, StreamSet};
    use nitori_call::DirectAccess;

    type Input<'a> = &'a mut DirectAccess<&'a [u8]>;
    fn check<F: Future + Send>() {}
    check::<<Wt as StreamPart<CB, Parts>>::Reading<Input<'_>, ()>>();
    check::<<Parts as StreamSet<CB, Parts>>::Reading<Input<'_>, ()>>();
}
