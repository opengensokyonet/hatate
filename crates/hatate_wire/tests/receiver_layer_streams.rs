#![feature(impl_trait_in_assoc_type)]
//! Stream classification on both access and receiver paths, plus Send
//! checks for streams and their futures inside and outside a Call.
#[macro_use]
mod common;

use common::{
    Collected, Ty,
    receiver_layer::{Outcome, read_payload},
    run, table_capacity,
};
use hatate_qpack::{
    decoder_instruction::DecoderStreamLimits,
    encoder_instruction::{EncoderInstruction, NameReference},
};
use hatate_wire::{
    Part, Role,
    error_code::ErrorCodeOf,
    frame::{
        DataFrameType, Frame, GoawayFrameType, GoawayId, control::GoawayFrame,
        payload::FramePayload,
    },
    stream::{
        ReceivedStream, TypedStream as _,
        class::{
            ClientInitiatedBidirectional, ClientInitiatedUnidirectional,
            ServerInitiatedUnidirectional,
        },
        codec::{
            ReadBidirectionalStreamError, ReadUnidirectionalStreamError,
            ReceivedBidirectionalStream, ReceivedUnidirectionalStream,
        },
        http3::Http3UnidirectionalStream,
        kind::RequestStreamKind,
    },
    test_support::{BorrowedFrames, PacedSlice, PacedSliceError},
};
use hatate_wire_qpack::stream::{QpackDecoderStream, QpackEncoderStream};
use nitori_call::{OnAccess, OnReceiver, Receiver, ReceiverAccess, call};
use nitori_codec::{DecodeFrom, EncodeInto as _, payload::Chunks};
use nitori_hetero::{List, sum::Sum1};
use nitori_io::{Read, ReadChunk, Skip, Value};
use sakuya_var_int::VarIntField;

type Parts = List![Part];

// The constructors.

/// The start of a unidirectional stream of `$class`, then what its kind of
/// stream reads to its end or failure.
macro_rules! start_log {
    ($io:expr, $w:ident, $class:ty, $how:ty, $discard:expr) => {{
        let mut log: Vec<String> = Vec::new();
        match $w!(<ReceivedUnidirectionalStream<Parts, $class, _, ()> as DecodeFrom<
            _,
            $how,
        >>::decode_from($io)) {
            Err(error @ ReadUnidirectionalStreamError::EndedBeforeType) => {
                assert_eq!(error.error_code(), None);
                log.push("no stream".to_string());
                (log, None)
            }
            Err(error) => {
                log.push(format!("start error {:?}", error.error_code()));
                (log, None)
            }
            Ok(stream) => match stream.transpose() {
                ReceivedStream::Unknown(unknown) => {
                    log.push(format!("unknown {}", unknown.stream().stream_type().get()));
                    if $discard {
                        $w!(unknown.into_stream().discard()).unwrap();
                        log.push("discarded".to_string());
                    }
                    (log, None)
                }
                ReceivedStream::Known(known) => match known.transpose() {
                    Sum1::Next(none) => match none {},
                    Sum1::V0(http3) => match http3.transpose() {
                        Http3UnidirectionalStream::Control(stream) => {
                            let mut control =
                                match $w!(stream.into_stream().read_first_frame::<$how, _>()) {
                                    Ok(control) => control,
                                    Err(error) => {
                                        log.push(format!("start error {:?}", error.error_code()));
                                        return (log, None);
                                    }
                                };
                            {
                                let mut frame = control.frame();
                                let payload = $w!(read_payload(frame.payload(), 100))
                                    .map_err(|error| error.error_code());
                                log.push(format!(
                                    "control {} {:?}",
                                    frame.frame_type().value().get(),
                                    payload
                                ));
                            }
                            loop {
                                match $w!(control.next_frame()) {
                                    Ok(frame) => log.push(format!(
                                        "frame {}",
                                        frame.frame_type().value().get()
                                    )),
                                    Err(error) => {
                                        log.push(format!("error {:?}", error.error_code()));
                                        break;
                                    }
                                }
                            }
                            (log, Some(control.into_io()))
                        }
                        Http3UnidirectionalStream::Push(stream) => {
                            let push = match $w!(stream.into_stream().read_push_id::<$how, _>()) {
                                Ok(push) => push,
                                Err(error) => {
                                    log.push(format!("start error {:?}", error.error_code()));
                                    return (log, None);
                                }
                            };
                            log.push(format!("push id {}", push.push_id().get().get().get()));
                            let mut frames = match $w!(push.read_first_frame::<$how, _>()) {
                                Ok(Some(frames)) => frames,
                                Ok(None) => {
                                    log.push("no frame".to_string());
                                    return (log, None);
                                }
                                Err(error) => {
                                    log.push(format!("start error {:?}", error.error_code()));
                                    return (log, None);
                                }
                            };
                            {
                                let frames = &mut frames;
                                walk_stream!($w, frames, log, 100, false, usize::MAX);
                            }
                            (log, Some(frames.into_io()))
                        }
                        Http3UnidirectionalStream::QpackEncoder(stream) => {
                            let mut encoder = stream.into_stream();
                            encoder.set_max_table_capacity(table_capacity(64));
                            loop {
                                let instruction = match $w!(encoder.next_instruction::<
                                    Collected,
                                    Vec<u8>,
                                    (),
                                    $how,
                                >()) {
                                    Ok(instruction) => instruction,
                                    Err(error) => {
                                        log.push(format!("error {:?}", error.error_code()));
                                        break;
                                    }
                                };
                                log.push(match instruction {
                                    EncoderInstruction::SetDynamicTableCapacity(instruction) => {
                                        format!("capacity {}", instruction.capacity.value.value())
                                    }
                                    EncoderInstruction::Duplicate(instruction) => {
                                        format!("duplicate {}", instruction.index.value.value())
                                    }
                                    EncoderInstruction::InsertWithNameReference(instruction) => {
                                        let name = match instruction.name {
                                            NameReference::Static { index } => {
                                                index.value.value().entry().0.to_vec()
                                            }
                                            NameReference::Relative { index } => {
                                                vec![index.value.value().get() as u8]
                                            }
                                        };
                                        format!(
                                            "insert {name:?} = {:?}",
                                            instruction.value.value.as_ref()
                                        )
                                    }
                                    EncoderInstruction::InsertWithLiteralName(instruction) => {
                                        format!(
                                            "insert {:?} = {:?}",
                                            instruction.name.value.as_ref(),
                                            instruction.value.value.as_ref()
                                        )
                                    }
                                });
                            }
                            (log, Some(encoder.into_io()))
                        }
                        Http3UnidirectionalStream::QpackDecoder(stream) => {
                            let mut decoder = stream.into_stream();
                            decoder.set_limits(DecoderStreamLimits { max_wire_len: 16 });
                            loop {
                                match $w!(decoder.next_instruction::<(), $how>()) {
                                    Ok(instruction) => log.push(format!("{instruction:?}")),
                                    Err(error) => {
                                        log.push(format!("error {:?}", error.error_code()));
                                        break;
                                    }
                                }
                            }
                            (log, Some(decoder.into_io()))
                        }
                    },
                },
            },
        }
    }};
}

macro_rules! start_pair {
    ($call:ident, $recv:ident, $class:ty) => {
        #[call(sync)]
        #[allow(unreachable_code)]
        async fn $call<F, A: ReceiverAccess<Family = F>>(io: &mut A, discard: bool) -> Outcome
        where
            F: Skip<Count = usize, Metadata = ()>
                + Read<Error = PacedSliceError, Metadata = ()>
                + ReadChunk<Metadata = ()>,
        {
            let (log, back) = start_log!(&mut *io, aw, $class, OnAccess, discard);
            match back {
                Some(mut back) => (log, leftover!(back)),
                None => (log, None),
            }
        }

        #[allow(unreachable_code)]
        fn $recv<F, I: Receiver<Family = F> + Unpin>(
            io: I,
            discard: bool,
        ) -> (Vec<String>, Option<I>)
        where
            F: Skip<Count = usize, Metadata = ()>
                + Read<Error = PacedSliceError, Metadata = ()>
                + ReadChunk<Metadata = ()>,
        {
            start_log!(io, ru, $class, OnReceiver, discard)
        }
    };
}

start_pair!(
    start_server_in_call,
    start_server_on_receiver,
    ServerInitiatedUnidirectional
);
start_pair!(
    start_client_in_call,
    start_client_on_receiver,
    ClientInitiatedUnidirectional
);

macro_rules! agree_start {
    ($sync:ident, $suspended:ident, $pinned:ident, $recv:ident, $input:expr, $discard:expr) => {{
        let input: &[u8] = $input;
        let discard = $discard;
        let expected = agree!($sync, $suspended, $recv, input, discard);
        let mut dribble = PacedSlice::dribbling(input, 1);
        let actual = run(core::pin::Pin::new(&mut dribble).$pinned(discard)).0;
        assert_eq!(actual, expected, "suspended receiver");
        let mut pinned = core::pin::pin!(common::receiver_layer::Fixed::new(input));
        let actual = run(pinned.as_mut().$pinned(discard)).0;
        assert_eq!(actual, expected, "pinned receiver");
        expected
    }};
}

macro_rules! server {
    ($input:expr, $discard:expr) => {
        agree_start!(
            sync_start_server_in_call_unpin,
            start_server_in_call_unpin,
            start_server_in_call,
            start_server_on_receiver,
            $input,
            $discard
        )
    };
}

fn closed(line: &str) -> bool {
    // H3_CLOSED_CRITICAL_STREAM is 0x104.
    line.contains("VarInt(260)")
}

#[test]
fn unidirectional_streams_agree_across_receivers() {
    // Control: SETTINGS, a reserved frame, GOAWAY; the end is a failure.
    let (log, _) = server!(
        &[0x00, 0x04, 0x00, 0x21, 0x01, 0xaa, 0x07, 0x01, 0x04],
        false
    );
    assert_eq!(log[0], "control 4 Ok([])");
    assert_eq!(log.len(), 4, "{log:?}");
    assert!(closed(log.last().unwrap()), "{log:?}");
    // Push: Push ID 9, HEADERS "aa bb", then a byte of a head, cut.
    let (log, _) = server!(&[0x01, 0x09, 0x01, 0x02, 0xaa, 0xbb, 0x00], false);
    assert_eq!(log[0], "push id 9");
    assert_eq!(
        log[1],
        format!("{:?} Ok({:?})", Ty::Known(1), [0xaau8, 0xbb])
    );
    // QPACK encoder: capacity 5, duplicate 1, an insertion with a literal
    // name, then the end.
    let (log, _) = server!(b"\x02\x25\x01\x41x\x01y", false);
    assert_eq!(
        log[..3],
        ["capacity 5", "duplicate 1", "insert [120] = [121]"]
    );
    assert!(closed(log.last().unwrap()), "{log:?}");
    // QPACK encoder cut inside a name, and a name reference with a value.
    let (log, _) = server!(b"\x02\x42a", false);
    assert!(closed(log.last().unwrap()), "{log:?}");
    let (log, _) = server!(b"\x02\xc1\x02xy", false);
    assert!(log[0].ends_with(" = [120, 121]"), "{log:?}");
    // QPACK decoder: an increment, an acknowledgment, then the end.
    let (log, _) = server!(&[0x03, 0x05, 0x82], false);
    assert_eq!(log.len(), 3, "{log:?}");
    assert!(closed(log.last().unwrap()), "{log:?}");
    let (log, _) = server!(&[0x03, 0x3f], false);
    assert!(closed(log.last().unwrap()), "{log:?}");
}

#[test]
fn critical_streams_cut_anywhere_are_closed() {
    for wire in [
        // Control: in the payload being skipped, in the next head.
        &[0x00, 0x04, 0x02, 0xaa][..],
        &[0x00, 0x04, 0x00, 0x40],
        // Encoder: in a name, in a value, in an integer.
        b"\x02\x41",
        b"\x02\x41x\x02y",
        &[0x02, 0x3f],
        // Decoder: in an integer, at a boundary.
        &[0x03, 0x7f],
        &[0x03],
    ] {
        let (log, _) = server!(wire, false);
        assert!(log.iter().any(|line| closed(line)), "{wire:?}: {log:?}");
    }
}

#[test]
fn unknown_and_rejected_streams_agree_across_receivers() {
    for discard in [false, true] {
        let (log, _) = server!(&[0x21, 0xde, 0xad], discard);
        assert_eq!(log[0], "unknown 33");
        assert_eq!(log.len(), 1 + usize::from(discard));
        let (log, _) = server!(&[0x40, 0x40, 0xde], discard);
        assert_eq!(log[0], "unknown 64");
    }
    let (log, _) = server!(&[], false);
    assert_eq!(log, ["no stream"]);
    // A type that is cut has no code.
    let (log, _) = server!(&[0x40], false);
    assert_eq!(log, ["start error None"]);
    // A control stream that ends before its first frame.
    let (log, _) = server!(&[0x00], false);
    assert!(closed(&log[0]), "{log:?}");
    // A client may not open a push stream.
    let (log, _) = agree_start!(
        sync_start_client_in_call_unpin,
        start_client_in_call_unpin,
        start_client_in_call,
        start_client_on_receiver,
        &[0x01, 0x00, 0x00],
        false
    );
    assert!(log[0].contains("VarInt(259)"), "{log:?}");
}

/// The start of a bidirectional stream a client opened, and, for a request
/// stream, its frames to the end.
macro_rules! bidi_log {
    ($io:expr, $w:ident, $how:ty, $discard:expr) => {{
        let mut log: Vec<String> = Vec::new();
        match $w!(<ReceivedBidirectionalStream<
            Parts,
            ClientInitiatedBidirectional,
            _,
            (),
        > as DecodeFrom<_, $how>>::decode_from($io))
        {
            Err(error @ ReadBidirectionalStreamError::EndedBeforeType) => {
                assert_eq!(error.error_code(), None);
                log.push("no stream".to_string());
                (log, None)
            }
            Err(error) => {
                log.push(format!("start error {:?}", error.error_code()));
                (log, None)
            }
            Ok(ReceivedStream::Unknown(unknown)) => {
                log.push(format!("unknown {}", unknown.value().get()));
                if $discard {
                    $w!(unknown.discard()).unwrap();
                    log.push("discarded".to_string());
                }
                (log, None)
            }
            Ok(ReceivedStream::Known(known)) => match known.into_stream() {
                Sum1::Next(none) => match none {},
                Sum1::V0(mut request) => {
                    walk_stream!($w, request, log, 100, false, usize::MAX);
                    (log, Some(request.into_io()))
                }
            },
        }
    }};
}

#[call(sync)]
async fn bidi_in_call<F, A: ReceiverAccess<Family = F>>(io: &mut A, discard: bool) -> Outcome
where
    F: Skip<Count = usize, Metadata = ()> + Read<Error = PacedSliceError, Metadata = ()>,
{
    let (log, back) = bidi_log!(&mut *io, aw, OnAccess, discard);
    match back {
        Some(mut back) => (log, leftover!(back)),
        None => (log, None),
    }
}

fn bidi_on_receiver<F, I: Receiver<Family = F> + Unpin>(
    io: I,
    discard: bool,
) -> (Vec<String>, Option<I>)
where
    F: Skip<Count = usize, Metadata = ()> + Read<Error = PacedSliceError, Metadata = ()>,
{
    bidi_log!(io, ru, OnReceiver, discard)
}

#[test]
fn bidirectional_streams_agree_across_receivers() {
    for discard in [false, true] {
        // A reserved frame, then a request stream of two frames.
        let (log, rest) = agree_start!(
            sync_bidi_in_call_unpin,
            bidi_in_call_unpin,
            bidi_in_call,
            bidi_on_receiver,
            &[0x21, 0x01, 0xaa, 0x01, 0x02, 0xab, 0xcd, 0x00, 0x01, 0xee],
            discard
        );
        assert_eq!(log.last().unwrap(), "again: end");
        assert_eq!(rest, Some(vec![]));
        // An unknown frame before HEADERS is skipped, just like a reserved frame.
        let (log, rest) = agree_start!(
            sync_bidi_in_call_unpin,
            bidi_in_call_unpin,
            bidi_in_call,
            bidi_on_receiver,
            &[0x0a, 0x01, 0xaa, 0x01, 0x01, 0xbb],
            discard
        );
        assert_eq!(log.last().unwrap(), "again: end");
        assert_eq!(rest, Some(vec![]));
        // Only an unknown frame before stream end -> EndedBeforeType.
        let (log, _) = agree_start!(
            sync_bidi_in_call_unpin,
            bidi_in_call_unpin,
            bidi_in_call,
            bidi_on_receiver,
            &[0x0a, 0x01, 0xaa],
            discard
        );
        assert_eq!(log[0], "no stream");
        // Cut starts (including truncated unknown frame), and an empty stream.
        for wire in [
            &[0x40][..],
            &[0x21, 0x02, 0xaa],
            &[0x0a, 0x02, 0xaa],
            &[0x01],
            &[],
        ] {
            agree_start!(
                sync_bidi_in_call_unpin,
                bidi_in_call_unpin,
                bidi_in_call,
                bidi_on_receiver,
                wire,
                discard
            );
        }
    }
}

// Send.

fn assert_send<T: Send>(_: &T) {}

#[test]
fn the_streams_and_their_futures_are_send_when_the_receiver_is() {
    let input = [0x01, 0x01, b'a', 0x00, 0x00];
    let mut io = PacedSlice::dribbling(&input, 1);
    let read = BorrowedFrames::<Parts, RequestStreamKind>::read(&mut io, Role::Server);
    assert_send(&read);
    let mut stream = run(read).0.unwrap().unwrap();
    assert_send(&stream);
    {
        let next = stream.next_frame();
        assert_send(&next);
    }
    {
        let next = stream.next_known_frame();
        assert_send(&next);
    }
    let mut host = PacedSlice::dribbling(&input, 1);
    let start = host.start_server_in_call_unpin(false);
    assert_send(&start);
    drop(start);
    let bidirectional = host.bidi_in_call_unpin(false);
    assert_send(&bidirectional);
    let bidirectional =
        <ReceivedBidirectionalStream<Parts, ClientInitiatedBidirectional, _, ()> as DecodeFrom<
            _,
            OnReceiver,
        >>::decode_from(PacedSlice::dribbling(&input, 1));
    assert_send(&bidirectional);
}

#[test]
fn the_qpack_streams_and_their_reads_are_send_when_the_receiver_is() {
    let input = [0x20];
    // The access held by value.
    let mut encoder = QpackEncoderStream::new(PacedSlice::dribbling(&input, 1));
    assert_send(&encoder);
    {
        let read = encoder.next_instruction::<common::Collected, Vec<u8>, (), _>();
        assert_send(&read);
    }
    // The access held by `&mut`.
    let mut host = PacedSlice::dribbling(&input, 1);
    let mut encoder = QpackEncoderStream::new(&mut host);
    assert_send(&encoder);
    {
        let read = encoder.next_instruction::<common::Collected, Vec<u8>, (), _>();
        assert_send(&read);
    }
    let mut decoder = QpackDecoderStream::new(PacedSlice::dribbling(&input, 1));
    assert_send(&decoder);
    {
        let read = decoder.next_instruction::<(), _>();
        assert_send(&read);
    }
    let mut host = PacedSlice::dribbling(&input, 1);
    let mut decoder = QpackDecoderStream::new(&mut host);
    assert_send(&decoder);
    {
        let read = decoder.next_instruction::<(), _>();
        assert_send(&read);
    }
}

#[test]
fn the_frame_reads_and_writes_are_send_when_the_io_is() {
    let input = [0x07, 0x01, 0x04, b'a', b'b'];
    // The stages of a frame.
    let staged = Frame::<GoawayFrameType, FramePayload<_>, ()>::decode_from(PacedSlice::dribbling(
        &input, 1,
    ));
    assert_send(&staged);
    let mut frame = run(staged).0.unwrap();
    assert_send(&frame);
    {
        let read = frame
            .payload()
            .decode::<Value<VarIntField<GoawayId>, ()>, _>();
        assert_send(&read);
    }
    let mut hosts = (&input[..], Vec::new());
    let call = hosts.frame_futures_unpin();
    assert_send(&call);
    run(call);
    assert_eq!(hosts.1, [0x00, 0x01, 0x04, 0x00, 0x02, b'a', b'b']);
}

#[call(sync)]
async fn frame_futures<R, W, A: ReceiverAccess<Family = R>, B: ReceiverAccess<Family = W>>(
    source: &mut A,
    sink: &mut B,
) where
    R: ReadChunk<Metadata = ()> + nitori_io::ExactLen<Length = usize>,
    W: nitori_io::Write<(), Report: nitori_io::Combine>,
{
    let frame = GoawayFrame::<()>::decode_from(&mut *source)
        .await
        .unwrap_or_else(|_| panic!("a complete frame"));
    let frame = Frame::new(DataFrameType, frame.into_payload())
        .unwrap_or_else(|_| panic!("the payload has a length"));
    frame
        .encode_into(&mut *sink)
        .await
        .unwrap_or_else(|_| panic!("the frame is written"));
    // A frame whose payload is the rest of the source, copied in chunks.
    let chunks = Chunks {
        source: &mut *source,
        chunk_maximum: core::num::NonZeroUsize::MIN,
    };
    let frame = Frame::new_async(DataFrameType, chunks)
        .await
        .unwrap_or_else(|_| panic!("the source has a length"));
    frame
        .encode_into(sink)
        .await
        .unwrap_or_else(|_| panic!("the frame of chunks is written"));
}

#[test]
fn the_control_and_push_streams_and_their_reads_are_send_in_a_call() {
    let mut control = PacedSlice::new(&[0x00, 0x04, 0x00, 0x07, 0x01, 0x04]);
    let call = control.start_client_in_call_unpin(false);
    assert_send(&call);
    let (log, _) = run(call).0;
    assert!(closed(log.last().unwrap()));
    let mut push = PacedSlice::new(&[0x01, 0x01, 0x00, 0x01, b'a']);
    let call = push.start_server_in_call_unpin(false);
    assert_send(&call);
    let (log, _) = run(call).0;
    assert_eq!(log.last().unwrap(), "again: end");
}

#[test]
fn the_control_and_push_streams_and_their_reads_are_send_when_the_receiver_is() {
    // A control stream: SETTINGS, then a GOAWAY.
    let control = [0x00, 0x04, 0x00, 0x07, 0x01, 0x04];
    let start =
        <ReceivedUnidirectionalStream<Parts, ClientInitiatedUnidirectional, _, ()> as DecodeFrom<
            _,
            OnReceiver,
        >>::decode_from(PacedSlice::dribbling(&control, 1));
    assert_send(&start);
    let ReceivedStream::Known(known) = run(start).0.unwrap().transpose() else {
        panic!("a known stream");
    };
    let http3 = known.transpose().extract();
    let Http3UnidirectionalStream::Control(stream) = http3.transpose() else {
        panic!("a control stream");
    };
    let stream = stream.into_stream();
    assert_send(&stream);
    let first = stream.read_first_frame::<OnReceiver, _>();
    assert_send(&first);
    let mut stream = run(first).0.unwrap();
    assert_send(&stream);
    let next = stream.next_frame::<OnReceiver, _>();
    assert_send(&next);

    // A push stream: Push ID 1, then a DATA frame.
    let push = [0x01, 0x01, 0x00, 0x01, b'a'];
    let start =
        <ReceivedUnidirectionalStream<Parts, ServerInitiatedUnidirectional, _, ()> as DecodeFrom<
            _,
            OnReceiver,
        >>::decode_from(PacedSlice::dribbling(&push, 1));
    assert_send(&start);
    let ReceivedStream::Known(known) = run(start).0.unwrap().transpose() else {
        panic!("a known stream");
    };
    let http3 = known.transpose().extract();
    let Http3UnidirectionalStream::Push(stream) = http3.transpose() else {
        panic!("a push stream");
    };
    let stream = stream.into_stream();
    assert_send(&stream);
    let push_id = stream.read_push_id::<OnReceiver, _>();
    assert_send(&push_id);
    let stream = run(push_id).0.unwrap();
    assert_send(&stream);
    let first = stream.read_first_frame::<OnReceiver, _>();
    assert_send(&first);
    let mut frames = run(first).0.unwrap().expect("a frame");
    assert_send(&frames);
    let next = frames.next_frame::<OnReceiver, _>();
    assert_send(&next);
}
