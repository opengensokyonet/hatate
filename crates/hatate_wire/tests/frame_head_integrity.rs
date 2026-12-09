//! The head of a frame is read as one `Whole` value on the poison state the stream
//! keeps ([`Poisonable`]): a read dropped before the first byte of a head leaves
//! the IO as it was, one dropped or failing after it leaves the poison state
//! refusing every read, and the payload of a frame keeps its own poison state.
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use frunk_core::HList;
use hatate_wire::{
    Part, Role,
    frame::{
        FrameType,
        codec::{ReadFrameError, ReadFrameHeadError, UnexpectedFrameTypeError},
        payload::PayloadError,
    },
    poisonable::Poisonable,
    stream::{
        FrameStream, FrameStreamParts, FrameStreamState, NextFrameError, ReadFirstFrameError,
        kind::RequestStreamKind,
    },
    test_support::{PacedSlice, PacedSliceError},
};
use nitori_call::OnReceiver;
use nitori_codec::PoisonError;
use nitori_io::Value;
use sakuya_var_int::{VarInt, VarIntField, stream::ReadVarIntError};

type Parts = HList![Part];
type Integer = Value<VarIntField<VarInt>, ()>;
type Frames<'a> = FrameStream<Parts, RequestStreamKind, PacedSlice<'a>, ()>;
type Source<'a> = Poisonable<PacedSlice<'a>>;

/// Polls `future` once, as a task that is woken by nobody.
fn poll_once<F: Future>(future: &mut core::pin::Pin<&mut F>) -> Poll<F::Output> {
    future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}

/// Polls `future` until it completes; a source that dribbles answers
/// `Pending` before each read.
fn complete<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    for _ in 0..1000 {
        if let Poll::Ready(output) = poll_once(&mut future) {
            return output;
        }
    }
    panic!("the future does not complete");
}

/// Polls `future` `polls` times, which it does not complete in, and drops it.
fn drop_after<F: Future>(future: F, polls: usize) {
    let mut future = pin!(future);
    for _ in 0..polls {
        assert!(poll_once(&mut future).is_pending(), "the future is pending");
    }
}

/// Reads the first head on the poisonable source the caller keeps.
async fn open<'a>(
    source: &mut Source<'a>,
) -> Result<
    Option<FrameStreamState<Parts, RequestStreamKind, ()>>,
    ReadFirstFrameError<PacedSliceError>,
> {
    FrameStream::<Parts, RequestStreamKind, PacedSlice<'a>, ()>::read::<OnReceiver, _>(
        source,
        Role::Server,
    )
    .await
}

/// The refusal of the poison state that reading the first head reports.
fn refusal(error: &ReadFirstFrameError<PacedSliceError>) -> PoisonError {
    let ReadFirstFrameError::Refused { source } = error else {
        panic!("a refusal of the poison state: {error:?}");
    };
    *source
}

#[test]
fn a_first_head_dropped_before_its_first_byte_leaves_the_source_as_it_was() {
    // An empty HEADERS frame, and a source that answers `Pending` before each
    // read.
    let mut source = Poisonable::new(PacedSlice::dribbling(&[0x01, 0x00], 1));
    drop_after(open(&mut source), 1);
    assert_eq!(source.get_mut().rest(), [0x01, 0x00]);
    let state = complete(open(&mut source)).unwrap().expect("a first frame");
    let stream = FrameStream::from_parts(FrameStreamParts { io: source, state });
    assert_eq!(stream.role(), Role::Server);
}

#[test]
fn a_first_head_dropped_after_a_byte_is_refused_as_midway() {
    let mut source = Poisonable::new(PacedSlice::dribbling(&[0x01, 0x00], 1));
    // The Type of a HEADERS frame is read, and the Length is waited for.
    drop_after(open(&mut source), 2);
    assert_eq!(source.get_mut().rest(), [0x00]);
    let error = complete(open(&mut source)).expect_err("a refusal");
    assert_eq!(refusal(&error), PoisonError::Midway);
    // The byte that is left does not make the head whole again.
    assert_eq!(source.get_mut().rest(), [0x00]);
    let error = complete(open(&mut source)).expect_err("a refusal");
    assert_eq!(refusal(&error), PoisonError::Midway);
}

#[test]
fn a_first_head_that_is_cut_short_is_refused_as_interrupted() {
    // The Type of a HEADERS frame, and the stream ends.
    let mut source = Poisonable::new(PacedSlice::new(&[0x01]));
    let error = complete(open(&mut source)).expect_err("a head cut short");
    assert!(matches!(
        error,
        ReadFirstFrameError::Head {
            source: ReadFrameHeadError::Frame {
                source: ReadFrameError::Length { .. }
            }
        }
    ));
    let error = complete(open(&mut source)).expect_err("a refusal");
    assert_eq!(refusal(&error), PoisonError::Interrupted);
}

#[test]
fn a_stream_that_ends_before_its_first_byte_has_no_head_and_is_not_interrupted() {
    let mut source = Poisonable::new(PacedSlice::new(&[]));
    for _ in 0..2 {
        assert!(complete(open(&mut source)).unwrap().is_none());
    }
}

#[test]
fn a_head_that_fails_after_a_byte_of_the_host_is_refused_as_interrupted() {
    // The host fails at the Length of the head.
    let mut source = Poisonable::new(PacedSlice::new(&[0x01, 0x00]).failing_at(1));
    let error = complete(open(&mut source)).expect_err("a failure");
    let ReadFirstFrameError::Head {
        source:
            ReadFrameHeadError::Frame {
                source: ReadFrameError::Length { source: failure },
            },
    } = &error
    else {
        panic!("the Length failed: {error:?}");
    };
    assert_eq!(failure.host_error(), Some(&PacedSliceError::Failed));
    let error = complete(open(&mut source)).expect_err("a refusal");
    assert_eq!(refusal(&error), PoisonError::Interrupted);
}

/// The stream of an empty HEADERS frame, and what follows.
fn frames_after(bytes: &[u8], chunk: usize) -> Frames<'_> {
    let mut source = Poisonable::new(PacedSlice::dribbling(bytes, chunk));
    let state = complete(open(&mut source)).unwrap().expect("a first frame");
    FrameStream::from_parts(FrameStreamParts { io: source, state })
}

#[test]
fn the_next_head_dropped_after_a_byte_is_refused_by_the_stream_with_a_variant_of_its_own() {
    // An empty HEADERS frame, then the Type of another frame and not its
    // Length.
    let mut frames = frames_after(&[0x01, 0x00, 0x00], 1);
    // The Type is read, and the Length is waited for.
    drop_after(frames.next_frame::<OnReceiver, _>(), 2);
    let error = complete(frames.next_frame::<OnReceiver, _>()).expect_err("a refusal");
    let NextFrameError::Refused { source } = error else {
        panic!("the head is refused: {error:?}");
    };
    assert_eq!(source, PoisonError::Midway);
}

#[test]
fn the_next_head_cut_short_by_the_host_is_refused_the_next_time() {
    // An empty HEADERS frame, then the Type of another frame and the stream
    // ends.
    let mut frames = frames_after(&[0x01, 0x00, 0x00], 1);
    let error = complete(frames.next_frame::<OnReceiver, _>()).expect_err("a head cut short");
    assert!(
        matches!(
            error,
            NextFrameError::Head {
                source: ReadFrameHeadError::Frame {
                    source: ReadFrameError::Length { .. }
                }
            }
        ),
        "{error:?}"
    );
    let error = complete(frames.next_frame::<OnReceiver, _>()).expect_err("a refusal");
    assert!(
        matches!(
            error,
            NextFrameError::Refused {
                source: PoisonError::Interrupted
            }
        ),
        "{error:?}"
    );
}

#[test]
fn the_next_head_dropped_before_a_byte_is_read_again() {
    let mut frames = frames_after(&[0x01, 0x00, 0x00, 0x00], 1);
    drop_after(frames.next_frame::<OnReceiver, _>(), 1);
    let frame = complete(frames.next_frame::<OnReceiver, _>())
        .unwrap()
        .expect("a next frame");
    assert!(matches!(frame.frame_type(), FrameType::Known(_)));
}

#[test]
fn a_value_dropped_midway_in_a_payload_marks_the_payload_not_the_stream() {
    // A HEADERS frame of eight bytes, of which half of a four-byte integer
    // is read; then an empty DATA frame.
    let wire = [
        0x01, 0x08, 0x80, 0x00, 0, 0, 0, 0, 0, 0, // the first frame
        0x00, 0x00, // the next
    ];
    let mut frames = frames_after(&wire, 1);
    {
        let mut payload = frames.frame().into_payload();
        // The first byte of the integer is read, and the second is waited for.
        drop_after(payload.decode::<Integer, OnReceiver>(), 2);
        // The payload refuses its own reads: the value is midway on it.
        let error = complete(payload.decode::<Integer, OnReceiver>()).expect_err("a refusal");
        assert!(
            matches!(
                error,
                ReadVarIntError::Receiver {
                    source: PayloadError::Interrupted {
                        source: PoisonError::Midway
                    },
                    ..
                }
            ),
            "{error:?}"
        );
    }
    // The stream's poison state is clean: it refuses nothing. The rest of the
    // payload is skipped, which starts the payload's poison state over, and the
    // next head is read.
    let frame = complete(frames.next_frame::<OnReceiver, _>())
        .unwrap()
        .expect("a next frame");
    assert!(matches!(frame.frame_type(), FrameType::Known(_)));
}

#[test]
fn a_head_whose_type_is_rejected_is_read_whole_and_abandons_the_stream() {
    // SETTINGS is not a frame of a request stream. Its head is read whole, so
    // the poison state is in line; the stream remembers the rejection.
    let mut frames = frames_after(&[0x01, 0x00, 0x04, 0x00, 0x00, 0x00], 1);
    let error = complete(frames.next_frame::<OnReceiver, _>()).expect_err("a rejection");
    assert!(
        matches!(
            error,
            NextFrameError::Head {
                source: ReadFrameHeadError::Unexpected {
                    source: UnexpectedFrameTypeError::NotAllowedOnStream { .. }
                }
            }
        ),
        "{error:?}"
    );
    for _ in 0..2 {
        assert!(matches!(
            complete(frames.next_frame::<OnReceiver, _>()),
            Err(NextFrameError::Rejected)
        ));
    }
    // The poison state did not refuse: what is left is read by whoever takes the IO.
    let FrameStreamParts { mut io, .. } = frames.into_parts();
    assert!(io.check().is_ok());
    assert_eq!(io.get_mut().rest(), [0x00, 0x00]);
}

fn assert_send<T: Send>(_: &T) {}

#[test]
fn the_reads_of_heads_are_send_when_the_io_is() {
    let mut source = Poisonable::new(PacedSlice::new(&[0x01, 0x00, 0x00, 0x00]));
    assert_send(&source);
    assert_send(&open(&mut source));
    let mut frames = frames_after(&[0x01, 0x00, 0x00, 0x00], 1);
    assert_send(&frames);
    assert_send(&frames.next_frame::<OnReceiver, _>());
    assert_send(&frames.next_known_frame::<OnReceiver, _>());
}
