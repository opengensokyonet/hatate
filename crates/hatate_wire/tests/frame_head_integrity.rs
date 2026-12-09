//! The head of a frame is read as one `Whole` value on a source that keeps
//! the record of such values: a read dropped before the first byte of a head
//! leaves the source as it was, one dropped or failing after it leaves the
//! source refusing every read, and the payload of a frame keeps its own
//! record.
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
    stream::{FrameStream, FrameStreamParts, NextFrameError, kind::RequestStreamKind},
    test_support::{BorrowedFrames, RecordedSlice, RecordedSliceError},
};
use nitori_call::OnReceiver;
use nitori_codec::PoisonError;
use nitori_io::Value;
use sakuya_var_int::{VarInt, VarIntField, stream::ReadVarIntError};

type Parts = HList![Part];
type Integer = Value<VarIntField<VarInt>, ()>;
type Frames<'a, 'b> = FrameStream<Parts, RequestStreamKind, &'b mut RecordedSlice<'a>, ()>;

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

async fn open<'a, 'b>(
    source: &'b mut RecordedSlice<'a>,
) -> Result<Option<Frames<'a, 'b>>, ReadFrameHeadError<RecordedSliceError>> {
    BorrowedFrames::<Parts, RequestStreamKind>::read::<OnReceiver, _, _, _>(source, Role::Server)
        .await
}

/// The refusal of the source that a failed read of a head reports.
fn refusal(error: &ReadFrameHeadError<RecordedSliceError>) -> PoisonError {
    let ReadFrameHeadError::Frame {
        source: ReadFrameError::Type { source } | ReadFrameError::Length { source },
    } = error
    else {
        panic!("a failure to read the head: {error:?}");
    };
    let Some(RecordedSliceError::Refused { source }) = source.host_error() else {
        panic!("a refusal of the source: {source:?}");
    };
    *source
}

#[test]
fn a_first_head_dropped_before_its_first_byte_leaves_the_source_as_it_was() {
    // An empty HEADERS frame, and a source that answers `Pending` before each
    // read.
    let mut source = RecordedSlice::dribbling(&[0x01, 0x00], 1);
    drop_after(open(&mut source), 1);
    assert_eq!(source.rest(), [0x01, 0x00]);
    let stream = complete(open(&mut source)).unwrap().expect("a first frame");
    assert_eq!(stream.role(), Role::Server);
}

#[test]
fn a_first_head_dropped_after_a_byte_is_refused_as_midway() {
    let mut source = RecordedSlice::dribbling(&[0x01, 0x00], 1);
    // The Type of a HEADERS frame is read, and the Length is waited for.
    drop_after(open(&mut source), 2);
    assert_eq!(source.rest(), [0x00]);
    let error = complete(open(&mut source)).expect_err("a refusal");
    assert_eq!(refusal(&error), PoisonError::Midway);
    // The byte that is left does not make the head whole again.
    assert_eq!(source.rest(), [0x00]);
    let error = complete(open(&mut source)).expect_err("a refusal");
    assert_eq!(refusal(&error), PoisonError::Midway);
}

#[test]
fn a_first_head_that_is_cut_short_is_refused_as_interrupted() {
    // The Type of a HEADERS frame, and the stream ends.
    let mut source = RecordedSlice::new(&[0x01]);
    let error = complete(open(&mut source)).expect_err("a head cut short");
    assert!(matches!(
        error,
        ReadFrameHeadError::Frame {
            source: ReadFrameError::Length { .. }
        }
    ));
    let error = complete(open(&mut source)).expect_err("a refusal");
    assert_eq!(refusal(&error), PoisonError::Interrupted);
}

#[test]
fn a_stream_that_ends_before_its_first_byte_has_no_head_and_is_not_interrupted() {
    let mut source = RecordedSlice::new(&[]);
    for _ in 0..2 {
        assert!(complete(open(&mut source)).unwrap().is_none());
    }
}

#[test]
fn a_head_that_fails_after_a_byte_of_the_host_is_refused_as_interrupted() {
    // The host fails at the Length of the head.
    let mut source = RecordedSlice::new(&[0x01, 0x00]).failing_at(1);
    let error = complete(open(&mut source)).expect_err("a failure");
    let ReadFrameHeadError::Frame {
        source: ReadFrameError::Length { source: failure },
    } = &error
    else {
        panic!("the Length failed: {error:?}");
    };
    assert_eq!(failure.host_error(), Some(&RecordedSliceError::Failed));
    let error = complete(open(&mut source)).expect_err("a refusal");
    assert_eq!(refusal(&error), PoisonError::Interrupted);
}

/// The stream of an empty HEADERS frame, and what follows.
fn frames_after<'a, 'b>(source: &'b mut RecordedSlice<'a>) -> Frames<'a, 'b> {
    complete(open(source)).unwrap().expect("a first frame")
}

#[test]
fn the_next_head_dropped_after_a_byte_is_refused_by_the_source_not_by_a_mark_of_the_frames() {
    // An empty HEADERS frame, then the Type of another frame and not its
    // Length.
    let mut source = RecordedSlice::dribbling(&[0x01, 0x00, 0x00], 1);
    let mut frames = frames_after(&mut source);
    // The Type is read, and the Length is waited for.
    drop_after(frames.next_frame::<OnReceiver, _>(), 2);
    let error = complete(frames.next_frame::<OnReceiver, _>()).expect_err("a refusal");
    let NextFrameError::Head { source } = error else {
        panic!("the head is refused: {error:?}");
    };
    assert_eq!(refusal(&source), PoisonError::Midway);
}

#[test]
fn the_next_head_dropped_before_a_byte_is_read_again() {
    let mut source = RecordedSlice::dribbling(&[0x01, 0x00, 0x00, 0x00], 1);
    let mut frames = frames_after(&mut source);
    drop_after(frames.next_frame::<OnReceiver, _>(), 1);
    let frame = complete(frames.next_frame::<OnReceiver, _>())
        .unwrap()
        .expect("a next frame");
    assert!(matches!(frame.frame_type(), FrameType::Known(_)));
}

#[test]
fn a_value_dropped_midway_in_a_payload_marks_the_payload_not_the_source() {
    // A HEADERS frame of eight bytes, of which half of a four-byte integer
    // is read; then an empty DATA frame.
    let wire = [
        0x01, 0x08, 0x80, 0x00, 0, 0, 0, 0, 0, 0, // the first frame
        0x00, 0x00, // the next
    ];
    let mut source = RecordedSlice::dribbling(&wire, 1);
    let mut frames = frames_after(&mut source);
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
    // The source is in line: it refuses nothing. The rest of the payload is
    // skipped, which starts the payload's record over, and the next head is
    // read.
    let frame = complete(frames.next_frame::<OnReceiver, _>())
        .unwrap()
        .expect("a next frame");
    assert!(matches!(frame.frame_type(), FrameType::Known(_)));
}

#[test]
fn a_head_whose_type_is_rejected_is_read_whole_and_abandons_the_stream() {
    // SETTINGS is not a frame of a request stream. Its head is read whole, so
    // the source is in line; the stream remembers the rejection.
    let mut source = RecordedSlice::new(&[0x01, 0x00, 0x04, 0x00, 0x00, 0x00]);
    let mut frames = frames_after(&mut source);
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
            Err(NextFrameError::Interrupted)
        ));
    }
    // The source did not refuse: what it has left is read by the stream's
    // parts, which the caller may do as it likes.
    let FrameStreamParts { io, .. } = frames.into_parts();
    assert_eq!(io.rest(), [0x00, 0x00]);
}
