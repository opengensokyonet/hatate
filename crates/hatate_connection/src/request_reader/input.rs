//! The stream a reader reads: what it has of it, and reading the head of
//! the next frame from it.
use frunk_core::coproduct::Coproduct;
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        FrameType, RequestFrameType,
        codec::{ReadFrameError, ReadFrameHeadError},
        payload::PayloadError,
    },
    stream::NextFrameError,
};
use nitori_call::OnReceiver;

use crate::{
    codeless::{CodelessReadError, StoppedOnDrop},
    quic::QuicLayer,
    state::RequestFrames,
};

/// What a reader has of its stream.
pub(super) enum Input<Y: QuicLayer> {
    /// The receiving end of a client's reader, which has read nothing: the
    /// first frame of the response is yet to be read.
    Unread(StoppedOnDrop<Y::ReceiveStream>),
    /// At the first frame, which was read before the reader was made, or by
    /// its first read, and which the reader has not looked at.
    First(RequestFrames<Y>),
    /// At a frame the reader looked at, or past it.
    Frames(RequestFrames<Y>),
    /// Given up: the reader was stopped, or it failed, or the stream ended,
    /// or the frames were handed over.
    Gone,
}

impl<Y: QuicLayer> Input<Y> {
    /// The frames, if the reader is at some.
    pub(super) const fn frames_mut(&mut self) -> Option<&mut RequestFrames<Y>> {
        match self {
            Self::First(frames) | Self::Frames(frames) => Some(frames),
            Self::Unread(_) | Self::Gone => None,
        }
    }

    /// The frames, giving the stream up; `None` if the reader is not at some.
    pub(super) fn take_frames(&mut self) -> Option<RequestFrames<Y>> {
        match core::mem::replace(self, Self::Gone) {
            Self::First(frames) | Self::Frames(frames) => Some(frames),
            other => {
                *self = other;
                None
            }
        }
    }

    /// The receiving end of the stream, giving the stream up; `None` if the
    /// reader has none.
    pub(super) fn take_io(&mut self) -> Option<StoppedOnDrop<Y::ReceiveStream>> {
        match core::mem::replace(self, Self::Gone) {
            Self::Unread(io) => Some(io),
            Self::First(frames) | Self::Frames(frames) => Some(frames.into_io()),
            other => {
                *self = other;
                None
            }
        }
    }

    /// The frame the reader is at was looked at.
    pub(super) fn looked_at(&mut self) {
        *self = match core::mem::replace(self, Self::Gone) {
            Self::First(frames) => Self::Frames(frames),
            other => other,
        };
    }
}

/// What the next frame of a stream is, of the types this endpoint knows.
pub(super) enum Head {
    /// A DATA frame of that length.
    Data { length: u64 },
    /// A HEADERS frame.
    Headers,
    /// A PUSH_PROMISE frame.
    PushPromise,
    /// The stream ended at a frame boundary.
    End,
}

/// Why the head of the next frame could not be read.
pub(super) enum HeadFailure {
    /// The stream ended inside a frame, or the head of a frame is not valid:
    /// the code of the failure, which fails the connection.
    Code(ErrorCode),
    /// The stream failed.
    Stream,
    /// An earlier read began the head of a frame and did not complete it.
    Interrupted,
}

/// Whether the stream refused the read of a head: a read of it was dropped
/// after a byte, or failed after one, and the stream is out of line.
pub(super) fn head_refused<E>(error: &ReadFrameHeadError<CodelessReadError<E>>) -> bool {
    matches!(
        error,
        ReadFrameHeadError::Frame {
            source: ReadFrameError::Type { source } | ReadFrameError::Length { source },
        } if matches!(source.host_error(), Some(CodelessReadError::Refused(_)))
    )
}

/// Whether the stream refused the read that failed: the read of a head, or
/// of the payload that is skipped before it.
fn refused<E>(error: &NextFrameError<CodelessReadError<E>>) -> bool {
    match error {
        NextFrameError::Head { source } => head_refused(source),
        NextFrameError::Skip {
            source:
                PayloadError::Host {
                    source: CodelessReadError::Refused(_),
                },
        } => true,
        _ => false,
    }
}

/// Reads the head of the next frame of a type this endpoint knows, skipping
/// the reserved and unknown frames. With `current`, the frame the stream is
/// at is the one if it is of a type this endpoint knows.
pub(super) async fn next_head<Y: QuicLayer>(
    frames: &mut RequestFrames<Y>,
    current: bool,
) -> Result<Head, HeadFailure> {
    let current = if current {
        let frame = frames.frame();
        match frame.frame_type() {
            FrameType::Known(frame_type) => Some((frame_type, frame.length().get().get())),
            FrameType::Reserved(_) | FrameType::Unknown(_) => None,
        }
    } else {
        None
    };
    let (frame_type, length) = match current {
        Some(current) => current,
        None => match frames.next_known_frame::<OnReceiver, _>().await {
            Ok(Some(frame)) => match frame.frame_type() {
                FrameType::Known(frame_type) => (frame_type, frame.length().get().get()),
                // invariant: the frame is one of a type the parts know.
                FrameType::Reserved(_) | FrameType::Unknown(_) => {
                    unreachable!("a known frame has a known type")
                }
            },
            Ok(None) => return Ok(Head::End),
            Err(NextFrameError::Interrupted) => {
                return Err(HeadFailure::Interrupted);
            }
            Err(error) if refused(&error) => return Err(HeadFailure::Interrupted),
            Err(error) => {
                return Err(match error.error_code() {
                    Some(code) => HeadFailure::Code(code),
                    None => HeadFailure::Stream,
                });
            }
        },
    };
    Ok(match frame_type {
        Coproduct::Inl(RequestFrameType::Data) => Head::Data { length },
        Coproduct::Inl(RequestFrameType::Headers) => Head::Headers,
        Coproduct::Inl(RequestFrameType::PushPromise) => Head::PushPromise,
        Coproduct::Inr(none) => match none {},
    })
}
