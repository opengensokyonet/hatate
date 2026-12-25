//! The stream a reader reads: what it has of it, and reading the head of
//! the next frame from it.
use crate::protocol::streams::RequestType;
use hatate_wire::{
    frame::{Frame, FrameType, RequestFrameType},
    poisonable::Poisonable,
};

use super::{MessageReader, ReaderError, advance::advance};
use crate::{
    ConnectionComposition, SharedConnection,
    state::{RequestFrames, RequestIo},
};

/// What a reader has of its stream.
pub(super) enum Input<T: ConnectionComposition> {
    /// The receiving end of a client's reader, which has read nothing: the
    /// first frame of the response is yet to be read.
    Unread(Poisonable<RequestIo<T>>),
    /// At the first frame, which was read before the reader was made, or by
    /// its first read, and which the reader has not looked at.
    First(RequestFrames<T>),
    /// At a frame the reader looked at, or past it.
    Frames(RequestFrames<T>),
    /// Given up: the reader was stopped, or it failed, or the stream ended,
    /// or the frames were handed over.
    Gone,
}

impl<T: ConnectionComposition> Input<T> {
    /// The frames, if the reader is at some.
    pub(super) const fn frames_mut(&mut self) -> Option<&mut RequestFrames<T>> {
        match self {
            Self::First(frames) | Self::Frames(frames) => Some(frames),
            Self::Unread(_) | Self::Gone => None,
        }
    }

    /// The receiving end of the stream, giving the stream up; `None` if the
    /// reader has none.
    pub(super) fn take_io(&mut self) -> Option<RequestIo<T>> {
        match core::mem::replace(self, Self::Gone) {
            Self::Unread(io) => Some(io.into_inner()),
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

    /// The frame the reader is at was read up to its head and not given:
    /// the next read gives it, as one read before the reader was made.
    pub(super) fn not_given(&mut self) {
        *self = match core::mem::replace(self, Self::Gone) {
            Self::Frames(frames) => Self::First(frames),
            other => other,
        };
    }
}

/// What the next frame of a stream is, of the types this endpoint knows.
pub(crate) enum Head {
    /// A DATA frame of that length.
    Data { length: u64 },
    /// A HEADERS frame.
    Headers,
    /// A PUSH_PROMISE frame.
    PushPromise,
    /// The stream ended at a frame boundary.
    End,
}

/// Give the first frame if it has not been looked at and is known.
/// Otherwise skip the unread payload and any reserved or unknown frames.
pub(super) async fn next_head<S: SharedConnection>(
    reader: &mut MessageReader<S>,
) -> Result<Head, ReaderError<S>> {
    if let Input::First(frames) = &mut reader.input
        && let Some(head) = known_head(&frames.frame_ref())
    {
        reader.input.looked_at();
        return Ok(head);
    }
    let advanced = reader
        .cancellation
        .unless_aborted(&reader.request, advance::<S>(&mut reader.input))
        .await;
    let advanced = match advanced {
        Ok(advanced) => advanced,
        Err(reason) => return Err(reader.abort(reason)),
    };
    reader.input.looked_at();
    reader.advanced_head(advanced)
}

/// The head of the frame the stream is at, if it is of a type this endpoint
/// knows.
pub(crate) fn known_head<P, M, F: RequestType + Copy>(
    frame: &Frame<FrameType<F>, P, M>,
) -> Option<Head> {
    let (frame_type, length) = match frame.frame_type() {
        FrameType::Known(frame_type) => (frame_type, frame.length().get().get()),
        FrameType::Reserved(_) | FrameType::Unknown(_) => return None,
    };
    Some(match frame_type.into_http() {
        RequestFrameType::Data => Head::Data { length },
        RequestFrameType::Headers => Head::Headers,
        RequestFrameType::PushPromise => Head::PushPromise,
    })
}
