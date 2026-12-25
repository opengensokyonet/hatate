//! What the frame that a stream is at is to the message.
use hatate_wire::frame::{Frame, FrameType, RequestFrameType};

use crate::protocol::streams::RequestType;

/// What the next frame of a stream is, of the types this endpoint knows.
pub(super) enum Head {
    /// A DATA frame of that length.
    Data { length: u64 },
    /// A HEADERS frame.
    Headers,
    /// A PUSH_PROMISE frame.
    PushPromise,
}

/// The head of the frame the stream is at, if it is of a type this endpoint
/// knows.
pub(super) fn known_head<P, M, F: RequestType + Copy>(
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
