//! What a reader gives up: the receiving end of its stream, which the
//! connection no longer reads.
use hatate_wire::stream::{FrameStream, kind::RequestStreamKind};

use crate::peer::Parts;

/// The receiving end of a request stream that its reader gave up
/// ([`RequestStreamReader::into_stream`](crate::RequestStreamReader::into_stream)), over the stream `R` of the QUIC
/// layer.
#[expect(
    clippy::large_enum_variant,
    reason = "the application matches it as soon as it is given; boxing the frames would allocate for each"
)]
pub enum ReleasedReceiveStream<R> {
    /// The reader had read nothing: the stream as the layer gave it.
    Unread(R),
    /// The reader was at a frame: the frames of the stream, read from the
    /// next head on with the poison state the heads are read on.
    Frames(FrameStream<Parts, RequestStreamKind, R, ()>),
}
