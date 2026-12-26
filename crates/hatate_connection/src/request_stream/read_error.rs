//! Why a frame of a request stream could not be read.
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::codec::UnexpectedFrameTypeError,
};
use hatate_wire_qpack::QpackErrorCode;
use snafu::Snafu;

use crate::error::{
    ConnectionEndedError, FieldSectionDecompressionError, FrameOrderError, MalformedMessageError,
    StreamReadError,
};

/// Why [`RequestStreamReader::next_frame`] gave no frame, or why a read of
/// the content failed, from a [`DataPayload`](crate::DataPayload) or a
/// [`DataStreamReader`](crate::DataStreamReader).
///
/// What is wrong with the message or with the connection is that of the peer;
/// the read that found it has told the peer: the connection failed with a
/// code ([`UnexpectedFrame`](Self::UnexpectedFrame),
/// [`Truncated`](Self::Truncated),
/// [`UnexpectedFrameType`](Self::UnexpectedFrameType),
/// [`PushNotAllowed`](Self::PushNotAllowed),
/// [`Decompression`](Self::Decompression),
/// [`TooManyBlockedStreams`](Self::TooManyBlockedStreams)), or the receiving
/// end of the stream was stopped with H3_MESSAGE_ERROR
/// ([`Malformed`](Self::Malformed)). The stream ending before the head of the
/// message is complete ([`Incomplete`](Self::Incomplete)) tells the peer
/// nothing: it is the application that decides what to do with the sending
/// end. The reader reads no more after any of
/// them: a later read fails with [`Failed`](Self::Failed).
///
/// [`ErrorCodeOf::error_code`] gives the code of the failure of the
/// connection or of the stream the error stands for, if it has one.
///
/// `E` is the failure of the layer's receiving end of the stream
/// ([`ReceiveError`](crate::quic::ReceiveError)): it is the source of
/// [`Stream`](Self::Stream), with the code of the peer's RESET_STREAM in it.
///
/// [`RequestStreamReader::next_frame`]: crate::RequestStreamReader::next_frame
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadRequestStreamError<E> {
    /// The receiving end of the stream failed: the peer reset it
    /// ([RFC 9000 §3.2]), or the transport failed it, and the connection has
    /// not ended. The source has the failure of the layer, and with it the
    /// code of the peer's RESET_STREAM.
    ///
    /// [RFC 9000 §3.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2
    #[snafu(transparent)]
    Stream {
        /// What failed.
        source: StreamReadError<E>,
    },
    /// A frame is cut short by the end of the stream: it ended inside the
    /// head of a frame, or before the payload was complete ([RFC 9114
    /// §7.1]). The connection fails with H3_FRAME_ERROR.
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    #[snafu(display("a frame of the stream is cut short by the end of the stream"))]
    Truncated,
    /// A frame is of a type that may not arrive on this stream: a type of
    /// HTTP/2, one that another kind of stream carries, or one that this
    /// role does not receive ([RFC 9114 §7.2]). The connection fails with the
    /// code of the source, which is H3_FRAME_UNEXPECTED.
    ///
    /// [RFC 9114 §7.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2
    #[snafu(display("a frame of the stream is of a type that is not allowed on it"))]
    UnexpectedFrameType {
        /// Why the type may not arrive.
        source: UnexpectedFrameTypeError,
    },
    /// A frame comes where the order of the frames of a message does not
    /// allow it ([RFC 9114 §4.1]): DATA before the head, or a frame after the
    /// trailers, or any known frame but DATA in a tunnel ([RFC 9114 §4.4]). The
    /// connection fails with H3_FRAME_UNEXPECTED; the source says which rule it
    /// is.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    #[snafu(display("a frame comes out of order"))]
    UnexpectedFrame {
        /// The rule of the order of frames that the peer broke, which is the
        /// failure of the connection.
        source: FrameOrderError,
    },
    /// A PUSH_PROMISE frame comes outside a tunnel, and this endpoint allows no
    /// push ([RFC 9114 §4.6], [RFC 9114 §7.2.5]): the connection fails with
    /// H3_ID_ERROR.
    ///
    /// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
    /// [RFC 9114 §7.2.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
    #[snafu(display("a PUSH_PROMISE frame comes, and no push is allowed"))]
    PushNotAllowed,
    /// The message is malformed ([RFC 9114 §4.1.2]): its head, its trailers or
    /// the length of its content break a rule of HTTP/3. The receiving end of
    /// the stream is stopped with H3_MESSAGE_ERROR.
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    #[snafu(display("the message is malformed"))]
    Malformed {
        /// The rule it breaks.
        source: MalformedMessageError,
    },
    /// A field section cannot be decompressed with the QPACK state of this
    /// endpoint ([RFC 9204 §2.2.3]): the connection fails with
    /// QPACK_DECOMPRESSION_FAILED.
    ///
    /// [RFC 9204 §2.2.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3
    #[snafu(display("a field section cannot be decompressed"))]
    Decompression {
        /// Why it cannot.
        source: FieldSectionDecompressionError,
    },
    /// More streams are blocked on the QPACK dynamic table than the peer's
    /// encoder may leave blocked ([RFC 9204 §2.1.2]): the connection fails
    /// with QPACK_DECOMPRESSION_FAILED.
    ///
    /// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
    #[snafu(display("more streams are blocked on the QPACK dynamic table than allowed"))]
    TooManyBlockedStreams,
    /// The connection has ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// The stream ended at a frame boundary before the head of the message was
    /// complete: before any frame of a request, or before the final response
    /// (informational responses alone do not complete it) ([RFC 9114 §4.1]).
    /// The reader reads no more.
    ///
    /// Nothing is sent to the peer: the receiving end of the stream is already
    /// at its end, and the sending end of the same stream is not touched. The
    /// application decides what the sending end does; a server SHOULD abort
    /// the response with H3_REQUEST_INCOMPLETE ([RFC 9114 §4.1]), which is the
    /// code of this error.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("the stream ended before the head of the message"))]
    Incomplete,
    /// An earlier read was dropped before it completed, in the middle of a
    /// field section or of a frame head: the reader is abandoned, and reads
    /// no more.
    #[snafu(display("an earlier read was dropped before it completed"))]
    Interrupted,
    /// An earlier read failed, or the reader was stopped, and it reads no
    /// more.
    #[snafu(display("an earlier read failed, or the reader was stopped"))]
    Failed,
    /// This request has no HTTP datagram semantics, but a datagram arrived
    /// while its receiving direction was open ([RFC 9297 §2]). The connection
    /// finds that from the head of a request that is not an extended CONNECT,
    /// unless the application answers for its datagrams. Of an extended CONNECT
    /// request only the application says so. No response decides it.
    /// Finding it after a datagram came aborts the request as a later arrival
    /// does. The connection then requests that the peer stop sending with
    /// H3_DATAGRAM_ERROR at once if the receiving direction is open, whoever
    /// holds it, and wakes a read that waits. It aborts the opposite direction
    /// the same way.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    #[snafu(display("an HTTP datagram came for a request without datagram semantics"))]
    DatagramWithoutSemantics,
    /// A protocol part aborted the stream because the peer did not keep to
    /// the flow control of a WebTransport session. The connection then
    /// requests that the peer stop sending with
    /// [`WT_FLOW_CONTROL_ERROR`](hatate_wire_web_transport::WT_FLOW_CONTROL_ERROR)
    /// at once if the receiving direction is open, whoever holds it.
    #[snafu(display("the stream was aborted for a WebTransport flow control error"))]
    WtFlowControl,
}

/// The code of the failure of the connection or of the stream that the error
/// stands for, or the one the application may reset the sending end of the
/// stream with ([`Incomplete`](ReadRequestStreamError::Incomplete)); none for
/// a failure of the stream itself, a connection that ended, and a reader that
/// reads no more.
impl<E> ReadRequestStreamError<E> {
    pub(crate) fn aborted(reason: crate::protocol::RequestAbort) -> Self {
        match reason {
            crate::protocol::RequestAbort::DatagramWithoutSemantics => {
                Self::DatagramWithoutSemantics
            }
            crate::protocol::RequestAbort::WtFlowControl => Self::WtFlowControl,
        }
    }
}

impl<E> ErrorCodeOf<ErrorCode> for ReadRequestStreamError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Truncated => Some(ErrorCode::H3_FRAME_ERROR),
            Self::UnexpectedFrameType { source } => source.error_code(),
            Self::UnexpectedFrame { .. } => Some(ErrorCode::H3_FRAME_UNEXPECTED),
            Self::PushNotAllowed => Some(ErrorCode::H3_ID_ERROR),
            Self::Incomplete => Some(ErrorCode::H3_REQUEST_INCOMPLETE),
            Self::DatagramWithoutSemantics => Some(hatate_wire_datagram::H3_DATAGRAM_ERROR),
            Self::WtFlowControl => Some(hatate_wire_web_transport::WT_FLOW_CONTROL_ERROR),
            Self::Malformed { .. } => Some(ErrorCode::H3_MESSAGE_ERROR),
            Self::Decompression { .. } | Self::TooManyBlockedStreams => {
                Some(QpackErrorCode::DecompressionFailed.into())
            }
            Self::Stream { .. }
            | Self::ConnectionEnded { .. }
            | Self::Interrupted
            | Self::Failed => None,
        }
    }
}
