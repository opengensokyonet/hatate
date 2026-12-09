//! Why a frame of a request stream could not be read.
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use hatate_wire_qpack::QpackErrorCode;
use snafu::Snafu;

use crate::error::{
    ConnectionEndedError, ConnectionError, FieldSectionDecompressionError, MalformedMessageError,
    StreamReadError,
};

/// Why [`RequestStreamReader::next_frame`] gave no frame.
///
/// What is wrong with the message or with the connection is that of the peer;
/// the read that found it has told the peer: the connection failed with a
/// code ([`UnexpectedFrame`](Self::UnexpectedFrame),
/// [`Frame`](Self::Frame), [`PushNotAllowed`](Self::PushNotAllowed),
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
/// [`RequestStreamReader::next_frame`]: crate::RequestStreamReader::next_frame
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadRequestStreamError {
    /// The receiving end of the stream failed: the peer reset it
    /// ([RFC 9000 §3.2]), or the transport failed it, and the connection has
    /// not ended.
    ///
    /// [RFC 9000 §3.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2
    #[snafu(transparent)]
    Stream {
        /// What failed.
        source: StreamReadError,
    },
    /// A frame is cut short by the end of the stream, or the head of a frame
    /// is not valid or not allowed on this stream ([RFC 9114 §7.1],
    /// [RFC 9114 §7.2]): the connection fails with the code.
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    /// [RFC 9114 §7.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2
    #[snafu(display("a frame of the stream is not valid ({code})"))]
    Frame {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// A frame comes where the order of the frames of a message does not
    /// allow it ([RFC 9114 §4.1]): DATA before the head, or a frame after the
    /// trailers, or HEADERS in a tunnel ([RFC 9114 §4.4]). The connection
    /// fails with H3_FRAME_UNEXPECTED; the source says which rule it is.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    #[snafu(display("a frame comes out of order"))]
    UnexpectedFrame {
        /// The rule of the order of frames that the peer broke, which is the
        /// failure of the connection.
        source: ConnectionError,
    },
    /// A PUSH_PROMISE frame comes, and this endpoint allows no push
    /// ([RFC 9114 §4.6], [RFC 9114 §7.2.5]): the connection fails with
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
}

/// The code of the failure of the connection or of the stream that the error
/// stands for, or the one the application may reset the sending end of the
/// stream with ([`Incomplete`](ReadRequestStreamError::Incomplete)); none for
/// a failure of the stream itself, a connection that ended, and a reader that
/// reads no more.
impl ErrorCodeOf<ErrorCode> for ReadRequestStreamError {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Frame { code } => Some(*code),
            Self::UnexpectedFrame { source } => Some(source.code()),
            Self::PushNotAllowed => Some(ErrorCode::H3_ID_ERROR),
            Self::Incomplete => Some(ErrorCode::H3_REQUEST_INCOMPLETE),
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
