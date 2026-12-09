//! What a read of a request stream found wrong, before the reader decides
//! what it does about it: the peer broke a rule that fails the connection
//! ([`Breach`]), or the read itself failed ([`Fault`]).
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        codec::{ReadFrameError, ReadFrameHeadError, UnexpectedFrameTypeError},
        payload::PayloadError,
    },
    stream::{NextFrameError, ReadFirstFrameError},
};
use sakuya_var_int::stream::ReadVarIntError;

use super::ReadRequestStreamError;
use crate::{
    error::{ConnectionError, FieldSectionDecompressionError, FrameOrderError, StreamReadError},
    quic::ReceiveError,
};

/// A rule of HTTP/3 that the peer broke on a request stream, and that fails
/// the connection: the one place that says which failure of the connection
/// and which error of the reader each rule stands for.
pub(super) enum Breach {
    /// A frame is cut short by the end of the stream ([RFC 9114 §7.1]).
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    Truncated,
    /// A frame is of a type that may not arrive ([RFC 9114 §7.2]).
    ///
    /// [RFC 9114 §7.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2
    UnexpectedFrameType(UnexpectedFrameTypeError),
    /// A frame comes out of order ([RFC 9114 §4.1], [RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    FrameOrder(FrameOrderError),
    /// A PUSH_PROMISE frame comes, and no push is allowed.
    PushNotAllowed,
    /// A field section cannot be decompressed.
    Decompression(FieldSectionDecompressionError),
    /// More streams are blocked on the dynamic table than allowed.
    TooManyBlockedStreams {
        /// The number of blocked streams the setting allows.
        maximum: usize,
    },
}

impl Breach {
    /// The failure of the connection: it carries the code, and not the
    /// failure of the stream.
    pub(super) fn connection_error(&self) -> ConnectionError {
        match self {
            Self::Truncated => ConnectionError::RequestStream {
                code: ErrorCode::H3_FRAME_ERROR,
            },
            Self::UnexpectedFrameType(source) => ConnectionError::RequestStream {
                // The code of an unexpected frame type is always given.
                code: source
                    .error_code()
                    .unwrap_or(ErrorCode::H3_FRAME_UNEXPECTED),
            },
            Self::FrameOrder(source) => ConnectionError::FrameOrder { source: *source },
            Self::PushNotAllowed => ConnectionError::PushNotAllowed,
            Self::Decompression(source) => ConnectionError::FieldSectionDecompression {
                source: source.clone(),
            },
            Self::TooManyBlockedStreams { maximum } => {
                ConnectionError::TooManyBlockedStreams { maximum: *maximum }
            }
        }
    }

    /// The error the reader gives for it.
    pub(super) fn into_error<E>(self) -> ReadRequestStreamError<E> {
        match self {
            Self::Truncated => ReadRequestStreamError::Truncated,
            Self::UnexpectedFrameType(source) => {
                ReadRequestStreamError::UnexpectedFrameType { source }
            }
            Self::FrameOrder(source) => ReadRequestStreamError::UnexpectedFrame { source },
            Self::PushNotAllowed => ReadRequestStreamError::PushNotAllowed,
            Self::Decompression(source) => ReadRequestStreamError::Decompression { source },
            Self::TooManyBlockedStreams { .. } => ReadRequestStreamError::TooManyBlockedStreams,
        }
    }
}

/// Why a read of the stream failed, with the failure of the stream kept: `H`
/// is the failure of the stream the reader reads ([`StreamReadError`] of the
/// layer's), which the application gets as the source.
///
/// [`StreamReadError`]: crate::error::StreamReadError
pub(super) enum Fault<H> {
    /// The peer broke a rule that fails the connection.
    Breach(Breach),
    /// The stream failed.
    Stream(H),
    /// An earlier read began a head, or a value of a payload, and did not
    /// complete it: the stream refuses the read.
    Interrupted,
    /// An earlier read of the payload failed, which was reported then.
    Failed,
}

/// The fault of a read of a stream of the layer `Y`.
pub(super) type StreamFault<Y> = Fault<StreamReadError<ReceiveError<Y>>>;

impl<H> From<Breach> for Fault<H> {
    fn from(breach: Breach) -> Self {
        Self::Breach(breach)
    }
}

/// A stream that ends inside a payload is a frame cut short.
impl<H> From<PayloadError<H>> for Fault<H> {
    fn from(error: PayloadError<H>) -> Self {
        match error {
            PayloadError::Truncated { .. } => Self::Breach(Breach::Truncated),
            PayloadError::Host { source } => Self::Stream(source),
            PayloadError::Failed => Self::Failed,
            PayloadError::Interrupted { .. } => Self::Interrupted,
        }
    }
}

/// An integer that the stream ends inside is a frame cut short; a stream that
/// ends before its first byte is the end of the frames at a boundary, which a
/// frame stream does not report as a failure.
impl<H> From<ReadVarIntError<H>> for Fault<H> {
    fn from(error: ReadVarIntError<H>) -> Self {
        match error {
            ReadVarIntError::Incomplete { .. } => Self::Breach(Breach::Truncated),
            ReadVarIntError::Receiver { source, .. } => Self::Stream(source),
        }
    }
}

impl<H> From<ReadFrameHeadError<H>> for Fault<H> {
    fn from(error: ReadFrameHeadError<H>) -> Self {
        match error {
            ReadFrameHeadError::Frame {
                source: ReadFrameError::Type { source } | ReadFrameError::Length { source },
            } => source.into(),
            ReadFrameHeadError::Unexpected { source } => {
                Self::Breach(Breach::UnexpectedFrameType(source))
            }
        }
    }
}

impl<H> From<NextFrameError<H>> for Fault<H> {
    fn from(error: NextFrameError<H>) -> Self {
        match error {
            NextFrameError::Skip { source } => source.into(),
            NextFrameError::Head { source } => source.into(),
            NextFrameError::Refused { .. } | NextFrameError::Rejected => Self::Interrupted,
        }
    }
}

impl<H> From<ReadFirstFrameError<H>> for Fault<H> {
    fn from(error: ReadFirstFrameError<H>) -> Self {
        match error {
            ReadFirstFrameError::Head { source } => source.into(),
            ReadFirstFrameError::Refused { .. } => Self::Interrupted,
        }
    }
}
