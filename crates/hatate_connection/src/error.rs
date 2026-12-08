//! How a connection ends, and the failures that end it or that a request of
//! the application meets.
use hatate_wire::{
    error_code::ErrorCode,
    frame::{GoawayId, PushId},
};
use hatate_wire_qpack::QpackErrorCode;
use snafu::Snafu;

pub use crate::qpack_table::{DecoderInstructionError, EncoderInstructionError};
use crate::quic::LayerEnd;

/// A critical stream, of which each endpoint opens one and the peer opens at
/// most one ([RFC 9114 §6.2.1], [RFC 9204 §4.2]).
///
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
/// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SingleStreamKind {
    /// The control stream.
    Control,
    /// The QPACK encoder stream.
    QpackEncoder,
    /// The QPACK decoder stream.
    QpackDecoder,
}

/// Why a connection ends with an error ([RFC 9114 §8]): the code it is
/// closed with is [`code`](Self::code).
///
/// The code of a failure of a stream is the one `hatate_wire` and
/// `hatate_wire_qpack` give it; the source of such a failure is not kept,
/// because the connection ends in the call that read it.
///
/// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum ConnectionError {
    /// The start of a unidirectional stream of the peer is not valid.
    #[snafu(display("a unidirectional stream of the peer does not start validly ({code})"))]
    StreamStart {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// The peer opened a second stream of a kind it opens once
    /// ([RFC 9114 §6.2.1]).
    ///
    /// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
    #[snafu(display("the peer opened a second {kind:?} stream"))]
    DuplicateStream {
        /// The kind of stream.
        kind: SingleStreamKind,
    },
    /// The peer opened a push stream or cancelled a push, although this
    /// endpoint sent no MAX_PUSH_ID and promises no push ([RFC 9114 §4.6],
    /// [RFC 9114 §7.2.3]).
    ///
    /// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
    /// [RFC 9114 §7.2.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.3
    #[snafu(display("the peer used a push, and no push is allowed"))]
    PushNotAllowed,
    /// A critical stream this endpoint opened could not be opened or
    /// written: the peer stopped it, or the transport failed it
    /// ([RFC 9114 §6.2.1], [RFC 9204 §4.2]).
    ///
    /// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
    /// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
    #[snafu(display("the {kind:?} stream of this endpoint is closed"))]
    LocalStreamClosed {
        /// The kind of stream.
        kind: SingleStreamKind,
    },
    /// The control stream of the peer failed, or a frame on it is not
    /// valid.
    #[snafu(display("the control stream of the peer failed ({code})"))]
    ControlStream {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// A GOAWAY frame has a larger identifier than an earlier one
    /// ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display("a GOAWAY frame raises the identifier"))]
    GoawayIncreased {
        /// The identifier of the earlier frame.
        previous: GoawayId,
        /// The identifier of the later one.
        received: GoawayId,
    },
    /// A GOAWAY frame of a server names a stream that is not a
    /// client-initiated bidirectional one ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display("a GOAWAY frame names a stream that no client opens a request on"))]
    GoawayNotRequestStream {
        /// The identifier of the frame.
        id: GoawayId,
    },
    /// A MAX_PUSH_ID frame has a smaller identifier than an earlier one
    /// ([RFC 9114 §7.2.7]).
    ///
    /// [RFC 9114 §7.2.7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7
    #[snafu(display("a MAX_PUSH_ID frame lowers the identifier"))]
    MaxPushIdDecreased {
        /// The identifier of the earlier frame.
        previous: PushId,
        /// The identifier of the later one.
        received: PushId,
    },
    /// The peer, a server, opened a bidirectional stream, which HTTP/3 does
    /// not use ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    #[snafu(display("the peer, a server, opened a bidirectional stream"))]
    ServerBidirectionalStream,
    /// The start of a request stream of the peer is not valid: a frame that
    /// is not allowed there, or one cut short ([RFC 9114 §7.1]).
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    #[snafu(display("a request stream of the peer does not start validly ({code})"))]
    RequestStream {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// The first frame of a request stream is not HEADERS ([RFC 9114
    /// §4.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("a request stream of the peer does not start with a HEADERS frame"))]
    RequestWithoutHeaders,
    /// The field section of a request does not decode with the QPACK
    /// state of this endpoint ([RFC 9204 §2.2.3], [RFC 9204 §4.5.1],
    /// [RFC 9204 §4.5.2]).
    ///
    /// [RFC 9204 §2.2.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3
    /// [RFC 9204 §4.5.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.1
    /// [RFC 9204 §4.5.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.2
    #[snafu(display("the field section of a request cannot be decompressed"))]
    FieldSectionDecompression,
    /// The QPACK encoder stream of the peer failed.
    #[snafu(display("the QPACK encoder stream of the peer failed ({code})"))]
    QpackEncoderStream {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// An instruction on the QPACK encoder stream does not fit the dynamic
    /// table ([RFC 9204 §4.3]).
    ///
    /// [RFC 9204 §4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3
    #[snafu(display("the QPACK encoder stream carries an instruction the table cannot take"))]
    QpackEncoderInstruction {
        /// Why the table cannot take it.
        source: EncoderInstructionError,
    },
    /// The QPACK decoder stream of the peer failed.
    #[snafu(display("the QPACK decoder stream of the peer failed ({code})"))]
    QpackDecoderStream {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// An instruction on the QPACK decoder stream refers to what this
    /// endpoint's encoder never sent ([RFC 9204 §4.4]).
    ///
    /// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
    #[snafu(display("the QPACK decoder stream carries an instruction the encoder cannot take"))]
    QpackDecoderInstruction {
        /// Why the encoder cannot take it.
        source: DecoderInstructionError,
    },
}

impl ConnectionError {
    /// The code the connection is closed with.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::StreamStart { code }
            | Self::ControlStream { code }
            | Self::QpackEncoderStream { code }
            | Self::QpackDecoderStream { code }
            | Self::RequestStream { code } => *code,
            Self::ServerBidirectionalStream => ErrorCode::H3_STREAM_CREATION_ERROR,
            Self::RequestWithoutHeaders => ErrorCode::H3_FRAME_UNEXPECTED,
            Self::FieldSectionDecompression => QpackErrorCode::DecompressionFailed.into(),
            Self::DuplicateStream { .. } => ErrorCode::H3_STREAM_CREATION_ERROR,
            Self::LocalStreamClosed { .. } => ErrorCode::H3_CLOSED_CRITICAL_STREAM,
            Self::PushNotAllowed
            | Self::GoawayNotRequestStream { .. }
            | Self::GoawayIncreased { .. }
            | Self::MaxPushIdDecreased { .. } => ErrorCode::H3_ID_ERROR,
            Self::QpackEncoderInstruction { .. } => QpackErrorCode::EncoderStreamError.into(),
            Self::QpackDecoderInstruction { .. } => QpackErrorCode::DecoderStreamError.into(),
        }
    }
}

/// How a connection ended, which is what a [`ConnectionDriver`] completes
/// with ([RFC 9114 §8]).
///
/// [`ConnectionDriver`]: crate::ConnectionDriver
/// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionEnd {
    /// The layer ended before this endpoint closed it, and the connection
    /// with it: the application tells a rejection of 0-RTT data, after which
    /// the connection goes on with a new layer, from a close.
    LayerEnded {
        /// How the layer ended.
        end: LayerEnd,
    },
    /// The connection failed, and this endpoint closed the layer with the
    /// code of the failure.
    Failed {
        /// Why it failed.
        error: ConnectionError,
    },
}

/// Why a GOAWAY frame cannot be sent ([RFC 9114 §5.2]).
///
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum SendGoawayError {
    /// The connection has ended: there is no control stream to send on.
    #[snafu(display("the connection has ended"))]
    ConnectionEnded,
    /// The identifier is larger than that of the GOAWAY frame asked for
    /// before: an endpoint may only lower it ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display("a GOAWAY frame may not raise the identifier"))]
    Increased {
        /// The identifier asked for before.
        previous: GoawayId,
        /// The identifier asked for now.
        requested: GoawayId,
    },
    /// A server names a stream that no client opens a request on: only a
    /// client-initiated bidirectional stream is one ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display(
        "a GOAWAY frame of a server names a stream that no client opens a request on"
    ))]
    NotRequestStream {
        /// The identifier asked for.
        id: GoawayId,
    },
}
