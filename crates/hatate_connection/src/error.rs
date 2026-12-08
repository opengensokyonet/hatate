//! The failures that end a connection.
use hatate_wire::{
    error_code::ErrorCode,
    frame::{GoawayId, PushId},
};
use hatate_wire_qpack::QpackErrorCode;
use snafu::Snafu;

use crate::qpack_table::{DecoderInstructionError, EncoderInstructionError};

/// A stream of which the peer opens at most one ([RFC 9114 §6.2.1],
/// [RFC 9204 §4.2]).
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
            | Self::QpackDecoderStream { code } => *code,
            Self::DuplicateStream { .. } => ErrorCode::H3_STREAM_CREATION_ERROR,
            Self::PushNotAllowed
            | Self::GoawayNotRequestStream { .. }
            | Self::GoawayIncreased { .. }
            | Self::MaxPushIdDecreased { .. } => ErrorCode::H3_ID_ERROR,
            Self::QpackEncoderInstruction { .. } => QpackErrorCode::EncoderStreamError.into(),
            Self::QpackDecoderInstruction { .. } => QpackErrorCode::DecoderStreamError.into(),
        }
    }
}
