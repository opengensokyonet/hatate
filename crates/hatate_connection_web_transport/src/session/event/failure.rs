use hatate_connection::ReadRequestStreamError;
use iku_capsule::{PayloadError, ReadHeaderError, TypeFieldError};
use iku_web_transport::ReadCloseSessionError;
use nitori_codec::PoisonableError;
use nitori_io::calls::ReadBeError;
use sakuya_var_int::VarInt;
use sakuya_var_int::stream::ReadVarIntError;

use super::NextEventError;

/// How reading a capsule failed, before the session acts on it.
pub(super) enum Failure<E> {
    /// The data stream failed.
    Read(ReadRequestStreamError<E>),
    /// The capsule is malformed or ends the session wrongly: the stream is
    /// reset with H3_MESSAGE_ERROR.
    Malformed(NextEventError<E>),
}

impl<E> Failure<E> {
    fn truncated() -> Self {
        Self::Malformed(NextEventError::Truncated)
    }
}

type FieldError<E> = ReadVarIntError<PoisonableError<ReadRequestStreamError<E>>>;
type HeaderError<E, H> = ReadHeaderError<FieldError<E>, FieldError<E>, TypeFieldError<!>, H>;

impl<E, H> From<HeaderError<E, H>> for Failure<E> {
    fn from(error: HeaderError<E, H>) -> Self {
        let source = match error {
            ReadHeaderError::Type { source } | ReadHeaderError::Length { source } => source,
            ReadHeaderError::InvalidType { .. } => {
                unreachable!("CapsuleType preserves every VarInt")
            }
        };
        match source {
            ReadVarIntError::Incomplete { .. } => Self::truncated(),
            ReadVarIntError::Receiver {
                source: PoisonableError::Host { source },
                ..
            } => Self::Read(source),
            ReadVarIntError::Receiver {
                source: PoisonableError::Refused { .. },
                ..
            } => unreachable!("the event reader never retries an interrupted header"),
        }
    }
}

type ValueError<E> = PayloadError<ReadRequestStreamError<E>, VarInt>;
impl<E> From<ValueError<E>> for Failure<E> {
    fn from(error: ValueError<E>) -> Self {
        match error {
            PayloadError::Truncated { .. } => Self::truncated(),
            PayloadError::Host { source } => Self::Read(source),
            PayloadError::Failed | PayloadError::Interrupted { .. } => {
                unreachable!("a fresh capsule payload is consumed once")
            }
        }
    }
}

impl<E> From<ReadCloseSessionError<ValueError<E>>> for Failure<E> {
    fn from(error: ReadCloseSessionError<ValueError<E>>) -> Self {
        match error {
            ReadCloseSessionError::Code {
                source: ReadBeError::Incomplete { .. },
            }
            | ReadCloseSessionError::MessageIncomplete { .. } => Self::truncated(),
            ReadCloseSessionError::Code {
                source: ReadBeError::Receiver { source, .. },
            }
            | ReadCloseSessionError::MessageReceiver { source, .. } => source.into(),
            ReadCloseSessionError::MessageNotUtf8 { source } => {
                Self::Malformed(NextEventError::CloseMessageNotUtf8 { source })
            }
        }
    }
}
