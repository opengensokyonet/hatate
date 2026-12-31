//! Writing a capsule whose type the HTTP/3 session leaves to its host.

use super::{
    RequestStreamRole, SendErrorOf, SessionCapsuleType, SessionWriter, TerminatedSessionError,
    WebTransportConnection,
};
use crate::SessionStorage;
use hatate_connection::{Data, HttpSendSource, WriteRequestStreamError};
use iku_capsule::{Capsule, CapsuleHeader, CapsuleType, TlvOutput};
use nitori_call::ReceiverSlot;
use nitori_codec::EncodeInto;
use nitori_io::{KnownLen, Value};
use sakuya_var_int::{OutOfRangeError, VarInt, VarIntField, VarIntWidthError};
use snafu::{ResultExt as _, Snafu};

/// Why the writer could not send an application capsule. `W` is the
/// sending end's error and `E` is the error of the complete capsule encoder.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum WriteCapsuleError<W, E> {
    /// The session has ended.
    #[snafu(transparent)]
    Terminated {
        /// The cause.
        source: TerminatedSessionError,
    },
    /// The application supplied a type that the session handles itself.
    #[snafu(display("capsule type {capsule_type} is handled by the session"))]
    SessionType {
        /// The number, regardless of its encoding width.
        capsule_type: CapsuleType,
    },
    /// The application's type conversion no longer fits the original width.
    #[snafu(display("capsule type no longer fits its encoding"))]
    TypeWidth {
        /// The current number and the field width.
        source: VarIntWidthError,
    },
    /// The complete capsule, including its header, is too long for DATA.
    #[snafu(display("capsule does not fit in a DATA frame"))]
    TooLong {
        /// The total length that did not fit.
        source: OutOfRangeError<u128>,
    },
    /// The writer took the capsule but could not complete its DATA frame.
    #[snafu(display("could not write the application capsule"))]
    Write {
        /// The original write or encoding error.
        source: WriteRequestStreamError<W, !, E>,
    },
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>>
    SessionWriter<S, R, Y>
{
    /// Sends one application capsule in a DATA frame and returns the
    /// capsule encoder's header report and payload output.
    ///
    /// Use [`Self::request_drain`] and [`Self::close`] for the session's own
    /// notifications. The host is responsible for the semantics of other
    /// extensions, including whether it may forward a DATAGRAM capsule
    /// (RFC 9297 §3.5). HTTP capsules are an implementation detail of
    /// WebTransport over HTTP/3 (draft-ietf-webtrans-http3-17 §4).
    ///
    /// The input is consumed even on error. Pass borrowed payload data to
    /// retain it. A pending write holds no loan of the session tree.
    ///
    /// # Cancellation
    ///
    /// Only cancellation after the first DATA byte terminates the session.
    ///
    /// # Errors
    ///
    /// A session-owned type, a changed width or an excessive length is
    /// rejected before taking the write turn. Failure after taking it
    /// terminates the session and returns the original error. For example,
    /// an encoder copying a value from this session can return that read's
    /// error even though the read has already ended the session.
    pub async fn write_capsule<T, P, M, H, O, E>(
        &mut self,
        capsule: Capsule<T, P, M>,
    ) -> Result<TlvOutput<H, O>, WriteCapsuleError<SendErrorOf<S>, E>>
    where
        T: Copy + Into<VarInt>,
        Data<Capsule<CapsuleType, P, M>>: for<'s> EncodeInto<
                ReceiverSlot<'s, HttpSendSource<S, R>>,
                Output = TlvOutput<H, O>,
                Error = WriteRequestStreamError<SendErrorOf<S>, !, E>,
            >,
    {
        // Convert once and send that number. The application supplies T
        // and cannot change the checked code point in a later conversion.
        let field = capsule.header.capsule_type;
        let capsule_type = CapsuleType::new(field.value.get().into());
        if SessionCapsuleType::of(capsule_type).is_some() {
            return Err(WriteCapsuleError::SessionType { capsule_type });
        }
        let raw = Capsule {
            header: CapsuleHeader {
                capsule_type: Value {
                    value: VarIntField::new(capsule_type, field.value.width())
                        .context(write_capsule_error::TypeWidthSnafu)?,
                    metadata: field.metadata,
                },
                length: capsule.header.length,
            },
            payload: capsule.payload,
        };
        VarInt::try_from(raw.known_len()).context(write_capsule_error::TooLongSnafu)?;
        self.send(
            raw,
            false,
            |source| WriteCapsuleError::Terminated { source },
            |source| WriteCapsuleError::Write { source },
        )
        .await
        .map(|(output, _)| output)
    }
}
