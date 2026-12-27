//! The push stream: its Push ID, and then its frames.
use super::{FrameStream, TypedStream};
use crate::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{PushId, codec::ReadFrameHeadError, set::FrameSetOn},
    stream::{FrameStreamState, ReadFirstFrameError, ReadFrameStream, kind::PushStreamKind},
    stream_type::Http3StreamType,
};
use core::{fmt, marker::PhantomData};
use nitori_call::{AccessMode, AccessOperation, ReceiverAccess};
use nitori_codec::Poisonable;
use nitori_codec::{DecodeFrom, staged::MapIo};
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField, stream::ReadVarIntError};
use snafu::{ResultExt, Snafu};

/// A push stream ([RFC 9114 §6.2.2]) at the byte after its type, before its
/// Push ID, in a connection whose list of parts is `L`.
///
/// A client that sent no MAX_PUSH_ID frame refuses the stream as it is
/// ([RFC 9114 §4.6]).
///
/// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
/// [RFC 9114 §6.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.2
#[must_use = "a push stream is read or refused"]
pub struct UnreadPushStream<L, I, M = ()> {
    io: I,
    role: Role,
    marker: PhantomData<fn() -> (L, M)>,
}

impl<L, I, M> UnreadPushStream<L, I, M> {
    /// The stream `io` received by an endpoint of role `role`.
    pub(super) const fn new(io: I, role: Role) -> Self {
        Self {
            io,
            role,
            marker: PhantomData,
        }
    }

    /// Reads the Push ID. Whether it is within the permitted range, and was
    /// not used before, is a question for the connection, which can answer
    /// it before the first frame arrives.
    ///
    /// # Errors
    ///
    /// [`ReadPushIdError`] if the stream fails or ends before the end of the
    /// Push ID.
    pub async fn read_push_id<How: AccessMode, E>(
        mut self,
    ) -> Result<PushStream<L, I, M>, ReadPushIdError<E>>
    where
        for<'a> ReadPushId<M>: AccessOperation<
                &'a mut I,
                How,
                Output = Result<Value<VarIntField<PushId>, M>, ReadVarIntError<E>>,
            >,
    {
        let push_id = ReadPushId {
            marker: PhantomData,
        }
        .run_on(&mut self.io)
        .await
        .context(ReadPushIdSnafu)?;
        Ok(PushStream {
            push_id,
            io: self.io,
            role: self.role,
            marker: PhantomData,
        })
    }

    /// The access, giving up the stream.
    pub fn into_io(self) -> I {
        self.io
    }
}

/// Reads the Push ID of a push stream, whose bytes carry the metadata `M`.
/// It only names the operation in the bounds of
/// [`UnreadPushStream::read_push_id`], which runs it.
pub struct ReadPushId<M> {
    marker: PhantomData<fn() -> M>,
}

impl<A, M> AccessOperation<A> for ReadPushId<M>
where
    A: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine + Unpin,
{
    type Output = Result<
        Value<VarIntField<PushId>, M>,
        ReadVarIntError<<<A as ReceiverAccess>::Family as Read>::Error>,
    >;

    type RunningOn = impl Future<Output = Self::Output>;
    fn run_on(self, mut io: A) -> Self::RunningOn {
        async move { Value::decode_from(&mut io).await }
    }
}

impl<L, I, M> MapIo for UnreadPushStream<L, I, M> {
    type Io = I;
    type With<U> = UnreadPushStream<L, U, M>;

    fn map_io<U>(self, f: impl FnOnce(I) -> U) -> Self::With<U> {
        UnreadPushStream::new(f(self.io), self.role)
    }
}

impl<L, I, M> TypedStream for UnreadPushStream<L, I, M> {
    fn stream_type(&self) -> VarInt {
        Http3StreamType::Push.value()
    }
}

impl<L, I, M> fmt::Debug for UnreadPushStream<L, I, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnreadPushStream")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// The Push ID of a push stream could not be read.
#[derive(Debug, Snafu)]
#[snafu(display("could not read the push ID of a push stream"))]
pub struct ReadPushIdError<E> {
    /// The failure of reading the integer.
    source: ReadVarIntError<E>,
}

/// The code of the stream's own failure. `None` when the stream ends before
/// the end of the Push ID, for which RFC 9114 names no code.
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for ReadPushIdError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        self.source.host_error().and_then(ErrorCodeOf::error_code)
    }
}

/// A push stream ([RFC 9114 §6.2.2]) whose Push ID has been read, before its
/// first frame.
///
/// [RFC 9114 §6.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.2
#[must_use = "a push stream is read or refused"]
pub struct PushStream<L, I, M = ()> {
    push_id: Value<VarIntField<PushId>, M>,
    io: I,
    role: Role,
    marker: PhantomData<fn() -> L>,
}

impl<L, I, M> PushStream<L, I, M> {
    /// The Push ID, at the width it had on the wire.
    pub const fn push_id(&self) -> VarIntField<PushId> {
        self.push_id.value
    }

    /// The metadata of the bytes of the Push ID.
    pub const fn push_id_metadata(&self) -> &M {
        &self.push_id.metadata
    }

    /// Reads the head of the first frame and gives the frames of the stream,
    /// at that frame. `None` if the stream ends before its first byte, which
    /// is a push without a response.
    ///
    /// # Errors
    ///
    /// [`ReadFrameHeadError`] if the head is cut short or its type is not
    /// allowed on a push stream.
    #[allow(clippy::type_complexity)] // The frames of the stream, if any.
    pub async fn read_first_frame<How: AccessMode, E>(
        self,
    ) -> Result<Option<FrameStream<L, PushStreamKind, I, M>>, ReadFrameHeadError<E>>
    where
        L: FrameSetOn<PushStreamKind>,
        for<'a> ReadFrameStream<L, PushStreamKind, M>: AccessOperation<
                &'a mut Poisonable<I>,
                How,
                Output = Result<
                    Option<FrameStreamState<L, PushStreamKind, M>>,
                    ReadFirstFrameError<E>,
                >,
            >,
    {
        FrameStream::start(self.io, self.role).await
    }

    /// The access, giving up the stream.
    pub fn into_io(self) -> I {
        self.io
    }
}

impl<L, I, M> MapIo for PushStream<L, I, M> {
    type Io = I;
    type With<U> = PushStream<L, U, M>;

    fn map_io<U>(self, f: impl FnOnce(I) -> U) -> Self::With<U> {
        PushStream {
            push_id: self.push_id,
            io: f(self.io),
            role: self.role,
            marker: PhantomData,
        }
    }
}

impl<L, I, M> TypedStream for PushStream<L, I, M> {
    fn stream_type(&self) -> VarInt {
        Http3StreamType::Push.value()
    }
}

impl<L, I, M: fmt::Debug> fmt::Debug for PushStream<L, I, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushStream")
            .field("push_id", &self.push_id)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}
