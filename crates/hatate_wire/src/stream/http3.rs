//! The streams of RFC 9114 and QPACK: what the HTTP/3 part reads at the
//! start of a stream, and the streams it gives.
//!
//! A unidirectional stream is given as soon as its type is read, before
//! anything after the type: a control stream as an
//! [`UnreadControlStream`], a push stream as an [`UnreadPushStream`]. What
//! the type alone decides, such as that the peer has a control stream
//! already, thus does not wait for bytes the peer may never send, and comes
//! before the failures of those bytes.
use super::{
    FrameStream, TypedStream, UnidirectionalStream,
    class::{
        ClientInitiatedBidirectional, ClientInitiatedUnidirectional, ServerInitiatedBidirectional,
        ServerInitiatedUnidirectional, StreamClass,
    },
    kind::RequestStreamKind,
    part::{StreamPart, StreamVerdict},
};
use crate::{
    Part, Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        FrameType, Http3FrameType,
        codec::{ReadFrameHeadError, UnexpectedFrameTypeError, check_frame_type},
        set::FrameSetOn,
    },
    stream_type::Http3StreamType,
};
use hatate_wire_qpack::{
    QpackStreamType,
    stream::{CriticalStreamError, QpackDecoderStream, QpackEncoderStream},
};
use nitori_call::ReceiverAccess;
use nitori_codec::staged::MapIo;
use nitori_hetero::sum::Sum0;
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField};

mod control;
mod push;
mod qpack_error_code;

pub use control::{
    ControlFrame, ControlStream, ControlStreamError, ControlStreamErrorOf, NextControlFrame,
    NextKnownControlFrame, ReadFirstControlFrameError, UnreadControlStream,
};
pub use push::{PushStream, ReadPushId, ReadPushIdError, UnreadPushStream};

/// A unidirectional stream of the HTTP/3 part, one of its four types. The
/// type of each kind of stream is a parameter, so that the `transpose` of a
/// [`UnidirectionalStream`] of it can give each its Stream Type field;
/// [`Http3UnidirectionalStreamOf`] is the one read from the wire.
#[derive(Debug)]
pub enum Http3UnidirectionalStream<C, P, E, D> {
    /// A control stream (0x00).
    Control(C),
    /// A push stream (0x01).
    Push(P),
    /// The QPACK encoder stream (0x02).
    QpackEncoder(E),
    /// The QPACK decoder stream (0x03).
    QpackDecoder(D),
}

impl<C, P, E, D> MapIo for Http3UnidirectionalStream<C, P, E, D>
where
    C: MapIo,
    P: MapIo<Io = C::Io>,
    E: MapIo<Io = C::Io>,
    D: MapIo<Io = C::Io>,
{
    type Io = C::Io;
    type With<U> = Http3UnidirectionalStream<C::With<U>, P::With<U>, E::With<U>, D::With<U>>;

    fn map_io<U>(self, f: impl FnOnce(Self::Io) -> U) -> Self::With<U> {
        match self {
            Self::Control(stream) => Http3UnidirectionalStream::Control(stream.map_io(f)),
            Self::Push(stream) => Http3UnidirectionalStream::Push(stream.map_io(f)),
            Self::QpackEncoder(stream) => Http3UnidirectionalStream::QpackEncoder(stream.map_io(f)),
            Self::QpackDecoder(stream) => Http3UnidirectionalStream::QpackDecoder(stream.map_io(f)),
        }
    }
}

/// The unidirectional stream of the HTTP/3 part on the access or receiver `I`, whose
/// bytes carry the metadata `M`, in a connection whose list of parts is `L`,
/// at the byte after its type.
pub type Http3UnidirectionalStreamOf<L, I, M = ()> = Http3UnidirectionalStream<
    UnreadControlStream<L, I, M>,
    UnreadPushStream<L, I, M>,
    QpackEncoderStream<I>,
    QpackDecoderStream<I>,
>;

impl<C: TypedStream, P: TypedStream, E: TypedStream, D: TypedStream> TypedStream
    for Http3UnidirectionalStream<C, P, E, D>
{
    fn stream_type(&self) -> VarInt {
        match self {
            Self::Control(stream) => stream.stream_type(),
            Self::Push(stream) => stream.stream_type(),
            Self::QpackEncoder(stream) => stream.stream_type(),
            Self::QpackDecoder(stream) => stream.stream_type(),
        }
    }
}

impl<C, P, E, D, M> UnidirectionalStream<Http3UnidirectionalStream<C, P, E, D>, M> {
    /// The stream, with the width of its type and the metadata of its bytes,
    /// as the kind of stream it is.
    #[allow(clippy::type_complexity)] // The four kinds, each with its width.
    pub fn transpose(
        self,
    ) -> Http3UnidirectionalStream<
        UnidirectionalStream<C, M>,
        UnidirectionalStream<P, M>,
        UnidirectionalStream<E, M>,
        UnidirectionalStream<D, M>,
    > {
        let width = self.width();
        let (stream, type_metadata) = self.into_parts();
        match stream {
            Http3UnidirectionalStream::Control(stream) => Http3UnidirectionalStream::Control(
                UnidirectionalStream::read(stream, width, type_metadata),
            ),
            Http3UnidirectionalStream::Push(stream) => Http3UnidirectionalStream::Push(
                UnidirectionalStream::read(stream, width, type_metadata),
            ),
            Http3UnidirectionalStream::QpackEncoder(stream) => {
                Http3UnidirectionalStream::QpackEncoder(UnidirectionalStream::read(
                    stream,
                    width,
                    type_metadata,
                ))
            }
            Http3UnidirectionalStream::QpackDecoder(stream) => {
                Http3UnidirectionalStream::QpackDecoder(UnidirectionalStream::read(
                    stream,
                    width,
                    type_metadata,
                ))
            }
        }
    }
}

impl<I> TypedStream for QpackEncoderStream<I> {
    fn stream_type(&self) -> VarInt {
        QpackStreamType::Encoder.value()
    }
}

impl<I> TypedStream for QpackDecoderStream<I> {
    fn stream_type(&self) -> VarInt {
        QpackStreamType::Decoder.value()
    }
}

/// H3_CLOSED_CRITICAL_STREAM for a critical stream that ended
/// ([RFC 9114 §6.2.1], [RFC 9204 §4.2]); otherwise the code of the stream's
/// own failure.
///
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
/// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for CriticalStreamError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Closed => Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM),
            Self::Host { source } => source.error_code(),
        }
    }
}

/// The unidirectional stream of type `stream_type` received by an endpoint of
/// role `role`, whose type has been read from `io`.
fn unidirectional<L, I, M>(
    stream_type: Http3StreamType,
    role: Role,
    io: I,
) -> Http3UnidirectionalStreamOf<L, I, M> {
    match stream_type {
        Http3StreamType::Control => {
            Http3UnidirectionalStream::Control(UnreadControlStream::new(io, role))
        }
        Http3StreamType::Push => Http3UnidirectionalStream::Push(UnreadPushStream::new(io, role)),
        Http3StreamType::Qpack(QpackStreamType::Encoder) => {
            Http3UnidirectionalStream::QpackEncoder(QpackEncoderStream::new(io))
        }
        Http3StreamType::Qpack(QpackStreamType::Decoder) => {
            Http3UnidirectionalStream::QpackDecoder(QpackDecoderStream::new(io))
        }
    }
}

/// A push stream that a client opened: only servers push ([RFC 9114
/// §6.2.2]), so it is a connection error of type H3_STREAM_CREATION_ERROR.
///
/// [RFC 9114 §6.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientPushStreamError;

impl core::fmt::Display for ClientPushStreamError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a client opened a push stream")
    }
}

impl core::error::Error for ClientPushStreamError {}

/// H3_STREAM_CREATION_ERROR.
impl ErrorCodeOf<ErrorCode> for ClientPushStreamError {
    fn error_code(&self) -> Option<ErrorCode> {
        Some(ErrorCode::H3_STREAM_CREATION_ERROR)
    }
}

/// A bidirectional stream that a server opened, which HTTP/3 does not use
/// ([RFC 9114 §6.1]): a connection error of type H3_STREAM_CREATION_ERROR
/// unless an extension claims it.
///
/// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServerBidirectionalStreamError;

impl core::fmt::Display for ServerBidirectionalStreamError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a server opened a bidirectional stream")
    }
}

impl core::error::Error for ServerBidirectionalStreamError {}

/// H3_STREAM_CREATION_ERROR.
impl ErrorCodeOf<ErrorCode> for ServerBidirectionalStreamError {
    fn error_code(&self) -> Option<ErrorCode> {
        Some(ErrorCode::H3_STREAM_CREATION_ERROR)
    }
}

macro_rules! unidirectional_part {
    ($class:ty, $rejection:ty, $judge:expr) => {
        /// Every stream is given at the byte after its type, so reading
        /// what follows the type does not fail here.
        impl<L> StreamPart<$class, L> for Part {
            type Claimed = Http3StreamType;
            type Rejection = $rejection;
            type Stream<I, M> = Http3UnidirectionalStreamOf<L, I, M>;
            type ReadError<E> = !;

            fn map_stream_io<I, U, M>(
                stream: Self::Stream<I, M>,
                map: impl FnOnce(I) -> U,
            ) -> Self::Stream<U, M> {
                stream.map_io(map)
            }

            fn judge(value: VarInt, _skipped: bool) -> StreamVerdict<Http3StreamType, $rejection> {
                let judge: fn(Http3StreamType) -> StreamVerdict<Http3StreamType, $rejection> =
                    $judge;
                Http3StreamType::of(value).map_or(StreamVerdict::NotClaimed, judge)
            }

            type Reading<
                I: ReceiverAccess<Family: Read<Metadata = M>>,
                M: Combine + Unpin + Clone,
            > = core::future::Ready<Result<Self::Stream<I, M>, !>>;

            fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
                claimed: Http3StreamType,
                _field: Value<VarIntField<VarInt>, M>,
                io: I,
            ) -> Self::Reading<I, M> {
                core::future::ready(Ok(unidirectional(
                    claimed,
                    <$class as StreamClass>::RECEIVER,
                    io,
                )))
            }
        }
    };
}

// A server receives client-initiated streams, and only servers push
// (RFC 9114 §6.2.2).
unidirectional_part!(
    ClientInitiatedUnidirectional,
    ClientPushStreamError,
    |stream_type| match stream_type {
        Http3StreamType::Push => StreamVerdict::Error(ClientPushStreamError),
        stream_type => StreamVerdict::Claimed(stream_type),
    }
);
unidirectional_part!(ServerInitiatedUnidirectional, !, StreamVerdict::Claimed);

/// A client-initiated bidirectional stream is a request stream when its
/// first recognized frame (after any reserved or unclaimed unknown frames,
/// [RFC 9114 §4.1], [RFC 9114 §7.2.8], [RFC 9114 §9]) has a type the list has
/// on request streams ([RFC 9114 §6.1]). A type of HTTP/2, a frame type of
/// HTTP/3 for other streams, or one the server does not receive, is a
/// connection error of type H3_FRAME_UNEXPECTED; so is a frame type another
/// part has for other streams, unless a part claims the stream. Unclaimed
/// types return [`StreamVerdict::NotClaimed`] so the bidirectional stream
/// decoder skips them as unknown extension frames.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
/// [RFC 9114 §7.2.8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.8
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
impl<L: FrameSetOn<RequestStreamKind>> StreamPart<ClientInitiatedBidirectional, L> for Part {
    type Claimed = ();
    type Rejection = UnexpectedFrameTypeError;
    type Stream<I, M> = FrameStream<L, RequestStreamKind, I, M>;
    type ReadError<E> = ReadFrameHeadError<E>;

    fn map_stream_io<I, U, M>(
        stream: Self::Stream<I, M>,
        map: impl FnOnce(I) -> U,
    ) -> Self::Stream<U, M> {
        stream.map_io(map)
    }

    fn judge(value: VarInt, _skipped: bool) -> StreamVerdict<(), UnexpectedFrameTypeError> {
        let receiver = <ClientInitiatedBidirectional as StreamClass>::RECEIVER;
        match check_frame_type::<L, RequestStreamKind>(value, receiver) {
            Ok(FrameType::Known(_)) => StreamVerdict::Claimed(()),
            Ok(FrameType::Reserved(_) | FrameType::Unknown(_)) => StreamVerdict::NotClaimed,
            // Another part may take a stream that starts with a frame of its
            // own for other streams, as WebTransport does with 0x41.
            Err(rejection @ UnexpectedFrameTypeError::NotAllowedOnStream { .. })
                if Http3FrameType::of(value).is_none() =>
            {
                StreamVerdict::ErrorUnlessClaimed(rejection)
            }
            Err(rejection) => StreamVerdict::Error(rejection),
        }
    }

    type Reading<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone> =
        impl Future<
            Output = Result<
                FrameStream<L, RequestStreamKind, I, M>,
                ReadFrameHeadError<<I::Family as Read>::Error>,
            >,
        >;

    fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
        (): (),
        field: Value<VarIntField<VarInt>, M>,
        io: I,
    ) -> Self::Reading<I, M> {
        async move {
            let receiver = <ClientInitiatedBidirectional as StreamClass>::RECEIVER;
            FrameStream::with_type(io, receiver, field).await
        }
    }
}

/// HTTP/3 does not use server-initiated bidirectional streams: one that no
/// extension claims is a connection error of type H3_STREAM_CREATION_ERROR
/// ([RFC 9114 §6.1]).
///
/// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
impl<L> StreamPart<ServerInitiatedBidirectional, L> for Part {
    type Claimed = Sum0;
    type Rejection = ServerBidirectionalStreamError;
    type Stream<I, M> = Sum0;
    type ReadError<E> = !;

    fn map_stream_io<I, U, M>(stream: Sum0, _map: impl FnOnce(I) -> U) -> Sum0 {
        match stream {}
    }

    fn judge(
        _value: VarInt,
        _skipped: bool,
    ) -> StreamVerdict<Sum0, ServerBidirectionalStreamError> {
        StreamVerdict::ErrorUnlessClaimed(ServerBidirectionalStreamError)
    }

    type Reading<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone> =
        core::future::Ready<Result<Sum0, !>>;

    fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
        claimed: Sum0,
        _field: Value<VarIntField<VarInt>, M>,
        _io: I,
    ) -> Self::Reading<I, M> {
        match claimed {}
    }
}
