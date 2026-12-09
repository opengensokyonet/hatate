//! Reading the start of a stream the peer opened.
use super::{
    ReceivedStream, TypedStream, UnidirectionalStream, UnknownStream,
    class::{BidirectionalClass, StreamClass, UnidirectionalClass},
    part::{StreamSet, StreamVerdict},
};
use crate::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        codec::{ReadFrameError, read_length, read_type},
        payload::{FramePayload, PayloadError},
    },
    parts::PartsError,
    registry::is_reserved,
    stream_type::StreamTypeSet,
};
use core::{fmt, marker::PhantomData};
use frunk_core::coproduct::Coproduct;
use nitori_call::{OnAccess, ReceiverAccess};
use nitori_codec::{
    DecodeFrom, DecodeOn, Poison,
    staged::{KeepsIo, MapIo},
};
use nitori_io::{Combine, Infinite, Min, Read, Skip, Value};
use sakuya_var_int::{VarInt, VarIntField, stream::ReadVarIntError};
use snafu::{ResultExt, Snafu};

/// A stream of class `C` claimed and read by a part of `L`, holding `I`
/// with the metadata `M` of its bytes.
pub struct KnownStream<L: StreamSet<C, L>, C: StreamClass, I, M = ()> {
    stream: L::Stream<I, M>,
    parts: PhantomData<fn() -> (L, C)>,
}

impl<L: StreamSet<C, L>, C: StreamClass, I, M> KnownStream<L, C, I, M> {
    /// Gives the stream in the form of the part that claims it.
    pub fn into_stream(self) -> L::Stream<I, M> {
        self.stream
    }
}

impl<L: StreamSet<C, L>, C: StreamClass, I, M> MapIo for KnownStream<L, C, I, M> {
    type Io = I;
    type With<U> = KnownStream<L, C, U, M>;

    fn map_io<U>(self, f: impl FnOnce(I) -> U) -> Self::With<U> {
        KnownStream {
            stream: L::map_stream_io(self.stream, f),
            parts: PhantomData,
        }
    }
}

impl<L: StreamSet<C, L, Stream<I, M>: TypedStream>, C: StreamClass, I, M> TypedStream
    for KnownStream<L, C, I, M>
{
    fn stream_type(&self) -> VarInt {
        self.stream.stream_type()
    }
}

impl<L: StreamSet<C, L, Stream<I, M>: fmt::Debug>, C: StreamClass, I, M> fmt::Debug
    for KnownStream<L, C, I, M>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KnownStream").field(&self.stream).finish()
    }
}

impl<L, C, I, M, H, T> UnidirectionalStream<KnownStream<L, C, I, M>, M>
where
    L: StreamSet<C, L, Stream<I, M> = Coproduct<H, T>>,
    C: UnidirectionalClass,
{
    /// Gives the part's stream with its Stream Type width and metadata.
    pub fn transpose(self) -> Coproduct<UnidirectionalStream<H, M>, UnidirectionalStream<T, M>> {
        let width = self.width();
        let (stream, metadata) = self.into_parts();
        UnidirectionalStream::read(stream.into_stream(), width, metadata).transpose()
    }
}

type UnidirectionalError<L, C, E> = ReadUnidirectionalStreamError<
    E,
    <L as StreamSet<C, L>>::ReadError<E>,
    <L as StreamSet<C, L>>::Rejection,
>;
type BidirectionalError<L, C, E> = ReadBidirectionalStreamError<
    E,
    <L as StreamSet<C, L>>::ReadError<E>,
    <L as StreamSet<C, L>>::Rejection,
>;

/// A unidirectional stream of class `C` that the peer opened, read up to
/// where the part of `L` that claims it can use it, or an [`UnknownStream`]
/// if no part claims it.
///
/// Decode from an access or a receiver with
/// `ReceivedUnidirectionalStream::<Parts, ClientInitiatedUnidirectional, _>::decode_from(io)`.
/// The stream keeps `io` and the width and metadata of its Type field.
/// Streams can be read concurrently, so one whose start has not arrived
/// does not hold up the others.
///
/// Decoding fails with [`ReadUnidirectionalStreamError`]. A receiver must
/// tolerate a stream closed before its Type ([RFC 9114 §6.2]).
///
/// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
pub type ReceivedUnidirectionalStream<L, C, I, M = ()> =
    UnidirectionalStream<ReceivedStream<KnownStream<L, C, I, M>, UnknownStream<I>>, M>;

impl<L, C, A, M> DecodeOn<A> for ReceivedUnidirectionalStream<L, C, A, M>
where
    C: UnidirectionalClass,
    L: StreamSet<C, L> + StreamTypeSet,
    A: ReceiverAccess<Family: Poison + Read<Metadata = M>>,
    M: Combine + Unpin + Clone,
{
    type Error = UnidirectionalError<L, C, <A::Family as Read>::Error>;
    type Decoded = KeepsIo<Self>;

    async fn decode_on(io: &mut A) -> Result<Self::Decoded, Self::Error> {
        const {
            assert!(
                L::CLAIMS_VALID,
                "the parts claim overlapping or reserved stream types"
            );
        }
        let field = match Value::<VarIntField<VarInt>, M>::decode_from(&mut *io).await {
            Ok(field) => field,
            Err(error) if error.is_incomplete() && error.completed() == 0 => {
                return Err(ReadUnidirectionalStreamError::EndedBeforeType);
            }
            Err(source) => return Err(ReadUnidirectionalStreamError::Type { source }),
        };
        let value = field.value.get();
        let stream: ReceivedStream<KnownStream<L, C, &mut A, M>, _> = match L::judge(value, false) {
            StreamVerdict::Claimed(claimed) => ReceivedStream::Known(KnownStream {
                stream: L::read(claimed, field.clone(), io)
                    .await
                    .map_err(PartsError::new)
                    .context(read_unidirectional_stream_error::PartSnafu)?,
                parts: PhantomData,
            }),
            StreamVerdict::NotClaimed => ReceivedStream::Unknown(UnknownStream::new(value, io)),
            StreamVerdict::Error(rejection) | StreamVerdict::ErrorUnlessClaimed(rejection) => {
                return Err(ReadUnidirectionalStreamError::Rejected {
                    stream_type: value,
                    source: PartsError::new(rejection),
                });
            }
        };
        Ok(KeepsIo::new(|vacant| {
            UnidirectionalStream::read(
                stream.map_io(|_| vacant),
                field.value.width(),
                field.metadata,
            )
        }))
    }
}

/// Failures decoding a [`ReceivedUnidirectionalStream`]. `P` is the sum of the
/// failures of the parts, `R` the sum of their rejections.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadUnidirectionalStreamError<E, P, R> {
    /// The stream ended before the first byte of its Type. The caller
    /// tolerates this termination ([RFC 9114 §6.2]).
    ///
    /// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
    #[snafu(display("stream ended before its type"))]
    EndedBeforeType,
    /// The type could not be read: the stream failed, or ended after the
    /// first byte of the type.
    #[snafu(display("could not read stream type"))]
    Type {
        /// The failure of reading the integer.
        source: ReadVarIntError<E>,
    },
    /// The part the type belongs to rejects a stream of this class with it,
    /// such as a push stream that a client opened ([RFC 9114 §6.2.2]).
    ///
    /// [RFC 9114 §6.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.2
    #[snafu(display("stream type {stream_type} is not allowed on this stream"))]
    Rejected {
        /// The type of the stream.
        stream_type: VarInt,
        /// Why the part rejects it.
        source: PartsError<R>,
    },
    /// The part that claims the type could not read what follows it.
    #[snafu(display("could not read the start of the stream"))]
    Part {
        /// The failure of that part.
        source: PartsError<P>,
    },
}

/// The code of the rejection, or of the part's failure, or of the stream's
/// own failure. `None` when the stream ends before or inside its Type,
/// which a receiver tolerates ([RFC 9114 §6.2]).
///
/// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
impl<E: ErrorCodeOf<ErrorCode>, P: ErrorCodeOf<ErrorCode>, R: ErrorCodeOf<ErrorCode>>
    ErrorCodeOf<ErrorCode> for ReadUnidirectionalStreamError<E, P, R>
{
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::EndedBeforeType => None,
            Self::Type { source } => source.host_error().and_then(ErrorCodeOf::error_code),
            Self::Rejected { source, .. } => source.error_code(),
            Self::Part { source } => source.error_code(),
        }
    }
}

/// A bidirectional stream of class `C` that the peer opened, read up to
/// where the part of `L` that claims it can use it, or an [`UnknownStream`]
/// if no part claims it.
///
/// Reserved frames at the start are skipped; the first value that is not
/// the type of a reserved frame is judged by the parts, which are told
/// whether anything was skipped. A request stream comes back at its first
/// frame, keeping the access or receiver `io`. Decode with
/// `ReceivedBidirectionalStream::<Parts, ClientInitiatedBidirectional, _>::decode_from(io)`.
///
/// Decoding fails with [`ReadBidirectionalStreamError`]. If the stream ends
/// before the first byte of a non-reserved frame type, the caller handles
/// [`EndedBeforeType`](ReadBidirectionalStreamError::EndedBeforeType) according
/// to the stream's class.
pub type ReceivedBidirectionalStream<L, C, I, M = ()> =
    ReceivedStream<KnownStream<L, C, I, M>, UnknownStream<I>>;

impl<L, C, A, M> DecodeOn<A> for ReceivedBidirectionalStream<L, C, A, M>
where
    C: BidirectionalClass,
    L: StreamSet<C, L>,
    A: ReceiverAccess<Family: Poison + Skip<Count: Clone + Min<u64, Output = u64>, Metadata = M>>,
    M: Combine + Unpin + Clone,
    u64: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
    Infinite: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
{
    type Error = BidirectionalError<L, C, <A::Family as Read>::Error>;
    type Decoded = KeepsIo<Self>;

    async fn decode_on(io: &mut A) -> Result<Self::Decoded, Self::Error> {
        let mut skipped = false;
        let field = loop {
            let Some(field) = read_type(&mut *io)
                .await
                .context(read_bidirectional_stream_error::HeadSnafu)?
            else {
                return Err(ReadBidirectionalStreamError::EndedBeforeType);
            };
            if !is_reserved(field.value.get()) {
                break field;
            }
            let length = read_length(&mut *io)
                .await
                .context(read_bidirectional_stream_error::HeadSnafu)?;
            FramePayload::new(&mut *io, length.value.get().get())
                .finish::<OnAccess, _>()
                .await
                .context(read_bidirectional_stream_error::ReservedPayloadSnafu)?;
            skipped = true;
        };
        let value = field.value.get();
        let stream: ReceivedBidirectionalStream<L, C, &mut A, M> = match L::judge(value, skipped) {
            StreamVerdict::Claimed(claimed) => ReceivedStream::Known(KnownStream {
                stream: L::read(claimed, field, io)
                    .await
                    .map_err(PartsError::new)
                    .context(read_bidirectional_stream_error::PartSnafu)?,
                parts: PhantomData,
            }),
            StreamVerdict::NotClaimed => ReceivedStream::Unknown(UnknownStream::new(value, io)),
            StreamVerdict::Error(rejection) | StreamVerdict::ErrorUnlessClaimed(rejection) => {
                return Err(ReadBidirectionalStreamError::Rejected {
                    value,
                    source: PartsError::new(rejection),
                });
            }
        };
        Ok(KeepsIo::new(|vacant| stream.map_io(|_| vacant)))
    }
}

/// Failures decoding a [`ReceivedBidirectionalStream`]. `P` is the sum of the
/// failures of the parts, `R` the sum of their rejections.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadBidirectionalStreamError<E, P, R> {
    /// The stream ended before the first byte of a non-reserved frame type,
    /// including after skipping reserved frames. The caller handles this
    /// according to the stream's class. On a client-initiated HTTP/3 request
    /// stream, this is an incomplete request, and a server should abort its
    /// response with H3_REQUEST_INCOMPLETE ([RFC 9114 §4.1]). On a
    /// server-initiated bidirectional stream, the receiver treats it as a
    /// stream error of type H3_STREAM_CREATION_ERROR, unless an extension
    /// negotiated with the peer uses such streams ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    #[snafu(display("stream ended before its first non-reserved frame type"))]
    EndedBeforeType,
    /// The head of a frame at the start could not be read.
    #[snafu(display("could not read the start of the stream"))]
    Head {
        /// The failure of reading it.
        source: ReadFrameError<E>,
    },
    /// The payload of a reserved frame at the start could not be skipped.
    #[snafu(display("could not skip a reserved frame"))]
    ReservedPayload {
        /// The failure of skipping it.
        source: PayloadError<E>,
    },
    /// The part the value belongs to rejects a stream of this class that
    /// starts with it, or no part claims a stream of this class that HTTP/3
    /// does not use ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    #[snafu(display("value {value} is not allowed at the start of this stream"))]
    Rejected {
        /// The value.
        value: VarInt,
        /// Why the part rejects it.
        source: PartsError<R>,
    },
    /// The part that claims the value could not read the stream.
    #[snafu(display("could not read the start of the stream"))]
    Part {
        /// The failure of that part.
        source: PartsError<P>,
    },
}

/// The code of the failure, the rejection, or the part's failure. `None`
/// for [`ReadBidirectionalStreamError::EndedBeforeType`].
impl<E: ErrorCodeOf<ErrorCode>, P: ErrorCodeOf<ErrorCode>, R: ErrorCodeOf<ErrorCode>>
    ErrorCodeOf<ErrorCode> for ReadBidirectionalStreamError<E, P, R>
{
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::EndedBeforeType => None,
            Self::Head { source } => source.error_code(),
            Self::ReservedPayload { source } => source.error_code(),
            Self::Rejected { source, .. } => source.error_code(),
            Self::Part { source } => source.error_code(),
        }
    }
}
