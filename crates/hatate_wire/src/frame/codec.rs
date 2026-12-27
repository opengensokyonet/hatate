//! Reading and checking frame heads, and decoding and encoding frames.
use super::{
    Envelope, Frame, FrameHeader, FrameType, Header, Http2FrameTypeError, Length, check_type,
    payload::{FramePayload, PayloadError},
    set::{FrameKind, FrameSetOn},
};
use crate::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    stream::kind::StreamKind,
};
use core::fmt;
use nitori_call::ReceiverAccess;
pub use nitori_codec::payload::{DecodeToEndError, EncodePayloadError, ShortPayloadError};
use nitori_codec::{
    BorrowedIo, DecodeFrom, DecodeOn, EncodeOn, PoisonError, PoisonableError, Whole,
    payload::{PayloadMode, Staged},
    staged::{AttachIo, KeepsIo, MapIo},
};
use nitori_io::{Combine, Read, Value};
pub use nitori_tlv::{
    ChangeTypeError, DecodeTlvError, EncodeTlvError, ReadHeaderError, TlvOutput, WriteHeaderError,
};
use nitori_tlv::{Tlv, TlvHeader, TypeField};
use sakuya_var_int::{
    TypeFieldError, VarInt, VarIntField,
    stream::{ReadVarIntError, WriteVarIntError},
};
use snafu::{ResultExt, Snafu};

/// The Type of the next frame, with the metadata of its bytes, or `None` at
/// the end of the stream.
pub(crate) async fn read_type<S: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine>(
    io: S,
) -> Result<Option<Value<VarIntField<VarInt>, M>>, ReadFrameError<<S::Family as Read>::Error>> {
    match Value::<VarIntField<VarInt>, M>::decode_from(io).await {
        Ok(field) => Ok(Some(field)),
        Err(error) if error.is_incomplete() && error.completed() == 0 => Ok(None),
        Err(source) => Err(ReadFrameError::Type { source }),
    }
}

/// The Length of a frame, with the metadata of its bytes.
pub(crate) async fn read_length<S: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine>(
    io: S,
) -> Result<Value<VarIntField<VarInt>, M>, ReadFrameError<<S::Family as Read>::Error>> {
    Value::<VarIntField<VarInt>, M>::decode_from(io)
        .await
        .context(read_frame_error::LengthSnafu)
}

/// Failures of reading the Type and Length of a frame.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadFrameError<E> {
    /// The Type could not be read: the stream failed, or ended before the
    /// Type was whole. Ended before its first byte, the stream ended at a
    /// frame boundary, which [`FrameStream`](crate::stream::FrameStream)
    /// reports as the end of the frames.
    #[snafu(display("could not read frame type"))]
    Type {
        /// The failure of reading the integer.
        source: ReadVarIntError<E>,
    },
    /// The Length could not be read.
    #[snafu(display("could not read frame length"))]
    Length {
        /// The failure of reading the integer.
        source: ReadVarIntError<E>,
    },
}

impl<E> ReadFrameError<PoisonableError<E>> {
    /// The failure as one of the IO below the poisonable, or the refusal of
    /// the poison state.
    ///
    /// # Errors
    ///
    /// The refusal, when the failure is the poison state refusing.
    pub(crate) fn into_host(self) -> Result<ReadFrameError<E>, PoisonError> {
        fn into_host_var_int<E>(
            error: ReadVarIntError<PoisonableError<E>>,
        ) -> Result<ReadVarIntError<E>, PoisonError> {
            match error {
                ReadVarIntError::Incomplete { source } => {
                    Ok(ReadVarIntError::Incomplete { source })
                }
                ReadVarIntError::Receiver { source, completed } => Ok(ReadVarIntError::Receiver {
                    source: source.into_host()?,
                    completed,
                }),
            }
        }
        match self {
            Self::Type { source } => Ok(ReadFrameError::Type {
                source: into_host_var_int(source)?,
            }),
            Self::Length { source } => Ok(ReadFrameError::Length {
                source: into_host_var_int(source)?,
            }),
        }
    }
}

/// H3_FRAME_ERROR when the stream ends inside the head of a frame
/// ([RFC 9114 §7.1]), on a stream that ended cleanly; none when it ends
/// before the first byte of the Type, at a frame boundary, which is not a
/// frame error; otherwise the code of the stream's own failure, such as
/// H3_CLOSED_CRITICAL_STREAM on a critical stream.
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for ReadFrameError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Type { source } if source.is_incomplete() && source.completed() == 0 => None,
            Self::Type { source } | Self::Length { source } => payload_integer_error_code(source),
        }
    }
}

/// Checks the type `value` of a frame received on a stream of kind `K`
/// whose list of parts is `L`, at an endpoint of role `role`: a type of
/// HTTP/2, or one the list claims for other kinds of stream, is not
/// allowed there, and some types only one role receives.
pub(crate) fn check_frame_type<L: FrameSetOn<K>, K: StreamKind>(
    value: VarInt,
    role: Role,
) -> Result<FrameType<L::FrameType>, UnexpectedFrameTypeError> {
    // Evaluated when the function is generated for a concrete list, so a
    // list whose claims conflict does not build.
    const {
        assert!(
            L::CLAIMS_VALID,
            "the parts claim overlapping, reserved or HTTP/2 frame types"
        );
    }
    check_type(value).context(unexpected_frame_type_error::Http2TypeSnafu)?;
    let frame_type = FrameType::<L::FrameType>::from(value);
    match frame_type {
        FrameType::Known(known) if !known.receivable_by(role) => {
            Err(UnexpectedFrameTypeError::NotReceivableByRole {
                frame_type: value,
                role,
            })
        }
        FrameType::Unknown(_) if L::FRAME_TYPES.contains(value) => {
            Err(UnexpectedFrameTypeError::NotAllowedOnStream { frame_type: value })
        }
        _ => Ok(frame_type),
    }
}

/// A frame type that may not arrive where it arrived ([RFC 9114 §7.2]): at
/// the start of a stream or later on it.
///
/// [RFC 9114 §7.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum UnexpectedFrameTypeError {
    /// The type is one HTTP/2 defines and HTTP/3 does not.
    #[snafu(display("received a frame type of HTTP/2"))]
    Http2Type {
        /// The type received.
        source: Http2FrameTypeError,
    },
    /// A part of the list claims the type, but not on this kind of stream.
    #[snafu(display("frame type {frame_type} is not allowed on this kind of stream"))]
    NotAllowedOnStream {
        /// The type received.
        frame_type: VarInt,
    },
    /// An endpoint of this role may not receive a frame of this type
    /// ([`FrameKind::receivable_by`]).
    #[snafu(display("frame type {frame_type} may not be received by a {role:?}"))]
    NotReceivableByRole {
        /// The type received.
        frame_type: VarInt,
        /// The role of this endpoint.
        role: Role,
    },
}

/// H3_FRAME_UNEXPECTED, for an HTTP/2 type ([RFC 9114 §7.2.8]) and for a
/// frame where it may not arrive ([RFC 9114 §7.2]).
///
/// [RFC 9114 §7.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2
/// [RFC 9114 §7.2.8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.8
impl ErrorCodeOf<ErrorCode> for UnexpectedFrameTypeError {
    fn error_code(&self) -> Option<ErrorCode> {
        Some(ErrorCode::H3_FRAME_UNEXPECTED)
    }
}

/// Failures of reading the head of a frame on a stream that carries frames
/// ([`FrameStream`](crate::stream::FrameStream)).
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadFrameHeadError<E> {
    /// The Type or Length could not be read.
    #[snafu(display("could not read frame head"))]
    Frame {
        /// The failure of reading it.
        source: ReadFrameError<E>,
    },
    /// The type may not arrive on this stream.
    #[snafu(display("received an unexpected frame type"))]
    Unexpected {
        /// Why it may not.
        source: UnexpectedFrameTypeError,
    },
}

/// The code of [`ReadFrameError`] for a head that could not be read, and of
/// [`UnexpectedFrameTypeError`].
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for ReadFrameHeadError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Frame { source } => source.error_code(),
            Self::Unexpected { source } => source.error_code(),
        }
    }
}

// The HTTP/2 exclusion applies after both fields are read and before a
// caller's type conversion. Encoding uses the ordinary VarIntField codec.
struct Checked<T>(VarIntField<T>);

enum Rejection<E> {
    Http2(Http2FrameTypeError),
    Conversion(TypeFieldError<E>),
}

impl<T: Copy + Into<VarInt> + TryFrom<VarInt>> TypeField for Checked<T> {
    type Raw = VarIntField<VarInt>;
    type Error = Rejection<T::Error>;
    fn to_raw(&self) -> Self::Raw {
        self.0.to_raw()
    }
    fn try_from_raw(raw: Self::Raw) -> Result<Self, Self::Error> {
        check_type(raw.get()).map_err(Rejection::Http2)?;
        VarIntField::try_from_raw(raw)
            .map(Self)
            .map_err(Rejection::Conversion)
    }
}

type CheckedHeader<T, M> = TlvHeader<Checked<T>, Length, M>;
type CheckedFrame<T, P, M> = Tlv<Checked<T>, Length, P, M>;
type HeaderError<E, T, M> =
    ReadHeaderError<ReadVarIntError<E>, ReadVarIntError<E>, T, Header<VarInt, M>>;
type CheckedError<E, T, M> = HeaderError<E, Rejection<T>, M>;

fn header<T, M>(raw: CheckedHeader<T, M>) -> FrameHeader<T, M> {
    FrameHeader::from_parts(
        Value {
            value: raw.r#type.value.0,
            metadata: raw.r#type.metadata,
        },
        raw.length,
    )
}
fn frame<T, P, M>(raw: CheckedFrame<T, P, M>) -> Frame<T, P, M> {
    header(raw.header).with_payload(raw.payload)
}

/// Reading an ordinary frame header, including the staged frame decoder.
/// Rejected fields retain the complete raw header and its metadata.
#[derive(Snafu)]
#[snafu(module)]
pub enum DecodeFrameError<E, T, M = ()> {
    /// An HTTP/2 frame type forbidden by RFC 9114 §7.2.8.
    #[snafu(display("received a frame type of HTTP/2"))]
    Http2Type {
        /// The forbidden type.
        source: Http2FrameTypeError,
        /// Both fields before interpretation.
        header: Header<VarInt, M>,
    },
    /// Reading or interpreting the complete TLV header failed.
    #[snafu(display("could not decode frame header"))]
    Header {
        /// The original field error.
        source: HeaderError<E, TypeFieldError<T>, M>,
    },
}

impl<E, T, M> From<CheckedError<E, T, M>> for DecodeFrameError<E, T, M> {
    fn from(error: CheckedError<E, T, M>) -> Self {
        let source = match error {
            ReadHeaderError::Type { source } => ReadHeaderError::Type { source },
            ReadHeaderError::Length { source } => ReadHeaderError::Length { source },
            ReadHeaderError::InvalidType {
                source: Rejection::Conversion(source),
                header,
            } => ReadHeaderError::InvalidType { source, header },
            ReadHeaderError::InvalidType {
                source: Rejection::Http2(source),
                header,
            } => return Self::Http2Type { source, header },
        };
        Self::Header { source }
    }
}

/// Failure to read a whole frame. A rejected header leaves the payload untouched.
#[derive(Snafu)]
#[snafu(module)]
pub enum DecodeWholeFrameError<E, T, P, M = ()> {
    /// A forbidden HTTP/2 type, with the complete raw header.
    #[snafu(display("received a frame type of HTTP/2"))]
    Http2Type {
        /// The forbidden type.
        source: Http2FrameTypeError,
        /// Both fields before interpretation.
        header: Header<VarInt, M>,
    },
    /// The ordinary TLV header or its whole payload failed.
    #[snafu(display("could not decode frame"))]
    Tlv {
        /// The header or payload error.
        source: DecodeTlvError<HeaderError<E, TypeFieldError<T>, M>, P, VarInt>,
    },
}

impl<E, T, P, M> From<DecodeTlvError<CheckedError<E, T, M>, P, VarInt>>
    for DecodeWholeFrameError<E, T, P, M>
{
    fn from(error: DecodeTlvError<CheckedError<E, T, M>, P, VarInt>) -> Self {
        let source = match error {
            DecodeTlvError::Header { source } => match DecodeFrameError::from(source) {
                DecodeFrameError::Http2Type { source, header } => {
                    return Self::Http2Type { source, header };
                }
                DecodeFrameError::Header { source } => DecodeTlvError::Header { source },
            },
            DecodeTlvError::Payload { source } => DecodeTlvError::Payload { source },
        };
        Self::Tlv { source }
    }
}

impl<E: fmt::Debug, T: fmt::Debug, M> fmt::Debug for DecodeFrameError<E, T, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http2Type { source, .. } => f
                .debug_struct("Http2Type")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::Header { source } => f.debug_struct("Header").field("source", source).finish(),
        }
    }
}
impl<E: fmt::Debug, T: fmt::Debug, P: fmt::Debug, M> fmt::Debug
    for DecodeWholeFrameError<E, T, P, M>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http2Type { source, .. } => f
                .debug_struct("Http2Type")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::Tlv { source } => f.debug_struct("Tlv").field("source", source).finish(),
        }
    }
}

// Keep the concrete TLV future as a parameter so that Send can be
// inferred even for a staged receiver borrowed through a call slot.
async fn interpret<T, U, E, D: From<E>>(
    decoding: impl Future<Output = Result<T, E>>,
    convert: impl FnOnce(T) -> U,
) -> Result<U, D> {
    Ok(convert(decoding.await?))
}

impl<'a, S: ReceiverAccess, T: Copy + Into<VarInt> + TryFrom<VarInt>, M, E> DecodeOn<&'a mut S>
    for FrameHeader<T, M>
where
    CheckedHeader<T, M>:
        DecodeOn<&'a mut S, Decoded = CheckedHeader<T, M>, Error = CheckedError<E, T::Error, M>>,
{
    type Error = DecodeFrameError<E, T::Error, M>;
    type DecodingOn = impl Future<Output = Result<Self, Self::Error>>;
    fn decode_on(io: &'a mut S) -> Self::DecodingOn {
        interpret(CheckedHeader::decode_on(io), header)
    }
}

trait ReadFrame<A, V> {
    type Error;
    type Decoded;
    type Reading: Future<Output = Result<Self::Decoded, Self::Error>>;
    fn read(io: A) -> Self::Reading;
}

impl<'a, S, T: Copy + Into<VarInt> + TryFrom<VarInt>, M, E>
    ReadFrame<&'a mut S, Frame<T, FramePayload<S>, M>> for Staged
where
    CheckedFrame<T, FramePayload<&'a mut S>, M>:
        DecodeFrom<&'a mut S, Error = CheckedError<E, T::Error, M>>,
{
    type Error = DecodeFrameError<E, T::Error, M>;
    type Decoded = KeepsIo<Frame<T, FramePayload<S>, M>>;
    type Reading = impl Future<Output = Result<Self::Decoded, Self::Error>>;
    fn read(io: &'a mut S) -> Self::Reading {
        interpret(
            CheckedFrame::<T, FramePayload<&'a mut S>, M>::decode_from(io),
            |value| KeepsIo::new(|slot| frame(value.map_io(|_| slot))),
        )
    }
}

impl<A: BorrowedIo, T: Copy + Into<VarInt> + TryFrom<VarInt>, P, M, E, V>
    ReadFrame<A, Frame<T, P, M>> for Whole<P>
where
    CheckedFrame<T, P, M>: DecodeOn<
            A,
            Decoded = CheckedFrame<T, P, M>,
            Error = DecodeTlvError<CheckedError<E, T::Error, M>, V, VarInt>,
        >,
{
    type Error = DecodeWholeFrameError<E, T::Error, V, M>;
    type Decoded = Frame<T, P, M>;
    type Reading = impl Future<Output = Result<Self::Decoded, Self::Error>>;
    fn read(io: A) -> Self::Reading {
        interpret(CheckedFrame::decode_on(io), frame)
    }
}

impl<'a, S: ReceiverAccess, T, P, M, D, E> DecodeOn<&'a mut S> for Frame<T, P, M>
where
    P: PayloadMode<&'a mut S, VarInt>,
    P::Mode: ReadFrame<&'a mut S, Self, Decoded = D, Error = E>,
    D: AttachIo<S, Self>,
{
    type Error = E;
    type Decoded = D;
    type DecodingOn = impl Future<Output = Result<D, E>>;
    fn decode_on(io: &'a mut S) -> Self::DecodingOn {
        P::Mode::read(io)
    }
}

impl<A: BorrowedIo, T, M> EncodeOn<A> for FrameHeader<T, M>
where
    Header<T, M>: EncodeOn<A>,
{
    type Output = <Header<T, M> as EncodeOn<A>>::Output;
    type Error = <Header<T, M> as EncodeOn<A>>::Error;
    type Encoded = <Header<T, M> as EncodeOn<A>>::Encoded;
    type EncodingOn = <Header<T, M> as EncodeOn<A>>::EncodingOn;
    fn encode_on(self, io: A) -> Self::EncodingOn {
        self.0.encode_on(io)
    }
}

impl<A: BorrowedIo, T, P, M> EncodeOn<A> for Frame<T, P, M>
where
    Envelope<T, P, M>: EncodeOn<A>,
{
    type Output = <Envelope<T, P, M> as EncodeOn<A>>::Output;
    type Error = <Envelope<T, P, M> as EncodeOn<A>>::Error;
    type Encoded = <Envelope<T, P, M> as EncodeOn<A>>::Encoded;
    type EncodingOn = <Envelope<T, P, M> as EncodeOn<A>>::EncodingOn;
    fn encode_on(self, io: A) -> Self::EncodingOn {
        self.into_tlv().encode_on(io)
    }
}

impl<E: ErrorCodeOf<ErrorCode>, T, M> ErrorCodeOf<ErrorCode> for DecodeFrameError<E, T, M> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Http2Type { .. } => Some(ErrorCode::H3_FRAME_UNEXPECTED),
            Self::Header { source } => source.error_code(),
        }
    }
}

impl<E: ErrorCodeOf<ErrorCode>, T, P: ErrorCodeOf<ErrorCode>, M> ErrorCodeOf<ErrorCode>
    for DecodeWholeFrameError<E, T, P, M>
{
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Http2Type { .. } => Some(ErrorCode::H3_FRAME_UNEXPECTED),
            Self::Tlv { source } => source.error_code(),
        }
    }
}
impl<E: ErrorCodeOf<ErrorCode>, T, H> ErrorCodeOf<ErrorCode>
    for ReadHeaderError<ReadVarIntError<E>, ReadVarIntError<E>, T, H>
{
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Type { source } if source.is_incomplete() && source.completed() == 0 => None,
            Self::Type { source } | Self::Length { source } => payload_integer_error_code(source),
            Self::InvalidType { .. } => None,
        }
    }
}

impl<H: ErrorCodeOf<ErrorCode>, P: ErrorCodeOf<ErrorCode>, L> ErrorCodeOf<ErrorCode>
    for DecodeTlvError<H, P, L>
{
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Header { source } => source.error_code(),
            Self::Payload { source } => source.error_code(),
        }
    }
}

impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for PoisonableError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Host { source } => source.error_code(),
            Self::Refused { .. } => None,
        }
    }
}

impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for WriteVarIntError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Receiver { source, .. } => source.error_code(),
            Self::WriteZero { .. } => None,
        }
    }
}

impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode>
    for WriteHeaderError<WriteVarIntError<E>, WriteVarIntError<E>>
{
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Type { source } | Self::Length { source } => source.error_code(),
        }
    }
}

impl<H: ErrorCodeOf<ErrorCode>, P: ErrorCodeOf<ErrorCode>, L> ErrorCodeOf<ErrorCode>
    for EncodeTlvError<H, P, L>
{
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Header { source } => source.error_code(),
            Self::Payload { source } => source.error_code(),
        }
    }
}

impl<E: ErrorCodeOf<ErrorCode>, L> ErrorCodeOf<ErrorCode> for EncodePayloadError<E, L> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Value { source } => source.error_code(),
            Self::ShortPayload { source } => source.error_code(),
        }
    }
}

impl<L> ErrorCodeOf<ErrorCode> for ShortPayloadError<L> {
    fn error_code(&self) -> Option<ErrorCode> {
        // The local encoder underfilled the frame.
        None
    }
}

impl<E: ErrorCodeOf<ErrorCode>, L> ErrorCodeOf<ErrorCode> for PayloadError<E, L> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Truncated { .. } => Some(ErrorCode::H3_FRAME_ERROR),
            Self::Host { source } => source.error_code(),
            Self::Failed | Self::Interrupted { .. } => None,
        }
    }
}

impl<E: ErrorCodeOf<ErrorCode>, L> ErrorCodeOf<ErrorCode> for DecodeToEndError<E, L> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Value { source } => source.error_code(),
            Self::Unread { .. } => Some(ErrorCode::H3_FRAME_ERROR),
        }
    }
}

/// H3_FRAME_ERROR when the payload of a frame ends inside the integer
/// ([RFC 9114 §7.1]); otherwise the code of the payload's failure, such as
/// H3_FRAME_ERROR when the stream ended inside the frame. `None` when the
/// stream failed.
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
impl<E: ErrorCodeOf<ErrorCode>, L> ErrorCodeOf<ErrorCode> for ReadVarIntError<PayloadError<E, L>> {
    fn error_code(&self) -> Option<ErrorCode> {
        payload_integer_error_code(self)
    }
}

/// The connection error for a failure reading an integer from a frame
/// payload: H3_FRAME_ERROR when the payload ended inside it, otherwise the
/// code of the source's failure.
pub(crate) fn payload_integer_error_code<E: ErrorCodeOf<ErrorCode>>(
    error: &ReadVarIntError<E>,
) -> Option<ErrorCode> {
    if error.is_incomplete() {
        return Some(ErrorCode::H3_FRAME_ERROR);
    }
    error.host_error().and_then(ErrorCodeOf::error_code)
}
