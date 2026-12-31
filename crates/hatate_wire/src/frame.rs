//! HTTP/3 frames ([RFC 9114 §7]).
//!
//! A frame is a Type, a Length and a payload of Length bytes, on a stream
//! where its bytes may arrive in pieces. Frames are read on a stream that
//! carries them, a [`FrameStream`](crate::stream::FrameStream), which holds
//! the current frame: [`frame`](crate::stream::FrameStream::frame) gives it,
//! with its payload, the stream's [`payload::FramePayload`],
//! for the caller to consume itself or with the reader of that frame type;
//! [`next_frame`](crate::stream::FrameStream::next_frame) skips what is left
//! of the payload and reads the next frame.
//!
//! The types of a connection are those of a list of parts ([`set`]), and
//! each kind of stream has its own ([`set::FrameSetOn`]). A reserved type is
//! [`FrameType::Reserved`]; one no part claims, including those of
//! extensions the list leaves out, is [`FrameType::Unknown`]. Both are
//! skipped ([RFC 9114 §9]).
//!
//! Each variable-length integer keeps the width it was read with, and is
//! written at the width its value holds, so that writing a value read from
//! the wire gives back the same bytes.
//!
//! [RFC 9114 §7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7
//! [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
use crate::{
    Role,
    registry::{ClaimedValue, ClaimedValues, UnclaimedValueError, is_reserved},
};
use nitori_call::{DirectAccess, IntoReceiverAccess, ProvideAccess};
use nitori_codec::staged::MapIo;
use nitori_io::{AtEnd, ExactLen, KnownLen, Value};
use nitori_tlv::{ChangeTypeError, NewTlvError, Tlv, TlvHeader};
use sakuya_var_int::{OutOfRangeError, TypeFieldError, VarInt, VarIntField, VarIntWidth};
use set::FrameKind;
use snafu::{ResultExt, Snafu};

pub mod codec;
pub mod control;
/// The bounded source of a frame and its read errors.
pub mod payload {
    pub use nitori_codec::payload::PayloadError;
    use sakuya_var_int::VarInt;
    /// A frame payload that owns its source or borrows the stream's current limit.
    pub type FramePayload<S, B = nitori_codec::payload::PayloadLimit<VarInt>> =
        nitori_codec::BoundedPayload<S, VarInt, B>;
}
pub mod push_promise;
pub mod set;

/// A frame type that RFC 9114 defines ([RFC 9114 §7.2]).
///
/// [RFC 9114 §7.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Http3FrameType {
    /// DATA (0x00): bytes of the content of a message.
    Data,
    /// HEADERS (0x01): an encoded field section.
    Headers,
    /// CANCEL_PUSH (0x03): a push is cancelled.
    CancelPush,
    /// SETTINGS (0x04): the sender's settings.
    Settings,
    /// PUSH_PROMISE (0x05): a server push is promised on a request stream.
    PushPromise,
    /// GOAWAY (0x07): the sender begins to shut the connection down.
    Goaway,
    /// MAX_PUSH_ID (0x0d): the largest push ID the client permits.
    MaxPushId,
}

impl Http3FrameType {
    /// The seven frame types.
    pub const ALL: [Self; 7] = [
        Self::Data,
        Self::Headers,
        Self::CancelPush,
        Self::Settings,
        Self::PushPromise,
        Self::Goaway,
        Self::MaxPushId,
    ];

    /// The frame type on the wire.
    pub const fn value(self) -> VarInt {
        VarInt::from_u32(match self {
            Self::Data => 0x00,
            Self::Headers => 0x01,
            Self::CancelPush => 0x03,
            Self::Settings => 0x04,
            Self::PushPromise => 0x05,
            Self::Goaway => 0x07,
            Self::MaxPushId => 0x0d,
        })
    }

    /// The frame type `value`, if RFC 9114 defines it.
    pub const fn of(value: VarInt) -> Option<Self> {
        match value.get() {
            0x00 => Some(Self::Data),
            0x01 => Some(Self::Headers),
            0x03 => Some(Self::CancelPush),
            0x04 => Some(Self::Settings),
            0x05 => Some(Self::PushPromise),
            0x07 => Some(Self::Goaway),
            0x0d => Some(Self::MaxPushId),
            _ => None,
        }
    }
}

impl ClaimedValue for Http3FrameType {
    fn value(self) -> VarInt {
        Self::value(self)
    }

    fn of(value: VarInt) -> Option<Self> {
        Self::of(value)
    }
}

impl From<Http3FrameType> for VarInt {
    fn from(frame_type: Http3FrameType) -> Self {
        frame_type.value()
    }
}

impl TryFrom<VarInt> for Http3FrameType {
    type Error = UnclaimedValueError;

    fn try_from(value: VarInt) -> Result<Self, UnclaimedValueError> {
        Self::of(value).ok_or(UnclaimedValueError::new(value))
    }
}

/// The role rules of [RFC 9114 §7.2.5, §7.2.7]: only a server pushes, and
/// only a client permits pushes.
///
/// [RFC 9114 §7.2.5, §7.2.7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
const fn http3_receivable_by(frame_type: Http3FrameType, role: Role) -> bool {
    match frame_type {
        Http3FrameType::PushPromise => matches!(role, Role::Client),
        Http3FrameType::MaxPushId => matches!(role, Role::Server),
        _ => true,
    }
}

macro_rules! frame_types_on {
    ($(#[$meta:meta])* $name:ident { $($(#[$variant_meta:meta])* $variant:ident),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl $name {
            /// The frame type as RFC 9114 names it.
            pub const fn frame_type(self) -> Http3FrameType {
                match self {
                    $(Self::$variant => Http3FrameType::$variant,)+
                }
            }

            /// The frame type `frame_type`, if it appears on this kind of stream.
            pub const fn of_frame_type(frame_type: Http3FrameType) -> Option<Self> {
                match frame_type {
                    $(Http3FrameType::$variant => Some(Self::$variant),)+
                    #[allow(unreachable_patterns)]
                    _ => None,
                }
            }
        }

        impl From<$name> for Http3FrameType {
            fn from(frame_type: $name) -> Self {
                frame_type.frame_type()
            }
        }

        impl ClaimedValue for $name {
            fn value(self) -> VarInt {
                self.frame_type().value()
            }

            fn of(value: VarInt) -> Option<Self> {
                match Http3FrameType::of(value) {
                    Some(frame_type) => Self::of_frame_type(frame_type),
                    None => None,
                }
            }
        }

        impl FrameKind for $name {
            fn receivable_by(self, role: Role) -> bool {
                http3_receivable_by(self.frame_type(), role)
            }
        }
    };
}

frame_types_on!(
    /// A frame type of RFC 9114 that appears on a request stream
    /// ([RFC 9114 §7.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2)).
    RequestFrameType {
        /// DATA (0x00).
        Data,
        /// HEADERS (0x01).
        Headers,
        /// PUSH_PROMISE (0x05), which only a client receives.
        PushPromise,
    }
);

frame_types_on!(
    /// A frame type of RFC 9114 that appears on a control stream
    /// ([RFC 9114 §7.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2)).
    ControlFrameType {
        /// CANCEL_PUSH (0x03).
        CancelPush,
        /// SETTINGS (0x04).
        Settings,
        /// GOAWAY (0x07).
        Goaway,
        /// MAX_PUSH_ID (0x0d), which only a server receives.
        MaxPushId,
    }
);

frame_types_on!(
    /// A frame type of RFC 9114 that appears on a push stream
    /// ([RFC 9114 §7.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2)).
    PushFrameType {
        /// DATA (0x00).
        Data,
        /// HEADERS (0x01).
        Headers,
    }
);

/// The frame types HTTP/2 defines and HTTP/3 does not: receiving one is a
/// connection error of type H3_FRAME_UNEXPECTED ([RFC 9114 §7.2.8]).
///
/// [RFC 9114 §7.2.8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.8
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Http2FrameType {
    /// PRIORITY (0x02).
    Priority,
    /// PING (0x06).
    Ping,
    /// WINDOW_UPDATE (0x08).
    WindowUpdate,
    /// CONTINUATION (0x09).
    Continuation,
}

impl Http2FrameType {
    /// The frame type on the wire.
    pub const fn value(self) -> VarInt {
        VarInt::from_u32(match self {
            Self::Priority => 0x02,
            Self::Ping => 0x06,
            Self::WindowUpdate => 0x08,
            Self::Continuation => 0x09,
        })
    }

    /// The frame type `value`, if it is one HTTP/2 left behind.
    pub const fn of(value: VarInt) -> Option<Self> {
        match value.get() {
            0x02 => Some(Self::Priority),
            0x06 => Some(Self::Ping),
            0x08 => Some(Self::WindowUpdate),
            0x09 => Some(Self::Continuation),
            _ => None,
        }
    }
}

/// A frame type that HTTP/2 defines and HTTP/3 does not, which must not be
/// sent and is a connection error of type H3_FRAME_UNEXPECTED when
/// received ([RFC 9114 §7.2.8]).
///
/// [RFC 9114 §7.2.8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.8
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("frame type {frame_type:?} is one that HTTP/2 left behind"))]
pub struct Http2FrameTypeError {
    frame_type: Http2FrameType,
}

impl Http2FrameTypeError {
    /// The error for `frame_type`.
    pub const fn new(frame_type: Http2FrameType) -> Self {
        Self { frame_type }
    }

    /// The frame type.
    pub const fn frame_type(&self) -> Http2FrameType {
        self.frame_type
    }
}

/// The values of [`Http2FrameType`]: no part claims them.
pub(crate) static HTTP2_FRAME_TYPES: ClaimedValues = ClaimedValues::new(&[
    VarInt::from_u32(0x02)..=VarInt::from_u32(0x02),
    VarInt::from_u32(0x06)..=VarInt::from_u32(0x06),
    VarInt::from_u32(0x08)..=VarInt::from_u32(0x09),
]);

/// A push ID ([RFC 9114 §4.6]): any variable-length integer. Whether it is
/// within the permitted range is a question for the connection.
///
/// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PushId(VarInt);

impl PushId {
    /// The push ID `value`.
    pub const fn new(value: VarInt) -> Self {
        Self(value)
    }

    /// The value.
    pub const fn get(self) -> VarInt {
        self.0
    }
}

impl From<VarInt> for PushId {
    fn from(value: VarInt) -> Self {
        Self(value)
    }
}

impl From<PushId> for VarInt {
    fn from(id: PushId) -> Self {
        id.0
    }
}

/// The ID of a GOAWAY frame ([RFC 9114 §7.2.6]): from a server, a
/// client-initiated bidirectional stream ID; from a client, a push ID. Which
/// one it is, and whether it is valid, is a question for the connection,
/// which knows who sent the frame.
///
/// [RFC 9114 §7.2.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.6
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GoawayId(VarInt);

impl GoawayId {
    /// The ID `value`.
    pub const fn new(value: VarInt) -> Self {
        Self(value)
    }

    /// The value.
    pub const fn get(self) -> VarInt {
        self.0
    }
}

impl From<VarInt> for GoawayId {
    fn from(value: VarInt) -> Self {
        Self(value)
    }
}

impl From<GoawayId> for VarInt {
    fn from(id: GoawayId) -> Self {
        id.0
    }
}

/// The widths of the Type and Length of a frame ([`Frame::widths`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameWidths {
    type_width: VarIntWidth,
    length_width: VarIntWidth,
}

impl FrameWidths {
    /// One byte each: the shortest encodings.
    pub const SHORTEST: Self = Self::new(VarIntWidth::One, VarIntWidth::One);

    /// The widths `type_width` and `length_width`.
    pub const fn new(type_width: VarIntWidth, length_width: VarIntWidth) -> Self {
        Self {
            type_width,
            length_width,
        }
    }

    /// The width of the Type.
    pub const fn type_width(self) -> VarIntWidth {
        self.type_width
    }

    /// The width of the Length.
    pub const fn length_width(self) -> VarIntWidth {
        self.length_width
    }
}

/// The type of a frame on a stream of some kind, as the list of parts of
/// the stream reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType<T> {
    /// A type that a part of the list has on this kind of stream, in the form
    /// of that part.
    Known(T),
    /// A reserved type ([RFC 9114 §7.2.8]), which belongs to no part and has
    /// no meaning; its payload is skipped.
    ///
    /// [RFC 9114 §7.2.8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.8
    Reserved(VarInt),
    /// A type that no part of the list claims. Its payload is skipped
    /// ([RFC 9114 §9]); a part that is not in the list could read it.
    ///
    /// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
    Unknown(VarInt),
}

impl<T: ClaimedValue> FrameType<T> {
    /// The type on the wire.
    pub fn value(self) -> VarInt {
        match self {
            Self::Known(frame_type) => frame_type.value(),
            Self::Reserved(value) | Self::Unknown(value) => value,
        }
    }
}

/// The type `value` as the list reads it: a type it has on this kind of
/// stream, else reserved, else unknown. A type the list claims for other
/// kinds of stream, or one of HTTP/2, is unknown here; a
/// [`FrameStream`](crate::stream::FrameStream) rejects it before it becomes
/// a `FrameType`, while decoding a frame in stages rejects only the types of
/// HTTP/2.
impl<T: ClaimedValue> From<VarInt> for FrameType<T> {
    fn from(value: VarInt) -> Self {
        match T::of(value) {
            Some(frame_type) => Self::Known(frame_type),
            None if is_reserved(value) => Self::Reserved(value),
            None => Self::Unknown(value),
        }
    }
}

impl<T: ClaimedValue> From<FrameType<T>> for VarInt {
    fn from(frame_type: FrameType<T>) -> Self {
        frame_type.value()
    }
}

type Length = VarIntField<VarInt>;
type Header<T, M> = TlvHeader<VarIntField<T>, Length, M>;
type Envelope<T, P, M = ()> = Tlv<VarIntField<T>, Length, P, M>;

/// The Type and Length of an ordinary HTTP/3 frame, with their encoded
/// widths and metadata. Decode both fields before interpreting the type.
/// Stream signals without a Length are handled by `hatate_wire::stream::FrameStream`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameHeader<T, M = ()>(Header<T, M>);

impl<T: Copy + Into<VarInt> + TryFrom<VarInt>> FrameHeader<T> {
    /// Construct a header with the shortest widths. HTTP/2 types are rejected.
    pub fn new(r#type: T, length: VarInt) -> Result<Self, Http2FrameTypeError> {
        check_type(r#type.into())?;
        Ok(Self::from_parts(
            Value {
                value: VarIntField::shortest(r#type),
                metadata: (),
            },
            Value {
                value: VarIntField::shortest(length),
                metadata: (),
            },
        ))
    }
}

impl<T, M> FrameHeader<T, M> {
    pub(crate) const fn from_parts(
        r#type: Value<VarIntField<T>, M>,
        length: Value<Length, M>,
    ) -> Self {
        Self(TlvHeader { r#type, length })
    }

    /// The Type field with its metadata or write options.
    pub const fn type_field(&self) -> &Value<VarIntField<T>, M> {
        &self.0.r#type
    }
    /// The Length field with its metadata or write options.
    pub const fn length_field(&self) -> &Value<Length, M> {
        &self.0.length
    }

    /// The declared payload length and its width.
    pub const fn length(&self) -> Length {
        self.0.length.value
    }
    /// Metadata of the Type field.
    pub const fn type_metadata(&self) -> &M {
        &self.0.r#type.metadata
    }
    /// Metadata of the Length field.
    pub const fn length_metadata(&self) -> &M {
        &self.0.length.metadata
    }
    /// The original encoding widths.
    pub const fn widths(&self) -> FrameWidths {
        FrameWidths::new(self.0.r#type.value.width(), self.length().width())
    }
    /// Discard the metadata, keeping both widths.
    pub fn without_metadata(self) -> FrameHeader<T> {
        FrameHeader(self.0.without_metadata())
    }
    /// Attach a payload. Encoding checks it against the declared length.
    #[must_use = "use the returned value to retain this change"]
    pub const fn with_payload<P>(self, payload: P) -> Frame<T, P, M> {
        Frame {
            header: self,
            payload,
        }
    }

    /// Reinterpret the Type, keeping the original header on failure.
    #[expect(
        clippy::type_complexity,
        reason = "expose the original header and typed rejection"
    )]
    pub fn try_into_type<U>(
        self,
    ) -> Result<FrameHeader<U, M>, ChangeTypeError<Self, TypeFieldError<U::Error>>>
    where
        T: Copy + Into<VarInt> + TryFrom<VarInt>,
        U: Copy + Into<VarInt> + TryFrom<VarInt>,
    {
        self.0
            .try_into_type()
            .map(FrameHeader)
            .map_err(|e| ChangeTypeError {
                original: Self(e.original),
                source: e.source,
            })
    }
}

impl<T, M: Clone> FrameHeader<T, &M> {
    /// Keep a borrowed header beyond the current poll by cloning the metadata.
    pub fn cloned(self) -> FrameHeader<T, M> {
        FrameHeader::from_parts(
            Value {
                value: self.0.r#type.value,
                metadata: self.0.r#type.metadata.clone(),
            },
            Value {
                value: self.0.length.value,
                metadata: self.0.length.metadata.clone(),
            },
        )
    }
}

impl<T: Copy, M> FrameHeader<T, M> {
    /// The Type field, including its width.
    pub const fn r#type(&self) -> VarIntField<T> {
        self.0.r#type.value
    }
    /// The interpreted frame type.
    pub const fn frame_type(&self) -> T {
        self.r#type().get()
    }
}

impl<T, M> KnownLen for FrameHeader<T, M> {
    type Length = u64;
    fn known_len(&self) -> u64 {
        self.type_field().value.encoded_len() as u64 + self.length().encoded_len() as u64
    }
}

impl<T, M> IntoReceiverAccess for FrameHeader<T, M>
where
    Self: Unpin,
{
    type Access = DirectAccess<Self>;
    fn into_receiver_access(self) -> Self::Access {
        DirectAccess(self)
    }
}

/// A frame ([RFC 9114 §7.1]): its Type, its Length, and its payload `P`,
/// the Type and Length each with the metadata `M` of their bytes.
///
/// `T` is the type of the Type field, which keeps the width it had on the
/// wire: the frame types of a kind of stream as its list of parts reads them,
/// [`FrameType`], for a frame read from a
/// [`FrameStream`](crate::stream::FrameStream); one frame type of RFC 9114,
/// such as [`GoawayFrameType`], for a frame of that type; or any type that
/// gives its value on the wire, such as [`Http3FrameType`] or a raw `VarInt`.
/// A frame read from the wire is written back as the bytes it was read from.
/// The Type is never one of HTTP/2 ([`Http2FrameType`]): reading and
/// [`new`](Self::new) reject those.
///
/// Read from a stream, the payload is a [`FramePayload`](payload::FramePayload),
/// which ends at the end of the payload, or a value read from it whole.
/// Written, the payload is a value that encodes itself, such as a
/// `nitori_codec::payload::Chunks` of a source of its bytes.
/// `M` is `()` for a frame built to be written and for one read from a
/// stream without metadata.
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Frame<T, P, M = ()> {
    header: FrameHeader<T, M>,
    payload: P,
}

impl<T, P, M> Frame<T, P, M> {
    fn into_tlv(self) -> Envelope<T, P, M> {
        Tlv {
            header: self.header.0,
            payload: self.payload,
        }
    }

    fn from_tlv(value: Envelope<T, P, M>) -> Self {
        FrameHeader(value.header).with_payload(value.payload)
    }

    /// The complete header, including the metadata on each field.
    pub const fn header(&self) -> &FrameHeader<T, M> {
        &self.header
    }
    /// The Length field.
    pub const fn length(&self) -> Length {
        self.header.length()
    }
    /// Metadata of the Type field.
    pub const fn type_metadata(&self) -> &M {
        self.header.type_metadata()
    }
    /// Metadata of the Length field.
    pub const fn length_metadata(&self) -> &M {
        self.header.length_metadata()
    }
    /// The original encoding widths.
    pub const fn widths(&self) -> FrameWidths {
        self.header.widths()
    }
    /// Borrow the payload.
    pub fn payload(&mut self) -> &mut P {
        &mut self.payload
    }
    /// Take the payload.
    pub fn into_payload(self) -> P {
        self.payload
    }
    /// Discard header metadata, retaining the payload and field widths.
    pub fn without_metadata(self) -> Frame<T, P> {
        Frame::from_tlv(self.into_tlv().without_metadata())
    }
    /// Replace the payload without changing the declared length.
    pub fn map_payload<Q>(self, map: impl FnOnce(P) -> Q) -> Frame<T, Q, M> {
        Frame::from_tlv(self.into_tlv().map_payload(map))
    }

    /// Reinterpret the Type without touching the payload. On failure
    /// [`ChangeTypeError::original`] retains the frame and its source.
    #[expect(
        clippy::type_complexity,
        reason = "expose the original frame and typed rejection"
    )]
    pub fn try_into_type<U>(
        self,
    ) -> Result<Frame<U, P, M>, ChangeTypeError<Self, TypeFieldError<U::Error>>>
    where
        T: Copy + Into<VarInt> + TryFrom<VarInt>,
        U: Copy + Into<VarInt> + TryFrom<VarInt>,
    {
        self.into_tlv()
            .try_into_type()
            .map(Frame::from_tlv)
            .map_err(|e| ChangeTypeError {
                original: Self::from_tlv(e.original),
                source: e.source,
            })
    }
}

impl<T: Copy, P, M> Frame<T, P, M> {
    /// The Type field.
    pub const fn r#type(&self) -> VarIntField<T> {
        self.header.r#type()
    }
    /// The interpreted frame type.
    pub const fn frame_type(&self) -> T {
        self.header.frame_type()
    }
}

impl<T, P: MapIo, M> MapIo for Frame<T, P, M> {
    type Io = P::Io;
    type With<U> = Frame<T, P::With<U>, M>;
    fn map_io<U>(self, map: impl FnOnce(P::Io) -> U) -> Self::With<U> {
        Frame::from_tlv(self.into_tlv().map_io(map))
    }
}

impl<T, P, M> KnownLen for Frame<T, P, M> {
    type Length = u64;
    fn known_len(&self) -> u64 {
        // Two fields of at most eight bytes plus at most 2^62 - 1 bytes.
        self.header.known_len() + self.length().get().get()
    }
}

impl<T, P, M> IntoReceiverAccess for Frame<T, P, M>
where
    Self: Unpin,
{
    type Access = DirectAccess<Self>;
    fn into_receiver_access(self) -> Self::Access {
        DirectAccess(self)
    }
}

impl<T: Copy + Into<VarInt> + TryFrom<VarInt>, P> Frame<T, P> {
    // The identity TryFrom conversion preserves a measured field's width.
    // Only fresh frames choose a new width. Forwarded headers retain theirs.
    fn from_measured(mut value: Envelope<T, P>) -> Self {
        let length = &mut value.header.length.value;
        *length = VarIntField::shortest(length.get());
        Self::from_tlv(value)
    }

    /// Measure the payload and use the shortest widths for both fields.
    pub fn new(
        r#type: T,
        payload: P,
    ) -> Result<Self, NewFrameError<!, <Length as TryFrom<P::Length>>::Error>>
    where
        P: KnownLen,
        Length: TryFrom<P::Length>,
    {
        check_type(r#type.into()).context(new_frame_error::Http2TypeSnafu)?;
        Envelope::new(VarIntField::shortest(r#type), payload)
            .map(Self::from_measured)
            .map_err(Into::into)
    }

    /// Query the exact remaining length and use the shortest widths.
    pub async fn new_async(
        r#type: T,
        payload: P,
    ) -> Result<
        Self,
        NewFrameError<
            <P::AccessFamily as AtEnd>::RemainderError,
            <Length as TryFrom<<P::AccessFamily as ExactLen>::Length>>::Error,
        >,
    >
    where
        P: ProvideAccess<AccessFamily: ExactLen>,
        Length: TryFrom<<P::AccessFamily as ExactLen>::Length>,
    {
        check_type(r#type.into()).context(new_frame_error::Http2TypeSnafu)?;
        Envelope::new_async(VarIntField::shortest(r#type), payload)
            .await
            .map(Self::from_measured)
            .map_err(Into::into)
    }
}

fn check_type(value: VarInt) -> Result<(), Http2FrameTypeError> {
    match Http2FrameType::of(value) {
        Some(t) => Err(Http2FrameTypeError::new(t)),
        None => Ok(()),
    }
}

/// Failure to construct a frame before writing any bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum NewFrameError<E, C = OutOfRangeError> {
    /// HTTP/2 legacy types cannot be sent on an HTTP/3 stream.
    #[snafu(display("cannot send a frame type of HTTP/2"))]
    Http2Type {
        /// The forbidden code point.
        source: Http2FrameTypeError,
    },
    /// The payload did not report its length.
    #[snafu(display("frame payload cannot tell its length"))]
    Length {
        /// The measurement error.
        source: E,
    },
    /// The declared length exceeds the variable-length integer range.
    #[snafu(display("frame payload length exceeds 2^62 - 1"))]
    TooLong {
        /// The length conversion error.
        source: C,
    },
}

impl<E, C> From<NewTlvError<E, C>> for NewFrameError<E, C> {
    fn from(error: NewTlvError<E, C>) -> Self {
        match error {
            NewTlvError::Measure { source } => Self::Length { source },
            NewTlvError::Length { source } => Self::TooLong { source },
        }
    }
}

macro_rules! frame_type_marker {
    ($(#[$meta:meta])* $name:ident, $frame_type:ident) => {
        $(#[$meta])*
        ///
        /// It is a type of the Type field of a [`Frame`]: its value is always
        /// that frame type, and a frame of another type is not one of it.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        pub struct $name;

        impl From<$name> for VarInt {
            fn from(_: $name) -> Self {
                Http3FrameType::$frame_type.value()
            }
        }

        impl TryFrom<VarInt> for $name {
            type Error = FrameTypeMismatchError;

            fn try_from(value: VarInt) -> Result<Self, FrameTypeMismatchError> {
                if value == Http3FrameType::$frame_type.value() {
                    Ok(Self)
                } else {
                    Err(FrameTypeMismatchError {
                        expected: Http3FrameType::$frame_type,
                        frame_type: value,
                    })
                }
            }
        }
    };
}

frame_type_marker!(
    /// The frame type DATA (0x00).
    DataFrameType,
    Data
);
frame_type_marker!(
    /// The frame type HEADERS (0x01).
    HeadersFrameType,
    Headers
);
frame_type_marker!(
    /// The frame type CANCEL_PUSH (0x03).
    CancelPushFrameType,
    CancelPush
);
frame_type_marker!(
    /// The frame type SETTINGS (0x04).
    SettingsFrameType,
    Settings
);
frame_type_marker!(
    /// The frame type PUSH_PROMISE (0x05).
    PushPromiseFrameType,
    PushPromise
);
frame_type_marker!(
    /// The frame type GOAWAY (0x07).
    GoawayFrameType,
    Goaway
);
frame_type_marker!(
    /// The frame type MAX_PUSH_ID (0x0d).
    MaxPushIdFrameType,
    MaxPushId
);

/// A frame is not of the one frame type its Type field holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("frame type {frame_type} is not {expected:?}"))]
pub struct FrameTypeMismatchError {
    expected: Http3FrameType,
    frame_type: VarInt,
}

impl FrameTypeMismatchError {
    /// The frame type the field holds.
    pub const fn expected(&self) -> Http3FrameType {
        self.expected
    }

    /// The type of the frame.
    pub const fn frame_type(&self) -> VarInt {
        self.frame_type
    }
}

/// A DATA frame ([RFC 9114 §7.2.1]): bytes of the content of a message.
///
/// [RFC 9114 §7.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1
pub type DataFrame<P, M = ()> = Frame<DataFrameType, P, M>;

/// A HEADERS frame ([RFC 9114 §7.2.2]): an encoded field section.
///
/// [RFC 9114 §7.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.2
pub type HeadersFrame<P, M = ()> = Frame<HeadersFrameType, P, M>;
