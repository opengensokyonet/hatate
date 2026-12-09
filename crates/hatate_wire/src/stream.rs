//! HTTP/3 streams ([RFC 9114 §6]): telling them apart at their start, and
//! reading the frames of those that carry frames.
//!
//! Each stream belongs to one of the four classes of QUIC stream
//! ([`class`]). A stream the peer opened starts with a variable-length
//! integer: the type of a unidirectional stream
//! ([`codec::ReceivedUnidirectionalStream`]), or the type of the first frame of
//! a bidirectional one after any reserved frames
//! ([`codec::ReceivedBidirectionalStream`]). The parts of the connection give
//! their verdicts on it ([`part`]), and the part that claims it reads the
//! stream up to where it can be used: a stream that carries frames comes back
//! as a [`FrameStream`] at its first frame, a push stream with its Push ID.
//! A stream no part claims comes back as an [`UnknownStream`], to be
//! discarded.
//!
//! The kinds of stream that carry frames ([`kind`]) are derived within the
//! classes by the parts that define them. A [`FrameStream`] holds the stream
//! and its current frame: [`FrameStream::frame`] gives the frame, whose
//! payload is the [`FramePayload`](crate::frame::payload::FramePayload) of
//! the stream limited to what is left of it, and [`FrameStream::next_frame`]
//! skips what is left and reads the next frame. [`FrameStream::into_parts`]
//! splits the stream into its IO and its [`FrameStreamState`], to change the
//! IO without losing the place in the frames.
//!
//! The head of each frame is read as a [`Whole`](nitori_codec::Whole) value
//! on an IO that can be poisoned
//! ([`Poisonable`](crate::poisonable::Poisonable)), which the stream keeps
//! with its own, so the IO itself is any receiver or access: a read of a head that is dropped before its first byte
//! loses nothing, and one dropped or failing after it leaves the stream
//! refusing every read ([`NextFrameError::Refused`]).
//!
//! [RFC 9114 §6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6
use frunk_core::coproduct::{CNil, Coproduct};
use nitori_call::{AccessMode, AccessOperation, ReceiverAccess};
use nitori_codec::staged::MapIo;
use nitori_io::{Infinite, Min, Skip, prelude::*};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth, VarIntWidthError};

mod frames;
pub use frames::{
    FrameStream, FrameStreamParts, FrameStreamState, NextFrame, NextFrameError, NextKnownFrame,
    ReadFirstFrameError, ReadFrameStream,
};

pub mod class;
pub mod codec;
pub mod http3;
pub mod kind;
pub mod part;

/// A stream that gives its type on the wire, as the start of a
/// unidirectional stream ([`UnidirectionalStream`]).
pub trait TypedStream {
    /// The type of the stream on the wire.
    fn stream_type(&self) -> VarInt;
}

impl TypedStream for CNil {
    fn stream_type(&self) -> VarInt {
        match *self {}
    }
}

impl<H: TypedStream, T: TypedStream> TypedStream for Coproduct<H, T> {
    fn stream_type(&self) -> VarInt {
        match self {
            Coproduct::Inl(stream) => stream.stream_type(),
            Coproduct::Inr(stream) => stream.stream_type(),
        }
    }
}

/// A stream as the parts of a connection read its start: one a part claims,
/// `S`, in the form of that part, or one no part claims, `U`.
#[derive(Debug)]
pub enum ReceivedStream<S, U> {
    /// A stream a part claims.
    Known(S),
    /// A stream no part claims.
    Unknown(U),
}

impl<S: MapIo, U: MapIo<Io = S::Io>> MapIo for ReceivedStream<S, U> {
    type Io = S::Io;
    type With<I> = ReceivedStream<S::With<I>, U::With<I>>;

    fn map_io<I>(self, f: impl FnOnce(Self::Io) -> I) -> Self::With<I> {
        match self {
            Self::Known(stream) => ReceivedStream::Known(stream.map_io(f)),
            Self::Unknown(stream) => ReceivedStream::Unknown(stream.map_io(f)),
        }
    }
}

impl<S: TypedStream, U: TypedStream> TypedStream for ReceivedStream<S, U> {
    fn stream_type(&self) -> VarInt {
        match self {
            Self::Known(stream) => stream.stream_type(),
            Self::Unknown(stream) => stream.stream_type(),
        }
    }
}

/// A stream that no part of the connection claims, at the byte after the
/// value it started with ([RFC 9114 §9]).
///
/// The receiver discards it or stops reading it; [`discard`](Self::discard)
/// reads it to its end. Dropping it drops the access, with what that means
/// for the stream at the interface to QUIC.
///
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
#[must_use = "a stream no part claims is discarded or stopped"]
#[derive(Debug, MapIo)]
#[map_io(I)]
pub struct UnknownStream<I> {
    value: VarInt,
    io: I,
}

impl<I> UnknownStream<I> {
    pub(crate) const fn new(value: VarInt, io: I) -> Self {
        Self { value, io }
    }

    /// The value the stream started with: its type, on a unidirectional
    /// stream, or the type of its first frame that is not reserved, on a
    /// bidirectional one.
    pub const fn value(&self) -> VarInt {
        self.value
    }
}

/// Reads an unknown stream to its end, discarding what it carries.
pub struct Discard {
    _private: (),
}

impl<I> UnknownStream<I> {
    /// Reads the stream to its end, discarding what it carries.
    ///
    /// # Errors
    ///
    /// The stream's failure.
    pub async fn discard<How: AccessMode>(mut self) -> <Discard as AccessOperation<I, How>>::Output
    where
        Discard: AccessOperation<I, How>,
    {
        Discard { _private: () }.run_on(&mut self.io).await
    }
}

impl<A: ReceiverAccess<Family: Skip>> AccessOperation<A> for Discard
where
    Infinite: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
{
    type Output = Result<(), <A::Family as nitori_io::Read>::Error>;

    async fn run_on(self, io: &mut A) -> Self::Output {
        io.skip_to_end().await
    }
}

impl<I> TypedStream for UnknownStream<I> {
    fn stream_type(&self) -> VarInt {
        self.value
    }
}

/// A unidirectional stream ([RFC 9114 §6.2]) whose type has been read: the
/// stream `S`, which gives its type, the width of the Stream Type field, so
/// that it is written back in as many bytes as it was read in, and the
/// metadata `M` of the bytes of the field.
///
/// Read from the wire, `S` is a [`ReceivedStream`] of the streams of the
/// parts; its `transpose` methods move the width and the metadata onto each
/// kind of stream.
///
/// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
#[derive(Debug)]
pub struct UnidirectionalStream<S, M = ()> {
    width: VarIntWidth,
    type_metadata: M,
    stream: S,
}

impl<S: MapIo, M> MapIo for UnidirectionalStream<S, M> {
    type Io = S::Io;
    type With<I> = UnidirectionalStream<S::With<I>, M>;

    fn map_io<I>(self, f: impl FnOnce(Self::Io) -> I) -> Self::With<I> {
        UnidirectionalStream {
            width: self.width,
            type_metadata: self.type_metadata,
            stream: self.stream.map_io(f),
        }
    }
}

impl<S: TypedStream> UnidirectionalStream<S> {
    /// The stream `stream`, whose type is written at `width`.
    ///
    /// # Errors
    ///
    /// [`VarIntWidthError`] if the type does not fit `width`.
    pub fn new(stream: S, width: VarIntWidth) -> Result<Self, VarIntWidthError> {
        VarIntField::new(stream.stream_type(), width)?;
        Ok(Self {
            width,
            type_metadata: (),
            stream,
        })
    }
}

impl<S: TypedStream, M> UnidirectionalStream<S, M> {
    /// The Stream Type field.
    pub fn type_field(&self) -> VarIntField<VarInt> {
        // invariant: the width was checked to hold the type when it was made.
        VarIntField::new(self.stream.stream_type(), self.width)
            .expect("the width holds the stream type")
    }
}

impl<S, M> UnidirectionalStream<S, M> {
    /// The stream whose type was read at `width`, with the metadata of the
    /// bytes of the type.
    pub(crate) const fn read(stream: S, width: VarIntWidth, type_metadata: M) -> Self {
        Self {
            width,
            type_metadata,
            stream,
        }
    }

    /// The width of the Stream Type field.
    pub const fn width(&self) -> VarIntWidth {
        self.width
    }

    /// The metadata of the bytes of the Stream Type field.
    pub const fn type_metadata(&self) -> &M {
        &self.type_metadata
    }

    /// The stream.
    pub const fn stream(&self) -> &S {
        &self.stream
    }

    /// The stream.
    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// The stream, giving up the width of its type and the metadata of its
    /// bytes.
    pub fn into_stream(self) -> S {
        self.stream
    }

    /// The stream and the metadata of the bytes of its type, giving up the
    /// width.
    pub(crate) fn into_parts(self) -> (S, M) {
        (self.stream, self.type_metadata)
    }
}

impl<S, U, M> UnidirectionalStream<ReceivedStream<S, U>, M> {
    /// The stream, with the width of its type and the metadata of its bytes,
    /// as one a part claims or one no part claims.
    pub fn transpose(
        self,
    ) -> ReceivedStream<UnidirectionalStream<S, M>, UnidirectionalStream<U, M>> {
        let Self {
            width,
            type_metadata,
            stream,
        } = self;
        match stream {
            ReceivedStream::Known(stream) => {
                ReceivedStream::Known(UnidirectionalStream::read(stream, width, type_metadata))
            }
            ReceivedStream::Unknown(stream) => {
                ReceivedStream::Unknown(UnidirectionalStream::read(stream, width, type_metadata))
            }
        }
    }
}

impl<H, T, M> UnidirectionalStream<Coproduct<H, T>, M> {
    /// The stream, with the width of its type and the metadata of its bytes,
    /// as the stream of the part that claims it.
    pub fn transpose(self) -> Coproduct<UnidirectionalStream<H, M>, UnidirectionalStream<T, M>> {
        let Self {
            width,
            type_metadata,
            stream,
        } = self;
        match stream {
            Coproduct::Inl(stream) => {
                Coproduct::Inl(UnidirectionalStream::read(stream, width, type_metadata))
            }
            Coproduct::Inr(stream) => {
                Coproduct::Inr(UnidirectionalStream::read(stream, width, type_metadata))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nitori_call::__private::run_sync;

    #[test]
    fn unknown_stream_discards_on_a_receiver() {
        let mut io = &b"remaining bytes"[..];
        let stream = UnknownStream::new(VarInt::new(0x21).unwrap(), &mut io);
        run_sync(stream.discard()).unwrap();
        assert!(io.is_empty());
    }
}
