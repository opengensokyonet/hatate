//! The frames of the control stream and its SETTINGS requirement.
use super::{FrameStream, TypedStream};
use crate::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        Frame, FrameType, Http3FrameType, codec::ReadFrameHeadError, payload::FramePayload,
        set::FrameSetOn,
    },
    registry::ClaimedValue,
    stream::{
        FrameStreamState, NextFrame, NextFrameError, NextKnownFrame, ReadFirstFrameError,
        ReadFrameStream, kind::ControlStreamKind,
    },
    stream_type::Http3StreamType,
};
use core::{fmt, marker::PhantomData};
use hatate_wire_qpack::stream::{CriticalStream, CriticalStreamError};
use nitori_call::{AccessMode, AccessOperation, ReceiverAccess};
use nitori_codec::poisonable::{Poisonable, PoisonableSource};
use nitori_codec::staged::MapIo;
use nitori_io::{Combine, Infinite, Min, Read, Skip};
use sakuya_var_int::VarInt;
use snafu::{ResultExt, Snafu};

/// A control stream of the peer ([RFC 9114 §6.2.1]) at the byte after its
/// type, before its first frame, in a connection whose list of parts is `L`.
///
/// Only one control stream per peer is permitted. The connection counts it
/// here, before it reads the first frame.
///
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
#[must_use = "a control stream is read, or fails the connection"]
pub struct UnreadControlStream<L, I, M = ()> {
    io: I,
    role: Role,
    marker: PhantomData<fn() -> (L, M)>,
}

impl<L, I, M> UnreadControlStream<L, I, M> {
    /// The stream `io` received by an endpoint of role `role`.
    pub(super) const fn new(io: I, role: Role) -> Self {
        Self {
            io,
            role,
            marker: PhantomData,
        }
    }

    /// Reads the head of the first frame, which must be SETTINGS, and gives
    /// the stream at that frame.
    ///
    /// # Errors
    ///
    /// [`ReadFirstControlFrameError`]; the end of the stream is a failure of
    /// the stream, [`CriticalStreamError::Closed`].
    pub async fn read_first_frame<How: AccessMode, E>(
        self,
    ) -> Result<ControlStream<L, I, M>, ReadFirstControlFrameError<E>>
    where
        L: FrameSetOn<ControlStreamKind>,
        for<'a> ReadFrameStream<L, ControlStreamKind, M>: AccessOperation<
                &'a mut Poisonable<CriticalStream<I>>,
                How,
                Output = Result<
                    Option<FrameStreamState<L, ControlStreamKind, M>>,
                    ReadFirstFrameError<CriticalStreamError<E>>,
                >,
            >,
    {
        // invariant: a critical stream reports its end as a failure.
        let frames = FrameStream::start(CriticalStream::new(self.io), self.role)
            .await
            .context(read_first_control_frame_error::HeadSnafu)?
            .expect("a critical stream does not end");
        // The first frame is SETTINGS; a reserved or unknown one is not.
        let frame_type = frames.frame_type();
        if !is_settings(frame_type) {
            return read_first_control_frame_error::MissingSettingsSnafu {
                frame_type: frame_type.value(),
            }
            .fail();
        }
        Ok(ControlStream { frames })
    }

    /// The access, giving up the stream.
    pub fn into_io(self) -> I {
        self.io
    }
}

impl<L, I, M> MapIo for UnreadControlStream<L, I, M> {
    type Io = I;
    type With<U> = UnreadControlStream<L, U, M>;

    fn map_io<U>(self, f: impl FnOnce(I) -> U) -> Self::With<U> {
        UnreadControlStream::new(f(self.io), self.role)
    }
}

impl<L, I, M> TypedStream for UnreadControlStream<L, I, M> {
    fn stream_type(&self) -> VarInt {
        Http3StreamType::Control.value()
    }
}

impl<L, I, M> fmt::Debug for UnreadControlStream<L, I, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnreadControlStream")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// Failures of reading the first frame of a control stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadFirstControlFrameError<E> {
    /// The head of the frame could not be read.
    #[snafu(display("could not read the first frame of a control stream"))]
    Head {
        /// The failure of reading it.
        source: ReadFrameHeadError<CriticalStreamError<E>>,
    },
    /// The first frame is not SETTINGS ([RFC 9114 §6.2.1]).
    ///
    /// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
    #[snafu(display(
        "the first frame of a control stream has the type {frame_type:?}, not SETTINGS"
    ))]
    MissingSettings {
        /// The type of the first frame.
        frame_type: VarInt,
    },
}

/// H3_CLOSED_CRITICAL_STREAM for a stream that ended, H3_MISSING_SETTINGS for
/// one whose first frame is not SETTINGS, and the code of a frame head whose
/// type is not allowed on a control stream. `None` when the stream fails.
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for ReadFirstControlFrameError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Head { source } => source.error_code(),
            Self::MissingSettings { .. } => Some(ErrorCode::H3_MISSING_SETTINGS),
        }
    }
}

/// A control stream of the peer ([RFC 9114 §6.2.1]), which is critical: it
/// is read through [`CriticalStream`], so its end, at a frame boundary or
/// inside a frame, is a failure of the stream with the code
/// H3_CLOSED_CRITICAL_STREAM, and it has no last frame.
///
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
pub struct ControlStream<L: FrameSetOn<ControlStreamKind>, I, M = ()> {
    frames: FrameStream<L, ControlStreamKind, CriticalStream<I>, M>,
}

impl<L: FrameSetOn<ControlStreamKind>, I, M> MapIo for ControlStream<L, I, M> {
    type Io = I;
    type With<U> = ControlStream<L, U, M>;

    fn map_io<U>(self, f: impl FnOnce(I) -> U) -> Self::With<U> {
        ControlStream {
            frames: self.frames.map_io(|critical| critical.map_io(f)),
        }
    }
}

impl<L: FrameSetOn<ControlStreamKind>, I, M: fmt::Debug> fmt::Debug for ControlStream<L, I, M>
where
    L::FrameType: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlStream")
            .field("frames", &self.frames)
            .finish()
    }
}

/// The frame a [`ControlStream`] on `I`, whose bytes carry the metadata `M`,
/// gives.
pub type ControlFrame<'s, L, I, M = ()> = Frame<
    FrameType<<L as FrameSetOn<ControlStreamKind>>::FrameType>,
    FramePayload<&'s mut CriticalStream<I>, &'s mut nitori_codec::payload::PayloadLimit<VarInt>>,
    M,
>;

/// The failure of reading a [`ControlStream`] on `I`.
pub type ControlStreamErrorOf<I> =
    ControlStreamError<<<CriticalStream<I> as ReceiverAccess>::Family as Read>::Error>;

/// Failures of reading the frames of a [`ControlStream`] after the first,
/// from a stream whose failures are `E`.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ControlStreamError<E> {
    /// The next frame could not be read.
    #[snafu(display("could not read the next frame of the control stream"))]
    Next {
        /// The failure of reading it.
        source: NextFrameError<E>,
    },
    /// A second SETTINGS frame ([RFC 9114 §7.2.4]).
    ///
    /// [RFC 9114 §7.2.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4
    #[snafu(display("received a second SETTINGS frame on the control stream"))]
    SecondSettings,
}

/// The code of the failure of reading the next frame; H3_FRAME_UNEXPECTED
/// for a second SETTINGS frame.
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for ControlStreamError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Next { source } => source.error_code(),
            Self::SecondSettings => Some(ErrorCode::H3_FRAME_UNEXPECTED),
        }
    }
}

/// Whether the frame type is SETTINGS.
fn is_settings<C: ClaimedValue>(frame_type: FrameType<C>) -> bool {
    matches!(frame_type, FrameType::Known(known) if known.value() == Http3FrameType::Settings.value())
}

impl<L: FrameSetOn<ControlStreamKind>, I, M: Clone> ControlStream<L, I, M> {
    /// The current frame, as [`FrameStream::frame`] gives it. The first one
    /// is SETTINGS ([RFC 9114 §6.2.1]):
    /// [`read_first_frame`](UnreadControlStream::read_first_frame) gives the
    /// stream only if it is.
    ///
    /// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
    pub fn frame(&mut self) -> ControlFrame<'_, L, I, M> {
        self.frames.frame()
    }
}

/// Advances a control stream to the next frame and rejects a second SETTINGS.
pub struct NextControlFrame<'s, L: FrameSetOn<ControlStreamKind>, M> {
    frames: NextFrame<'s, L, ControlStreamKind, M>,
}

impl<L, A, G, M, E> AccessOperation<A> for NextControlFrame<'_, L, M>
where
    L: FrameSetOn<ControlStreamKind>,
    A: ReceiverAccess<Family = PoisonableSource<G>>,
    G: Skip<
            Count: Clone + PartialOrd + Min<VarInt, Output = VarInt>,
            Metadata = M,
            Error = CriticalStreamError<E>,
        >,
    M: Combine,
    VarInt: Min<G::Count, Output = G::Count>,
    Infinite: Min<G::Count, Output = G::Count>,
{
    type Output = Result<(), ControlStreamError<CriticalStreamError<E>>>;

    type RunningOn = impl Future<Output = Self::Output>;
    fn run_on(mut self, mut io: A) -> Self::RunningOn {
        async move {
            let advanced = self
                .frames
                .reborrow()
                .run_on(&mut io)
                .await
                .context(control_stream_error::NextSnafu)?;
            check_advanced(advanced, self.frames.frame_type())
        }
    }
}

/// Advances a control stream to the next known frame and rejects a second SETTINGS.
pub struct NextKnownControlFrame<'s, L: FrameSetOn<ControlStreamKind>, M> {
    frames: NextKnownFrame<'s, L, ControlStreamKind, M>,
}

impl<L, A, G, M, E> AccessOperation<A> for NextKnownControlFrame<'_, L, M>
where
    L: FrameSetOn<ControlStreamKind>,
    A: ReceiverAccess<Family = PoisonableSource<G>>,
    G: Skip<
            Count: Clone + PartialOrd + Min<VarInt, Output = VarInt>,
            Metadata = M,
            Error = CriticalStreamError<E>,
        >,
    M: Combine,
    VarInt: Min<G::Count, Output = G::Count>,
    Infinite: Min<G::Count, Output = G::Count>,
{
    type Output = Result<(), ControlStreamError<CriticalStreamError<E>>>;

    type RunningOn = impl Future<Output = Self::Output>;
    fn run_on(mut self, mut io: A) -> Self::RunningOn {
        async move {
            let advanced = self
                .frames
                .reborrow()
                .run_on(&mut io)
                .await
                .context(control_stream_error::NextSnafu)?;
            check_advanced(advanced, self.frames.frame_type())
        }
    }
}

fn check_advanced<C: ClaimedValue, E>(
    advanced: bool,
    frame_type: FrameType<C>,
) -> Result<(), ControlStreamError<CriticalStreamError<E>>> {
    // Invariant: the wrapped critical stream reports its end as a failure.
    assert!(advanced, "a critical stream does not end");
    if is_settings(frame_type) {
        return Err(ControlStreamError::SecondSettings);
    }
    Ok(())
}

impl<L: FrameSetOn<ControlStreamKind>, I, M: Clone> ControlStream<L, I, M> {
    /// Moves to the next frame, as [`FrameStream::next_frame`] does. The
    /// stream never ends: its end is a failure. The first frame was SETTINGS,
    /// and no later frame may be.
    ///
    /// # Errors
    ///
    /// [`ControlStreamError`], whose failures of the stream are
    /// [`CriticalStreamError`].
    pub async fn next_frame<How: AccessMode, E>(
        &mut self,
    ) -> Result<ControlFrame<'_, L, I, M>, ControlStreamError<CriticalStreamError<E>>>
    where
        for<'a> NextControlFrame<'a, L, M>: AccessOperation<
                &'a mut Poisonable<CriticalStream<I>>,
                How,
                Output = Result<(), ControlStreamError<CriticalStreamError<E>>>,
            >,
    {
        self.frames
            .advance_with(|frames| NextControlFrame { frames })
            .await?;
        Ok(self.frame())
    }

    /// Moves to the next frame of a known type, as
    /// [`FrameStream::next_known_frame`] does.
    ///
    /// # Errors
    ///
    /// [`ControlStreamError`], as for [`next_frame`](Self::next_frame).
    pub async fn next_known_frame<How: AccessMode, E>(
        &mut self,
    ) -> Result<ControlFrame<'_, L, I, M>, ControlStreamError<CriticalStreamError<E>>>
    where
        for<'a> NextKnownControlFrame<'a, L, M>: AccessOperation<
                &'a mut Poisonable<CriticalStream<I>>,
                How,
                Output = Result<(), ControlStreamError<CriticalStreamError<E>>>,
            >,
    {
        self.frames
            .advance_with(|frames| NextKnownControlFrame {
                frames: NextKnownFrame::new(frames),
            })
            .await?;
        Ok(self.frame())
    }
}

impl<L: FrameSetOn<ControlStreamKind>, I, M> ControlStream<L, I, M> {
    /// The access, giving up the stream.
    pub fn into_io(self) -> I {
        self.frames.into_io().into_io()
    }
}

impl<L: FrameSetOn<ControlStreamKind>, I, M> TypedStream for ControlStream<L, I, M> {
    fn stream_type(&self) -> VarInt {
        Http3StreamType::Control.value()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Part, frame::GoawayId, stream::FrameStreamParts, test_support::PacedSlice};
    use nitori_call::__private::run_sync;
    use nitori_hetero::List;
    use nitori_io::Value;
    use sakuya_var_int::VarIntField;

    #[test]
    fn control_frames_advance_on_a_receiver() {
        type Parts = List![Part];
        // SETTINGS, a reserved frame, GOAWAY 4, then EOF.
        let bytes = [0x04, 0x00, 0x21, 0x01, 0xaa, 0x07, 0x01, 0x04];
        let mut io = Poisonable::new(CriticalStream::new(PacedSlice::new(&bytes)));
        let state = run_sync(FrameStream::<Parts, ControlStreamKind, _>::read(
            &mut io,
            Role::Client,
        ))
        .unwrap()
        .unwrap();
        let frames = FrameStream::from_parts(FrameStreamParts { io, state });
        let mut control = ControlStream { frames };
        assert!(is_settings(control.frame().frame_type()));
        let frame = run_sync(control.next_known_frame()).unwrap();
        let id = run_sync(
            frame
                .into_payload()
                .decode_to_end::<Value<VarIntField<GoawayId>, ()>, _>(),
        )
        .unwrap();
        assert_eq!(id.value.get().get().get(), 4);
        let error = run_sync(control.next_frame()).unwrap_err();
        assert_eq!(
            error.error_code(),
            Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM)
        );
    }
}
