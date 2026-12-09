//! The frames of the control stream and its SETTINGS requirement.
use super::{CriticalStream, CriticalStreamError, FrameStream, TypedStream};
use crate::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        Frame, FrameType, Http3FrameType,
        payload::{FramePayload, PayloadLimit},
        set::FrameSetOn,
    },
    registry::ClaimedValue,
    stream::{NextFrame, NextFrameError, NextKnownFrame, kind::ControlStreamKind},
    stream_type::Http3StreamType,
};
use nitori_call::{AccessMode, AccessOperation, ReceiverAccess};
use nitori_codec::{Poison, staged::MapIo};
use nitori_io::{Combine, Infinite, Min, Read, Skip};
use sakuya_var_int::VarInt;
use snafu::{ResultExt, Snafu};

/// A control stream of the peer ([RFC 9114 §6.2.1]), which is critical: it
/// is read through [`CriticalStream`], so its end, at a frame boundary or
/// inside a frame, is a failure of the stream with the code
/// H3_CLOSED_CRITICAL_STREAM, and it has no last frame.
///
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
pub struct ControlStream<L: FrameSetOn<ControlStreamKind>, I, M = ()> {
    pub(super) frames: FrameStream<L, ControlStreamKind, CriticalStream<I>, M>,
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

impl<L: FrameSetOn<ControlStreamKind>, I, M: core::fmt::Debug> core::fmt::Debug
    for ControlStream<L, I, M>
where
    L::FrameType: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ControlStream")
            .field("frames", &self.frames)
            .finish()
    }
}

/// The frame a [`ControlStream`] on `I`, whose bytes carry the metadata `M`,
/// gives.
pub type ControlFrame<'s, L, I, M = ()> = Frame<
    FrameType<<L as FrameSetOn<ControlStreamKind>>::FrameType>,
    FramePayload<&'s mut CriticalStream<I>, &'s mut PayloadLimit>,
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
    /// is SETTINGS ([RFC 9114 §6.2.1]): the stream is read only if it is.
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

impl<L, A, M, E> AccessOperation<A> for NextControlFrame<'_, L, M>
where
    L: FrameSetOn<ControlStreamKind>,
    A: ReceiverAccess<
        Family: Poison
                    + Skip<
            Count: Clone + Min<u64, Output = u64>,
            Metadata = M,
            Error = CriticalStreamError<E>,
        >,
    >,
    M: Combine + Unpin,
    u64: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
    Infinite: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
{
    type Output = Result<(), ControlStreamError<CriticalStreamError<E>>>;

    async fn run_on(mut self, io: &mut A) -> Self::Output {
        let advanced = self
            .frames
            .reborrow()
            .run_on(io)
            .await
            .context(control_stream_error::NextSnafu)?;
        check_advanced(advanced, self.frames.frame_type())
    }
}

/// Advances a control stream to the next known frame and rejects a second SETTINGS.
pub struct NextKnownControlFrame<'s, L: FrameSetOn<ControlStreamKind>, M> {
    frames: NextKnownFrame<'s, L, ControlStreamKind, M>,
}

impl<L, A, M, E> AccessOperation<A> for NextKnownControlFrame<'_, L, M>
where
    L: FrameSetOn<ControlStreamKind>,
    A: ReceiverAccess<
        Family: Poison
                    + Skip<
            Count: Clone + Min<u64, Output = u64>,
            Metadata = M,
            Error = CriticalStreamError<E>,
        >,
    >,
    M: Combine + Unpin,
    u64: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
    Infinite: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
{
    type Output = Result<(), ControlStreamError<CriticalStreamError<E>>>;

    async fn run_on(mut self, io: &mut A) -> Self::Output {
        let advanced = self
            .frames
            .reborrow()
            .run_on(io)
            .await
            .context(control_stream_error::NextSnafu)?;
        check_advanced(advanced, self.frames.frame_type())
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
                CriticalStream<I>,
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
                CriticalStream<I>,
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
    use crate::{
        Part, Role, frame::GoawayId, stream::FrameStreamParts, test_support::RecordedSlice,
    };
    use frunk_core::HList;
    use nitori_call::__private::run_sync;
    use nitori_io::Value;
    use sakuya_var_int::VarIntField;

    #[test]
    fn control_frames_advance_on_a_receiver() {
        type Parts = HList![Part];
        // SETTINGS, a reserved frame, GOAWAY 4, then EOF.
        let bytes = [0x04, 0x00, 0x21, 0x01, 0xaa, 0x07, 0x01, 0x04];
        let mut io = CriticalStream::new(RecordedSlice::new(&bytes));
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
