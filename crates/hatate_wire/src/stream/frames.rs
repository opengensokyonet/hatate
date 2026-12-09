//! The frames of a stream and its progress through their payloads.
use super::kind::StreamKind;
use crate::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        Frame, FrameType,
        codec::{ReadFrameHeadError, check_frame_type, read_length, read_type},
        payload::{FramePayload, PayloadError, PayloadLimit, PayloadSource},
        set::FrameSetOn,
    },
};
use core::marker::PhantomData;
use hatate_qpack::progress::{Progress, TrackProgress};
use nitori_call::{AccessMode, AccessOperation, AccessPlan, Lent, ReceiverAccess};
use nitori_codec::staged::MapIo;
use nitori_io::{Combine, Infinite, Min, Read, Skip, Value};
use sakuya_var_int::{VarInt, VarIntField};
use snafu::Snafu;

/// A stream that carries frames, of kind `K` in a connection whose list of
/// parts is `L`, and its current frame.
///
/// It holds the receiver or access `I`, the head of the current frame, and
/// its payload limit. It is made at its first frame
/// ([`read`](Self::read)) and always has a current frame: after the stream
/// ends at a frame boundary it keeps the last one, whose payload is then
/// empty.
///
/// The frame [`frame`](Self::frame) gives has a [`FramePayload`] that borrows
/// the stream and its payload limit. [`next_frame`](Self::next_frame) skips
/// the remaining payload. Skipping resumes where it stopped if the call is
/// dropped, and so does a call dropped or failing before it read any byte of
/// the next head. A stream whose next head was begun but not read whole,
/// because the call was dropped, failed or the head was rejected, is
/// interrupted and is abandoned. [`into_io`](Self::into_io) gives the IO back.
///
/// [`into_parts`](Self::into_parts) splits the stream into the IO and the
/// [`FrameStreamState`], which reads the frames on any IO it is given, and
/// [`from_parts`](Self::from_parts) joins them again. The split lets a
/// wrapper around the IO own the state and lend both to the code that reads
/// a payload.
#[derive(MapIo)]
#[map_io(I)]
pub struct FrameStream<L: FrameSetOn<K>, K: StreamKind, I, M = ()> {
    io: I,
    state: FrameStreamState<L, K, M>,
}

/// The position of a [`FrameStream`] in its stream, without the IO: the
/// role of this endpoint, the head of the current frame, and what is left of
/// its payload.
///
/// A state is made by [`FrameStream::into_parts`] and goes back to a stream
/// by [`FrameStream::from_parts`]. It reads on the IO it is given, which must
/// be the IO it was split from, at the place the state left it. Every
/// method that reads takes the IO by `&mut`.
///
/// - [`advance`](Self::advance) skips what is left of the current payload
///   and reads the next frame head, as
///   [`FrameStream::next_frame`] does, with the same checks of the frame
///   type for the stream kind and the role ([RFC 9114 §7.2]), the same
///   resumption of an interrupted skip and the same interruption of a head
///   begun and not read whole.
/// - [`payload_access`](Self::payload_access) gives access to the rest of the
///   current payload.
///
/// [RFC 9114 §7.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2
pub struct FrameStreamState<L: FrameSetOn<K>, K: StreamKind, M> {
    role: Role,
    head: Head<L, K, M>,
    limit: PayloadLimit,
    next_head: NextHead,
    marker: PhantomData<fn() -> (L, K)>,
}

/// The two halves of a [`FrameStream`]: the IO it reads, and its
/// [`FrameStreamState`].
///
/// Made by [`FrameStream::into_parts`]; [`FrameStream::from_parts`] joins
/// them again. The state must be joined with the IO it was split from, or
/// with the same stream behind another handle, and not changed in between
/// except through the state's own methods.
pub struct FrameStreamParts<L: FrameSetOn<K>, K: StreamKind, I, M = ()> {
    /// The receiver or access the stream reads.
    pub io: I,
    /// The current frame and the progress through it.
    pub state: FrameStreamState<L, K, M>,
}

impl<L: FrameSetOn<K>, K: StreamKind, I: core::fmt::Debug, M: core::fmt::Debug> core::fmt::Debug
    for FrameStreamParts<L, K, I, M>
where
    L::FrameType: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FrameStreamParts")
            .field("io", &self.io)
            .field("state", &self.state)
            .finish()
    }
}

#[derive(Debug)]
enum NextHead {
    /// No byte of the next head has been read.
    NotBegun,
    /// Bytes of the next head were read, and the head is unfinished.
    Begun,
    /// The stream ended at a frame boundary.
    Ended,
}

impl TrackProgress for NextHead {
    fn progressed(&mut self) {
        if let Self::NotBegun = self {
            *self = Self::Begun;
        }
    }
}

/// The head of a frame that a [`FrameStream`] of `L` on `K` reads, with
/// the metadata `M` of its bytes.
type Head<L, K, M> = Frame<FrameType<<L as FrameSetOn<K>>::FrameType>, (), M>;

/// Reads the Length of the frame whose Type `r#type` was read, after
/// checking the type, or `None` at the end of the stream.
async fn read_after_type<
    L: FrameSetOn<K>,
    K: StreamKind,
    I: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine + Unpin,
>(
    io: &mut I,
    role: Role,
    r#type: Value<VarIntField<VarInt>, M>,
) -> Result<Head<L, K, M>, ReadFrameHeadError<<I::Family as Read>::Error>> {
    let frame_type = check_frame_type::<L, K>(r#type.value.get(), role)
        .map_err(|source| ReadFrameHeadError::Unexpected { source })?;
    let length = read_length(&mut *io)
        .await
        .map_err(|source| ReadFrameHeadError::Frame { source })?;
    // invariant: the frame type is the value that was read at this width.
    let value =
        VarIntField::new(frame_type, r#type.value.width()).expect("the width held the value");
    Ok(Frame::from_parts(
        Value {
            value,
            metadata: r#type.metadata,
        },
        length,
        (),
    ))
}

/// Reads and checks the head of the next frame, or `None` at the end of the
/// stream.
async fn read_head<
    L: FrameSetOn<K>,
    K: StreamKind,
    I: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine + Unpin,
>(
    io: &mut I,
    role: Role,
) -> Result<Option<Head<L, K, M>>, ReadFrameHeadError<<I::Family as Read>::Error>> {
    let Some(r#type) = read_type(&mut *io)
        .await
        .map_err(|source| ReadFrameHeadError::Frame { source })?
    else {
        return Ok(None);
    };
    read_after_type::<L, K, I, M>(io, role, r#type)
        .await
        .map(Some)
}

type StreamKinds<L, K, M> = PhantomData<fn() -> (L, K, M)>;

/// Reads the first frame head of a stream, checking its type for the
/// stream kind and receiving role. At a frame boundary, EOF gives `None`.
pub struct ReadFrameStream<L, K, M> {
    role: Role,
    marker: StreamKinds<L, K, M>,
}

impl<L, K, A, M> AccessOperation<A> for ReadFrameStream<L, K, M>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    A: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine + Unpin,
{
    type Output = Result<Option<Head<L, K, M>>, ReadFrameHeadError<<A::Family as Read>::Error>>;

    async fn run_on(self, io: &mut A) -> Self::Output {
        read_head::<L, K, A, M>(io, self.role).await
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, I, M> FrameStream<L, K, I, M> {
    /// Reads the first frame of the stream `io` at an endpoint of role
    /// `role`, which receives the frames, and gives the stream at it.
    ///
    /// Returns `None` if the stream ends before the first byte.
    ///
    /// # Errors
    ///
    /// [`ReadFrameHeadError`]; its [`ErrorCodeOf::error_code`] gives the
    /// connection error the failure calls for, if any.
    pub async fn read<How: AccessMode, E>(
        mut io: I,
        role: Role,
    ) -> Result<Option<Self>, ReadFrameHeadError<E>>
    where
        ReadFrameStream<L, K, M>:
            AccessOperation<I, How, Output = Result<Option<Head<L, K, M>>, ReadFrameHeadError<E>>>,
    {
        let head = ReadFrameStream {
            role,
            marker: PhantomData,
        }
        .run_on(&mut io)
        .await?;
        Ok(head.map(|head| Self::at(io, role, head)))
    }

    /// The stream `io` whose first frame has the Type `r#type`, already
    /// read: checks the type and reads the Length.
    pub(crate) async fn with_type(
        mut io: I,
        role: Role,
        r#type: Value<VarIntField<VarInt>, M>,
    ) -> Result<Self, ReadFrameHeadError<<I::Family as Read>::Error>>
    where
        I: ReceiverAccess<Family: Read<Metadata = M>>,
        M: Combine + Unpin,
    {
        let head = read_after_type::<L, K, I, M>(&mut io, role, r#type).await?;
        Ok(Self::at(io, role, head))
    }

    fn at(io: I, role: Role, frame: Head<L, K, M>) -> Self {
        Self {
            io,
            state: FrameStreamState {
                role,
                limit: PayloadLimit::new(frame.length().get().get()),
                head: frame,
                next_head: NextHead::NotBegun,
                marker: PhantomData,
            },
        }
    }
}

type BorrowedPayload<'s, I> = FramePayload<&'s mut I, &'s mut PayloadLimit>;

impl<L: FrameSetOn<K>, K: StreamKind, I, M: Clone> FrameStream<L, K, I, M> {
    /// The current frame, with the metadata of the bytes of its head. Its
    /// payload lends the stream limited to what is left of the payload,
    /// which ends at the end of the payload.
    pub fn frame(&mut self) -> Frame<FrameType<L::FrameType>, BorrowedPayload<'_, I>, M> {
        self.state
            .head
            .clone()
            .map_payload(|()| FramePayload::borrowing(&mut self.io, &mut self.state.limit))
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, I, M> FrameStream<L, K, I, M> {
    pub(super) fn frame_type(&self) -> FrameType<L::FrameType> {
        self.state.frame_type()
    }

    /// The role of this endpoint, which receives the frames.
    pub const fn role(&self) -> Role {
        self.state.role()
    }

    /// The receiver or access, giving up the stream, wherever it is.
    pub fn into_io(self) -> I {
        self.io
    }

    /// Splits the stream into the IO and the state of the frames, to read
    /// them apart ([`FrameStreamState`]).
    pub fn into_parts(self) -> FrameStreamParts<L, K, I, M> {
        FrameStreamParts {
            io: self.io,
            state: self.state,
        }
    }

    /// Joins the IO and the state of a stream split by
    /// [`into_parts`](Self::into_parts).
    pub fn from_parts(parts: FrameStreamParts<L, K, I, M>) -> Self {
        Self {
            io: parts.io,
            state: parts.state,
        }
    }

    pub(super) async fn advance_with<'s, How: AccessMode, O>(
        &'s mut self,
        wrap: impl FnOnce(NextFrame<'s, L, K, M>) -> O,
    ) -> O::Output
    where
        O: AccessOperation<I, How>,
    {
        wrap(NextFrame {
            state: &mut self.state,
        })
        .run_on(&mut self.io)
        .await
    }
}

/// Skips the current payload and advances to the next frame. Returns
/// whether there is a next frame or the stream ended at the frame boundary.
pub struct NextFrame<'s, L: FrameSetOn<K>, K: StreamKind, M> {
    state: &'s mut FrameStreamState<L, K, M>,
}

impl<L: FrameSetOn<K>, K: StreamKind, M> NextFrame<'_, L, K, M> {
    pub(super) fn reborrow(&mut self) -> NextFrame<'_, L, K, M> {
        NextFrame { state: self.state }
    }

    pub(super) fn frame_type(&self) -> FrameType<L::FrameType> {
        self.state.head.frame_type()
    }
}

impl<L, K, A, M> AccessOperation<A> for NextFrame<'_, L, K, M>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    A: ReceiverAccess<Family: Skip<Count: Clone + Min<u64, Output = u64>, Metadata = M>>,
    M: Combine + Unpin,
    u64: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
    Infinite: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
{
    type Output = Result<bool, NextFrameError<<A::Family as Read>::Error>>;

    async fn run_on(self, io: &mut A) -> Self::Output {
        self.state.advance(io).await
    }
}

/// Skips to the next frame whose type a part has on the stream. Returns
/// whether a known frame was found or the stream ended at a frame boundary.
pub struct NextKnownFrame<'s, L: FrameSetOn<K>, K: StreamKind, M> {
    frames: NextFrame<'s, L, K, M>,
}

impl<'s, L: FrameSetOn<K>, K: StreamKind, M> NextKnownFrame<'s, L, K, M> {
    pub(super) fn new(frames: NextFrame<'s, L, K, M>) -> Self {
        Self { frames }
    }

    pub(super) fn reborrow(&mut self) -> NextKnownFrame<'_, L, K, M> {
        NextKnownFrame::new(self.frames.reborrow())
    }

    pub(super) fn frame_type(&self) -> FrameType<L::FrameType> {
        self.frames.frame_type()
    }
}

impl<L, K, A, M> AccessOperation<A> for NextKnownFrame<'_, L, K, M>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    A: ReceiverAccess<Family: Skip<Count: Clone + Min<u64, Output = u64>, Metadata = M>>,
    M: Combine + Unpin,
    u64: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
    Infinite: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
{
    type Output = Result<bool, NextFrameError<<A::Family as Read>::Error>>;

    async fn run_on(mut self, io: &mut A) -> Self::Output {
        while self.frames.reborrow().run_on(io).await? {
            if let FrameType::Known(_) = self.frame_type() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, I, M: Clone> FrameStream<L, K, I, M> {
    /// Skips what is left of the current frame and reads the next frame,
    /// which becomes the current one.
    ///
    /// Returns `None` if the stream ends at the frame boundary; the stream
    /// keeps the last frame, and every later call returns `None` too.
    ///
    /// The payload is skipped on the stream, which therefore skips
    /// ([`Skip`]); compose [`ReadSkip`](nitori_io::adapters::ReadSkip) or
    /// [`ReadChunkSkip`](nitori_io::adapters::ReadChunkSkip) onto a stream
    /// that only reads.
    ///
    /// # Errors
    ///
    /// [`NextFrameError`]; its [`ErrorCodeOf::error_code`] gives the
    /// connection error the failure calls for, if any.
    pub async fn next_frame<'s, How: AccessMode, E>(
        &'s mut self,
    ) -> Result<Option<Frame<FrameType<L::FrameType>, BorrowedPayload<'s, I>, M>>, NextFrameError<E>>
    where
        for<'a> NextFrame<'a, L, K, M>:
            AccessOperation<I, How, Output = Result<bool, NextFrameError<E>>>,
    {
        Ok(self
            .advance_with(core::convert::identity)
            .await?
            .then(|| self.frame()))
    }

    /// Reads frames as [`next_frame`](Self::next_frame) does until one of a
    /// type a part has on this kind of stream, skipping the reserved and
    /// unknown ones ([RFC 9114 §9]).
    ///
    /// # Errors
    ///
    /// [`NextFrameError`], as for [`next_frame`](Self::next_frame).
    ///
    /// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
    pub async fn next_known_frame<'s, How: AccessMode, E>(
        &'s mut self,
    ) -> Result<Option<Frame<FrameType<L::FrameType>, BorrowedPayload<'s, I>, M>>, NextFrameError<E>>
    where
        for<'a> NextKnownFrame<'a, L, K, M>:
            AccessOperation<I, How, Output = Result<bool, NextFrameError<E>>>,
    {
        Ok(self
            .advance_with(NextKnownFrame::new)
            .await?
            .then(|| self.frame()))
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, M> FrameStreamState<L, K, M> {
    /// The type of the current frame.
    pub fn frame_type(&self) -> FrameType<L::FrameType> {
        self.head.frame_type()
    }

    /// The Length of the current frame, in bytes of its payload.
    pub fn length(&self) -> u64 {
        self.head.length().get().get()
    }

    /// The bytes of the payload of the current frame that are not read or
    /// skipped yet.
    pub const fn remaining(&self) -> u64 {
        self.limit.remaining()
    }

    /// The role of this endpoint, which receives the frames.
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Access to the rest of the payload of the current frame on `io`:
    /// reads and skips end at the end of the payload, which this state keeps
    /// count of, so whoever consumes the access cannot read the next frame.
    ///
    /// The access reads and skips as `io` does, and reports its exact
    /// remaining length; a stream that ends inside the payload is a
    /// truncated frame ([`PayloadError::Truncated`]). It also keeps the
    /// record of the [`Whole`](nitori_codec::Whole) values read from the
    /// payload.
    pub fn payload_access<'a, A: ReceiverAccess>(
        &'a mut self,
        io: &'a mut A,
    ) -> impl AccessPlan<'a, Family = PayloadSource<Lent<A::Family>>, Lentness = A::Lentness> {
        self.limit.access_plan(io)
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, M: Combine + Unpin> FrameStreamState<L, K, M> {
    /// Skips what is left of the current payload on `io` and reads the next
    /// frame head, which becomes the current one. Returns whether there is
    /// a next frame, or `false` if the stream ended at the frame boundary;
    /// every later call returns `false` too.
    ///
    /// The call is cancellation safe as [`FrameStream::next_frame`] is:
    /// skipping resumes where it stopped, and so does a call dropped or
    /// failing before it read any byte of the next head. A head begun and not
    /// read whole, or rejected, interrupts the state ([`NextFrameError::Interrupted`]).
    ///
    /// # Errors
    ///
    /// [`NextFrameError`]; its [`ErrorCodeOf::error_code`] gives the
    /// connection error the failure calls for, if any.
    pub async fn advance<A>(
        &mut self,
        io: &mut A,
    ) -> Result<bool, NextFrameError<<A::Family as Read>::Error>>
    where
        A: ReceiverAccess<Family: Skip<Count: Clone + Min<u64, Output = u64>, Metadata = M>>,
        u64: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
        Infinite: Min<<A::Family as Skip>::Count, Output = <A::Family as Skip>::Count>,
    {
        match self.next_head {
            NextHead::Ended => return Ok(false),
            NextHead::Begun => return Err(NextFrameError::Interrupted),
            NextHead::NotBegun => {}
        }
        if self.limit.remaining() != 0 {
            self.limit
                .skip_to_end(io)
                .await
                .map_err(|source| NextFrameError::Skip { source })?;
        }
        let mut io = Progress::borrowing(io, &mut self.next_head);
        match read_head::<L, K, _, M>(&mut io, self.role).await {
            Ok(Some(frame)) => {
                self.limit = PayloadLimit::new(frame.length().get().get());
                self.head = frame;
                self.next_head = NextHead::NotBegun;
                Ok(true)
            }
            Ok(None) => {
                self.next_head = NextHead::Ended;
                Ok(false)
            }
            Err(source) => Err(NextFrameError::Head { source }),
        }
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, M: core::fmt::Debug> core::fmt::Debug
    for FrameStreamState<L, K, M>
where
    L::FrameType: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.fmt_as("FrameStreamState", f)
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, M: core::fmt::Debug> FrameStreamState<L, K, M>
where
    L::FrameType: core::fmt::Debug,
{
    /// Writes the state as a struct of the given name.
    fn fmt_as(&self, name: &str, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct(name)
            .field("role", &self.role)
            .field(
                "type",
                &Value {
                    value: self.head.r#type(),
                    metadata: self.head.type_metadata(),
                },
            )
            .field(
                "length",
                &Value {
                    value: self.head.length(),
                    metadata: self.head.length_metadata(),
                },
            )
            .field("payload", &self.limit)
            .field("next_head", &self.next_head)
            .finish_non_exhaustive()
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, I, M: core::fmt::Debug> core::fmt::Debug
    for FrameStream<L, K, I, M>
where
    L::FrameType: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.state.fmt_as("FrameStream", f)
    }
}

/// Failures of [`FrameStream::next_frame`].
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum NextFrameError<E> {
    /// What was left of the current frame could not be skipped; the stream is
    /// inside it.
    #[snafu(display("could not skip the rest of the frame"))]
    Skip {
        /// The failure of skipping the payload.
        source: PayloadError<E>,
    },
    /// The head of the next frame could not be read, or was rejected.
    #[snafu(display("could not read the next frame"))]
    Head {
        /// The failure of reading the head.
        source: ReadFrameHeadError<E>,
    },
    /// An earlier call began reading a head and did not complete it, or
    /// failed after it began: the stream is inside a frame head and is
    /// abandoned.
    #[snafu(display("frame stream is inside a frame head"))]
    Interrupted,
}

/// The code of the failure of skipping or reading; `None` for an
/// interrupted stream, whose failure was reported before.
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for NextFrameError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Skip { source } => source.error_code(),
            Self::Head { source } => source.error_code(),
            Self::Interrupted => None,
        }
    }
}
