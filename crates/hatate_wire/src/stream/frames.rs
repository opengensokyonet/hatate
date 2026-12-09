//! The frames of a stream and its progress through their payloads.
use super::kind::StreamKind;
use crate::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        Frame, FrameType,
        codec::{ReadFrameError, ReadFrameHeadError, check_frame_type, read_length, read_type},
        payload::{FramePayload, PayloadError, PayloadLimit},
        set::FrameSetOn,
    },
    poisonable::{Poisonable, PoisonableSource},
};
use core::marker::PhantomData;
use nitori_call::{AccessMode, AccessOperation, ReceiverAccess};
use nitori_codec::{DecodeFrom, DecodeOn, PoisonError, Whole, staged::MapIo};
use nitori_io::{Combine, Infinite, Min, Read, Skip, Value};
use sakuya_var_int::{VarInt, VarIntField};
use snafu::Snafu;

/// A stream that carries frames, of kind `K` in a connection whose list of
/// parts is `L`, and its current frame.
///
/// It holds the receiver or access `I` with the poison state of the heads
/// read from it ([`Poisonable`]), the head of the current frame, and its
/// payload limit. It is made at its first frame: the caller makes a
/// [`Poisonable`], reads the first head on it ([`read`](Self::read)), and
/// joins the state it gives with the IO ([`from_parts`](Self::from_parts)).
/// It always has a current frame: after the stream ends at a frame boundary it
/// keeps the last one, whose payload is then empty.
///
/// The frame [`frame`](Self::frame) gives has a [`FramePayload`] that borrows
/// the stream and its payload limit. [`next_frame`](Self::next_frame) skips
/// the remaining payload. Skipping resumes where it stopped if the call is
/// dropped.
///
/// # Integrity of the heads
///
/// The stream keeps the poison state of the [`Whole`] values read from its IO
/// ([`Poisonable`]); the IO itself is any receiver or access. Each head is
/// read as one. A call dropped before the first byte of a head leaves the IO
/// as it was; one dropped or failing after a byte leaves the stream refusing
/// every read ([`NextFrameError::Refused`]). A head whose type was rejected
/// was read whole, so the stream is not poisoned; it remembers the rejection
/// and is abandoned ([`NextFrameError::Rejected`]).
/// [`into_io`](Self::into_io) gives the IO back, without the poison state.
///
/// [`into_parts`](Self::into_parts) splits the stream into the IO and its
/// [`FrameStreamState`], and [`from_parts`](Self::from_parts) joins them
/// again: the IO can be changed for another handle on the same stream, such
/// as the stream inside a wrapper, without losing the place in the frames.
pub struct FrameStream<L: FrameSetOn<K>, K: StreamKind, I, M = ()> {
    io: Poisonable<I>,
    state: FrameStreamState<L, K, M>,
}

impl<L: FrameSetOn<K>, K: StreamKind, I, M> MapIo for FrameStream<L, K, I, M> {
    type Io = I;
    type With<U> = FrameStream<L, K, U, M>;

    fn map_io<U>(self, f: impl FnOnce(I) -> U) -> FrameStream<L, K, U, M> {
        FrameStream {
            io: self.io.map_io(f),
            state: self.state,
        }
    }
}

/// The position of a [`FrameStream`] in its stream, without the IO: the
/// role of this endpoint, the head of the current frame, and what is left of
/// its payload.
///
/// A state is made by [`FrameStream::into_parts`] and goes back to a stream
/// by [`FrameStream::from_parts`], with the IO it was split from or another
/// handle on the same stream, at the place the state left it. It is opaque:
/// the frames are read through the stream.
pub struct FrameStreamState<L: FrameSetOn<K>, K: StreamKind, M> {
    role: Role,
    head: Head<L, K, M>,
    limit: PayloadLimit,
    next_head: NextHead,
    marker: PhantomData<fn() -> (L, K)>,
}

/// The two halves of a [`FrameStream`]: the IO it reads, with its poison
/// state, and its [`FrameStreamState`].
///
/// Made by [`FrameStream::into_parts`]; [`FrameStream::from_parts`] joins
/// them again. The state must be joined with the IO it was split from, or
/// with the same stream behind another handle, which is not read in
/// between, and with the poison state of that IO.
pub struct FrameStreamParts<L: FrameSetOn<K>, K: StreamKind, I, M = ()> {
    /// The receiver or access the stream reads, and the poison state of the
    /// heads read from it.
    pub io: Poisonable<I>,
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

/// What is known of the next head. A head begun and not completed is not
/// kept here: the poison state refuses the reads that follow it ([`Whole`]).
#[derive(Debug)]
enum NextHead {
    /// The next head is yet to be read.
    Unread,
    /// The stream ended at a frame boundary.
    Ended,
    /// The head was read whole and its type was rejected: the stream is
    /// abandoned. The poison state is clean, and cannot tell.
    Rejected,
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

/// The Type and Length of a frame, as read and before the type is checked.
struct HeadBytes<M> {
    r#type: Value<VarIntField<VarInt>, M>,
    length: Value<VarIntField<VarInt>, M>,
}

/// The head of the next frame as one value, or `None` if the stream ends
/// before its first byte: the value that is read as a [`Whole`].
///
/// The type is checked after the value is read: the check needs the role of
/// the endpoint, which a [`DecodeOn`] value has no place for.
struct NextHeadBytes<M>(Option<HeadBytes<M>>);

impl<S, M> DecodeOn<S> for NextHeadBytes<M>
where
    S: ReceiverAccess<Family: Read<Metadata = M>>,
    M: Combine + Unpin,
{
    type Error = ReadFrameError<<S::Family as Read>::Error>;

    async fn decode_on(io: &mut S) -> Result<Self, Self::Error> {
        let Some(r#type) = read_type(&mut *io).await? else {
            return Ok(Self(None));
        };
        let length = read_length(&mut *io).await?;
        Ok(Self(Some(HeadBytes { r#type, length })))
    }
}

/// Reads the head of the next frame as a [`Whole`] value on the poisonable IO
/// that `io` reaches, and checks its type, or `None` at the end of the stream
/// before the first byte.
///
/// A call dropped before the first byte leaves `io` as it was; one dropped or
/// failing after it leaves the poison state refusing every read.
async fn read_head<L, K, A, G, M>(
    io: &mut A,
    role: Role,
) -> Result<Option<Head<L, K, M>>, ReadFirstFrameError<<G as Read>::Error>>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    A: ReceiverAccess<Family = PoisonableSource<G>>,
    G: Read<Metadata = M>,
    M: Combine + Unpin,
{
    let Whole(NextHeadBytes(bytes)) = match Whole::<NextHeadBytes<M>>::decode_from(&mut *io).await {
        Ok(whole) => whole,
        Err(source) => {
            return Err(match source.into_host() {
                Ok(source) => ReadFirstFrameError::Head {
                    source: ReadFrameHeadError::Frame { source },
                },
                Err(source) => ReadFirstFrameError::Refused { source },
            });
        }
    };
    let Some(HeadBytes { r#type, length }) = bytes else {
        return Ok(None);
    };
    let frame_type = check_frame_type::<L, K>(r#type.value.get(), role).map_err(|source| {
        ReadFirstFrameError::Head {
            source: ReadFrameHeadError::Unexpected { source },
        }
    })?;
    // invariant: the frame type is the value that was read at this width.
    let value =
        VarIntField::new(frame_type, r#type.value.width()).expect("the width held the value");
    Ok(Some(Frame::from_parts(
        Value {
            value,
            metadata: r#type.metadata,
        },
        length,
        (),
    )))
}

type StreamKinds<L, K, M> = PhantomData<fn() -> (L, K, M)>;

/// Reads the first frame head of a stream, checking its type for the
/// stream kind and receiving role, and gives the [`FrameStreamState`] at it.
/// At a frame boundary, EOF gives `None`.
///
/// The IO is borrowed with its poison state ([`Poisonable`]): see
/// [`FrameStream::read`].
pub struct ReadFrameStream<L, K, M> {
    role: Role,
    marker: StreamKinds<L, K, M>,
}

impl<L, K, A, G, M> AccessOperation<A> for ReadFrameStream<L, K, M>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    A: ReceiverAccess<Family = PoisonableSource<G>>,
    G: Read<Metadata = M>,
    M: Combine + Unpin,
{
    type Output = Result<Option<FrameStreamState<L, K, M>>, ReadFirstFrameError<G::Error>>;

    async fn run_on(self, io: &mut A) -> Self::Output {
        let head = read_head::<L, K, A, G, M>(io, self.role).await?;
        Ok(head.map(|head| FrameStreamState::at(self.role, head)))
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, I, M> FrameStream<L, K, I, M> {
    /// Reads the first frame of the stream `io` at an endpoint of role
    /// `role`, which receives the frames, and gives the state of a stream at
    /// it: [`from_parts`](Self::from_parts) joins it with `io`.
    ///
    /// Returns `None` if the stream ends before the first byte.
    ///
    /// The first head is read as a [`Whole`] value on the borrowed `io`. A
    /// call dropped before the first byte leaves `io` as it was, and a read
    /// of it again gives the same head. One dropped or failing after a byte
    /// leaves the poison state of `io` refusing every read
    /// ([`ReadFirstFrameError::Refused`]); the stream cannot be made from it.
    ///
    /// # Errors
    ///
    /// [`ReadFirstFrameError`]; its [`ErrorCodeOf::error_code`] gives the
    /// connection error the failure calls for, if any.
    pub async fn read<How: AccessMode, E>(
        io: &mut Poisonable<I>,
        role: Role,
    ) -> Result<Option<FrameStreamState<L, K, M>>, ReadFirstFrameError<E>>
    where
        ReadFrameStream<L, K, M>: AccessOperation<
                Poisonable<I>,
                How,
                Output = Result<Option<FrameStreamState<L, K, M>>, ReadFirstFrameError<E>>,
            >,
    {
        ReadFrameStream {
            role,
            marker: PhantomData,
        }
        .run_on(io)
        .await
    }

    /// The stream `io` at its first frame, read on a poison state of its own:
    /// `None` if the stream ends before the first byte. The state is new, so
    /// the IO cannot refuse the read.
    pub(crate) async fn start<How: AccessMode, E>(
        io: I,
        role: Role,
    ) -> Result<Option<Self>, ReadFrameHeadError<E>>
    where
        ReadFrameStream<L, K, M>: AccessOperation<
                Poisonable<I>,
                How,
                Output = Result<Option<FrameStreamState<L, K, M>>, ReadFirstFrameError<E>>,
            >,
    {
        let mut io = Poisonable::new(io);
        match Self::read::<How, E>(&mut io, role).await {
            Ok(state) => Ok(state.map(|state| Self::from_parts(FrameStreamParts { io, state }))),
            Err(ReadFirstFrameError::Head { source }) => Err(source),
            // invariant: a poison state that nothing has been read on does
            // not refuse, and the read does not poison it before it returns.
            Err(ReadFirstFrameError::Refused { .. }) => {
                unreachable!("a new poison state refuses nothing")
            }
        }
    }

    /// The stream `io` whose first frame has the Type `r#type`, already
    /// read: checks the type and reads the Length, then keeps the poison state
    /// of the heads from here on. The Length is read before the poison state
    /// starts, as the Type was: a call dropped in between leaves nothing to
    /// refuse.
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
            io: Poisonable::new(io),
            state: FrameStreamState::at(role, frame),
        }
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, M> FrameStreamState<L, K, M> {
    /// The state at the first frame, whose head is `frame`.
    fn at(role: Role, frame: Head<L, K, M>) -> Self {
        Self {
            role,
            limit: PayloadLimit::new(frame.length().get().get()),
            head: frame,
            next_head: NextHead::Unread,
            marker: PhantomData,
        }
    }
}

/// The payload of the current frame, which borrows the IO of the stream
/// without its poison state (see [`FrameStream::frame`]).
type BorrowedPayload<'s, I> = FramePayload<&'s mut I, &'s mut PayloadLimit>;

impl<L: FrameSetOn<K>, K: StreamKind, I, M: Clone> FrameStream<L, K, I, M> {
    /// The current frame, with the metadata of the bytes of its head. Its
    /// payload lends the stream limited to what is left of the payload,
    /// which ends at the end of the payload.
    ///
    /// The payload reads the IO itself, not through the poison state of the
    /// heads: a payload exists only while no head is being read, and when a
    /// read of a head was dropped midway, what is left of the payload of the
    /// frame it came after is nothing, so it reads nothing. Its errors are
    /// those of the IO, and the values read from it have a poison state of
    /// their own.
    pub fn frame(&mut self) -> Frame<FrameType<L::FrameType>, BorrowedPayload<'_, I>, M> {
        self.state
            .head
            .clone()
            .map_payload(|()| FramePayload::borrowing(self.io.get_mut(), &mut self.state.limit))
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

    /// The receiver or access, giving up the stream and the poison state,
    /// wherever it is.
    pub fn into_io(self) -> I {
        self.io.into_inner()
    }

    /// Splits the stream into the IO with its poison state and the state of
    /// the frames, to read them apart ([`FrameStreamState`]).
    pub fn into_parts(self) -> FrameStreamParts<L, K, I, M> {
        FrameStreamParts {
            io: self.io,
            state: self.state,
        }
    }

    /// Joins the IO with its poison state and the state of a stream split by
    /// [`into_parts`](Self::into_parts), or of the first head read on the
    /// [`Poisonable`] ([`read`](Self::read)).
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
        O: AccessOperation<Poisonable<I>, How>,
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

impl<L, K, A, G, M> AccessOperation<A> for NextFrame<'_, L, K, M>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    A: ReceiverAccess<Family = PoisonableSource<G>>,
    G: Skip<Count: Clone + Min<u64, Output = u64>, Metadata = M>,
    M: Combine + Unpin,
    u64: Min<G::Count, Output = G::Count>,
    Infinite: Min<G::Count, Output = G::Count>,
{
    type Output = Result<bool, NextFrameError<G::Error>>;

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

impl<L, K, A, G, M> AccessOperation<A> for NextKnownFrame<'_, L, K, M>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    A: ReceiverAccess<Family = PoisonableSource<G>>,
    G: Skip<Count: Clone + Min<u64, Output = u64>, Metadata = M>,
    M: Combine + Unpin,
    u64: Min<G::Count, Output = G::Count>,
    Infinite: Min<G::Count, Output = G::Count>,
{
    type Output = Result<bool, NextFrameError<G::Error>>;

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
    /// The head is read as a [`Whole`] value on the stream's IO, and a
    /// call dropped or failing after a byte of the head leaves the stream
    /// refusing every read ([`NextFrameError::Refused`]).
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
            AccessOperation<Poisonable<I>, How, Output = Result<bool, NextFrameError<E>>>,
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
            AccessOperation<Poisonable<I>, How, Output = Result<bool, NextFrameError<E>>>,
    {
        Ok(self
            .advance_with(NextKnownFrame::new)
            .await?
            .then(|| self.frame()))
    }
}

impl<L: FrameSetOn<K>, K: StreamKind, M> FrameStreamState<L, K, M> {
    /// The type of the current frame.
    pub(crate) fn frame_type(&self) -> FrameType<L::FrameType> {
        self.head.frame_type()
    }

    /// The role of this endpoint, which receives the frames.
    pub(crate) const fn role(&self) -> Role {
        self.role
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
    /// read whole leaves the poison state of `io` refusing every read ([`Whole`]);
    /// one that was read whole and rejected leaves the stream at a rejected
    /// head, which every later call reports ([`NextFrameError::Rejected`]).
    ///
    /// # Errors
    ///
    /// [`NextFrameError`]; its [`ErrorCodeOf::error_code`] gives the
    /// connection error the failure calls for, if any.
    pub(crate) async fn advance<A, G>(
        &mut self,
        io: &mut A,
    ) -> Result<bool, NextFrameError<G::Error>>
    where
        A: ReceiverAccess<Family = PoisonableSource<G>>,
        G: Skip<Count: Clone + Min<u64, Output = u64>, Metadata = M>,
        u64: Min<G::Count, Output = G::Count>,
        Infinite: Min<G::Count, Output = G::Count>,
    {
        match self.next_head {
            NextHead::Ended => return Ok(false),
            NextHead::Rejected => return Err(NextFrameError::Rejected),
            NextHead::Unread => {}
        }
        if self.limit.remaining() != 0 {
            self.limit
                .skip_to_end(io)
                .await
                .map_err(|source| match source.into_host() {
                    Ok(source) => NextFrameError::Skip { source },
                    Err(source) => NextFrameError::Refused { source },
                })?;
        }
        match read_head::<L, K, A, G, M>(io, self.role).await {
            Ok(Some(frame)) => {
                self.limit = PayloadLimit::new(frame.length().get().get());
                self.head = frame;
                Ok(true)
            }
            Ok(None) => {
                self.next_head = NextHead::Ended;
                Ok(false)
            }
            Err(ReadFirstFrameError::Refused { source }) => Err(NextFrameError::Refused { source }),
            Err(ReadFirstFrameError::Head { source }) => {
                if let ReadFrameHeadError::Unexpected { .. } = source {
                    self.next_head = NextHead::Rejected;
                }
                Err(NextFrameError::Head { source })
            }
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

/// Failures of reading the first frame head of a stream
/// ([`FrameStream::read`]).
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReadFirstFrameError<E> {
    /// The head could not be read, or was rejected.
    #[snafu(display("could not read the first frame head"))]
    Head {
        /// The failure of reading the head.
        source: ReadFrameHeadError<E>,
    },
    /// The IO the head was read on is poisoned: a read of a head on it was
    /// dropped after a byte or failed after one, so what it holds no longer
    /// lines up with the frames. It refuses every read, for good
    /// ([`PoisonError`]).
    #[snafu(display("the io of the stream refuses the read of the first frame head"))]
    Refused {
        /// Why the poison state refuses.
        source: PoisonError,
    },
}

/// The code of the failure of reading the head; `None` for an IO that
/// refuses, whose failure was reported before.
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for ReadFirstFrameError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Head { source } => source.error_code(),
            Self::Refused { .. } => None,
        }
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
    /// A read of a head on the stream was dropped after a byte or failed
    /// after one, so the stream no longer lines up with the frames: it refuses
    /// every read, for good ([`PoisonError`]). Reading the head or skipping
    /// the payload in this call met the refusal, and it was not the failure
    /// of the IO below.
    #[snafu(display("frame stream was left inside a frame head"))]
    Refused {
        /// Why the poison state refused.
        source: PoisonError,
    },
    /// An earlier call read a head whose type was rejected: the stream is
    /// abandoned. A head begun and not completed is not this: the stream
    /// refuses the reads that follow it ([`Refused`](Self::Refused)).
    #[snafu(display("frame stream is at a frame head that was rejected"))]
    Rejected,
}

/// The code of the failure of skipping or reading; `None` for a stream that
/// refuses, or is at a rejected head, whose failure was reported before.
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for NextFrameError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Skip { source } => source.error_code(),
            Self::Head { source } => source.error_code(),
            Self::Refused { .. } | Self::Rejected => None,
        }
    }
}

#[cfg(test)]
mod tests;
