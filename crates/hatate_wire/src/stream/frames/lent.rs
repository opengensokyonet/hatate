//! Reading the frames of a [`FrameStream`] that a larger value lends to an
//! operation each time the operation is polled ([`LendFrameStream`]).
use super::{FrameStream, FrameStreamState, NextFrameError, ReadFirstFrameError, read_head};
use crate::{
    Role,
    frame::{FrameType, set::FrameSetOn},
    stream::kind::StreamKind,
};
use bytes::BufMut;
use core::{
    future::poll_fn,
    marker::PhantomData,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};
use nitori_call::{
    AccessPlan, Lent, ProvideAccess, Receiver, ReceiverAccess, ReceiverFamily, ViewLoan,
    ViewProjection, project_access,
};
use nitori_codec::poisonable::{Poisonable, PoisonableError, PoisonableSource};
use nitori_codec::{Poison, PoisonState};
use nitori_io::{Combine, Infinite, Min, Read, ReadResult, Skip};
use sakuya_var_int::VarInt;

/// A receiver family whose views lend a [`FrameStream`] that lives in a
/// larger value, such as the reader of a request stream, or find that the
/// value has none any more.
///
/// An operation that reads the frames through such views, such as
/// [`next_known_frame_lent`], borrows nothing of the frame stream between its
/// polls: each poll reaches the frame stream through the view it is lent. So
/// the operation can be kept across polls, in a `nitori_call::CallSlot` for
/// example, while the value that holds the frame stream is used in between.
pub trait LendFrameStream: ReceiverFamily {
    /// The parts of the connection, whose frames the stream carries.
    type Parts: FrameSetOn<Self::Kind>;
    /// The kind of the stream.
    type Kind: StreamKind;
    /// The receiver the frame stream reads.
    type Io: Receiver + Unpin;
    /// The metadata of the bytes of the heads.
    type Metadata;

    /// The frame stream the view lends, or `None` when the value that held
    /// it has given it up.
    fn frame_stream<'a, 'v>(
        view: Pin<&'a mut Self::ReceiverView<'v>>,
    ) -> Option<&'a mut LentFrames<Self>>
    where
        Self: 'v;

    /// The stream the view lends before its first frame was read, for
    /// [`read_first_frame_lent`], or `None` when the value is past that or
    /// has given the stream up. A value whose stream always has its first
    /// frame relies on the default, which lends none.
    fn unread_stream<'a, 'v>(
        view: Pin<&'a mut Self::ReceiverView<'v>>,
    ) -> Option<&'a mut Poisonable<Self::Io>>
    where
        Self: 'v,
    {
        let _ = view;
        None
    }
}

/// The frame stream that the views of `F` lend.
type LentFrames<F> = FrameStream<
    <F as LendFrameStream>::Parts,
    <F as LendFrameStream>::Kind,
    <F as LendFrameStream>::Io,
    <F as LendFrameStream>::Metadata,
>;

/// The state of the frame stream that the views of `F` lend, without its IO.
type LentState<F> = FrameStreamState<
    <F as LendFrameStream>::Parts,
    <F as LendFrameStream>::Kind,
    <F as LendFrameStream>::Metadata,
>;

/// The family of the receiver that a lent frame stream reads.
type IoFamily<F> = <<F as LendFrameStream>::Io as Receiver>::Family;

/// The failure of the receiver that a lent frame stream reads.
type IoError<F> = <IoFamily<F> as Read>::Error;

/// Reads the head of the first frame on the stream that the views of `io` lend
/// ([`LendFrameStream::unread_stream`]): what [`FrameStream::read`] does on a
/// stream it borrows for the whole read.
///
/// It is `Some(Ok(Some(state)))` when there is a frame, of any type. The state
/// belongs with the stream that was read, and both make the frame stream
/// ([`FrameStream::from_parts`]). It is `Some(Ok(None))` when the stream ended
/// before its first byte. It is `None` when a view lent no such stream: the
/// read stops there, and what it read of the head is lost with the stream.
///
/// The poison state is the one of the stream that is lent, so it outlives the
/// read: dropped before the first byte, the read leaves the stream as it was;
/// dropped after it, it leaves the stream refusing every read
/// ([`ReadFirstFrameError::Refused`]).
///
/// # Errors
///
/// [`ReadFirstFrameError`], as [`FrameStream::read`] fails.
pub async fn read_first_frame_lent<A, F, M>(
    io: &mut A,
    role: Role,
) -> Option<Result<Option<LentState<F>>, ReadFirstFrameError<IoError<F>>>>
where
    A: ReceiverAccess<Family = F>,
    F: LendFrameStream<Metadata = M>,
    IoFamily<F>: Read<Metadata = M>,
    M: Combine,
{
    if !lends_unread(io).await {
        return None;
    }
    let head = read_head::<F::Parts, F::Kind, _, IoError<F>, M>(
        &mut LentHeads {
            io: &mut *io,
            heads: &mut Heads {
                fallback: PoisonState::new(),
                of_unread: true,
            },
        },
        role,
    )
    .await;
    // With no stream lent, the head was read from the fallback, which says
    // nothing of the stream.
    lends_unread(io)
        .await
        .then(|| head.map(|head| head.map(|head| FrameStreamState::at(role, head))))
}

/// Whether the next view of `io` lends a stream whose first frame was not
/// read.
async fn lends_unread<A: ReceiverAccess<Family: LendFrameStream>>(io: &mut A) -> bool {
    poll_fn(|cx| {
        io.poll_access(cx, |access, _| {
            Poll::Ready(<A::Family as LendFrameStream>::unread_stream(access.into_pin()).is_some())
        })
    })
    .await
}

/// Reads the head of the next frame of a type this endpoint knows on the
/// frame stream that the views of `io` lend: what
/// [`FrameStream::next_known_frame`] does, skipping what is left of the
/// current payload and the reserved and unknown frames, with the frame then
/// read through the frame stream ([`FrameStream::frame`]).
///
/// It is `Some(Ok(true))` when the stream is at such a frame, and
/// `Some(Ok(false))` when the stream ended at a frame boundary before one.
/// It is `None` when a view lent no frame stream: the read stops there, and
/// what it read of a head is lost with the frame stream.
///
/// Each head is read as a `nitori_codec::Whole` value on the
/// poison state of the frame stream, as [`FrameStream::next_frame`] reads
/// it, so the read can be dropped as that one can: dropped before the first
/// byte of a head, it leaves the frame stream as it was; dropped after it,
/// it leaves the frame stream refusing every read
/// ([`NextFrameError::Refused`]). The skipping resumes where it stopped.
///
/// # Errors
///
/// [`NextFrameError`], as [`FrameStream::next_known_frame`] fails.
pub async fn next_known_frame_lent<A, F, M>(
    io: &mut A,
) -> Option<Result<bool, NextFrameError<IoError<F>>>>
where
    A: ReceiverAccess<Family = F>,
    F: LendFrameStream<Metadata = M>,
    IoFamily<F>: Skip<Count: Clone + PartialOrd + Min<VarInt, Output = VarInt>, Metadata = M>,
    VarInt: Min<<IoFamily<F> as Skip>::Count, Output = <IoFamily<F> as Skip>::Count>,
    Infinite: Min<<IoFamily<F> as Skip>::Count, Output = <IoFamily<F> as Skip>::Count>,
    M: Combine + Clone,
{
    // The poison state of the heads while no frame stream is lent, so that
    // a head begun on the frame stream that was given up ends on a state
    // that lasts.
    let mut heads = Heads {
        fallback: PoisonState::new(),
        of_unread: false,
    };
    loop {
        let role = match poll_fn(|cx| {
            io.poll_access(cx, |access, cx| match F::frame_stream(access.into_pin()) {
                Some(frames) => frames.poll_before_head(cx).map(Some),
                None => Poll::Ready(None),
            })
        })
        .await?
        {
            Ok(BeforeHead::Read(role)) => role,
            Ok(BeforeHead::Answer(answer)) => return Some(Ok(answer)),
            Err(error) => return Some(Err(error)),
        };
        let mut head = Some(
            read_head::<F::Parts, F::Kind, _, IoError<F>, M>(
                &mut LentHeads {
                    io: &mut *io,
                    heads: &mut heads,
                },
                role,
            )
            .await,
        );
        let known = poll_fn(|cx| {
            io.poll_access(cx, |access, _| {
                Poll::Ready(F::frame_stream(access.into_pin()).map(|frames| {
                    // invariant: the body runs once: the access that runs
                    // it is ready.
                    let head = head.take().expect("the head is recorded once");
                    frames
                        .state
                        .record(head)
                        .map(|at| at.then(|| frames.state.frame_type()))
                }))
            })
        })
        .await?;
        match known {
            Ok(Some(FrameType::Known(_))) => return Some(Ok(true)),
            Ok(Some(FrameType::Reserved(_) | FrameType::Unknown(_))) => {}
            Ok(None) => return Some(Ok(false)),
            Err(error) => return Some(Err(error)),
        }
    }
}

/// What a lent frame stream does before its next head.
enum BeforeHead {
    /// The head is read, by an endpoint in this role.
    Read(Role),
    /// No head is read: the stream ended at a frame boundary (`false`).
    Answer(bool),
}

impl<L, K, I, M> FrameStream<L, K, I, M>
where
    L: FrameSetOn<K>,
    K: StreamKind,
    I: Receiver<Family: Skip<Count: Clone + PartialOrd + Min<VarInt, Output = VarInt>>> + Unpin,
    VarInt: Min<<I::Family as Skip>::Count, Output = <I::Family as Skip>::Count>,
    Infinite: Min<<I::Family as Skip>::Count, Output = <I::Family as Skip>::Count>,
{
    /// Answers when no head is to be read, as
    /// [`FrameStreamState::advance`](super::FrameStreamState) does, and skips
    /// what is left of the current payload through the poison state before
    /// the next head is read.
    fn poll_before_head(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BeforeHead, NextFrameError<<I::Family as Read>::Error>>> {
        if let Some(answer) = self.state.before_head() {
            return Poll::Ready(answer.map(BeforeHead::Answer));
        }
        if self.state.limit.remaining() != VarInt::ZERO {
            // Only this poll reaches the limit now.
            self.state.limit.forget_values();
        }
        while self.state.limit.remaining() != VarInt::ZERO {
            let mut payload = super::FramePayload::borrowing(&mut self.io, &mut self.state.limit);
            let view = pin!(Pin::new(&mut payload).view());
            let skipped = ready!(<nitori_codec::payload::PayloadSource<
                PoisonableSource<I::Family>,
                VarInt,
            > as Skip>::poll_skip(view, cx, Infinite));
            if let Err(source) = skipped {
                return Poll::Ready(Err(match source.into_host() {
                    Ok(source) => NextFrameError::Skip { source },
                    Err(source) => NextFrameError::Refused { source },
                }));
            }
        }
        Poll::Ready(Ok(BeforeHead::Read(self.state.role())))
    }
}

/// The access that reads the heads of a lent stream: its poisonable IO,
/// reached through each view of `io`, or the end of the stream on the
/// fallback of `heads` while none is lent.
struct LentHeads<'a, A> {
    io: &'a mut A,
    heads: &'a mut Heads,
}

/// Which heads are read of what a view lends.
struct Heads {
    /// The poison state while no stream is lent.
    fallback: PoisonState,
    /// The first head, of a stream that was not read, or the next one of a
    /// frame stream.
    of_unread: bool,
}

impl Heads {
    /// Runs `run` on the poisonable IO that the heads are read from, if
    /// `view` lends it, and on the fallback.
    fn with_io<'v, F: LendFrameStream + 'v, R>(
        &mut self,
        view: Pin<&mut F::ReceiverView<'v>>,
        run: impl FnOnce(Option<&mut Poisonable<F::Io>>, &mut PoisonState) -> R,
    ) -> R {
        if self.of_unread {
            run(F::unread_stream(view), &mut self.fallback)
        } else {
            let io = F::frame_stream(view).map(|frames| &mut frames.io);
            run(io, &mut self.fallback)
        }
    }
}

impl<A: ReceiverAccess<Family: LendFrameStream>> ProvideAccess for LentHeads<'_, A> {
    type AccessFamily = LentHeadsSource<A::Family>;
    type Lentness = A::Lentness;

    fn access_plan<'b>(
        &'b mut self,
    ) -> impl AccessPlan<'b, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, LentHeadsProjection>(self.io, self.heads)
    }
}

/// The receiver family of [`LentHeads`].
struct LentHeadsSource<F>(PhantomData<fn(F) -> F>);

/// The view of [`LentHeadsSource`]: a loan of the view that lends the stream,
/// and which heads are read of it.
struct LentHeadsView<'v, F: ReceiverFamily + 'v> {
    loan: ViewLoan<'v, F>,
    heads: &'v mut Heads,
}

impl<F: ReceiverFamily> ReceiverFamily for LentHeadsSource<F> {
    type ReceiverView<'v>
        = LentHeadsView<'v, F>
    where
        Self: 'v;
}

struct LentHeadsProjection;

impl<F: LendFrameStream> ViewProjection<Lent<F>> for LentHeadsProjection {
    type State = Heads;
    type Family = LentHeadsSource<F>;

    fn project<'v>(view: ViewLoan<'v, F>, heads: &'v mut Heads) -> LentHeadsView<'v, F>
    where
        Lent<F>: 'v,
        Self::Family: 'v,
    {
        LentHeadsView { loan: view, heads }
    }
}

/// The heads are read from the poisonable IO of the stream; with none lent,
/// the stream is at its end.
impl<F: LendFrameStream> Read for LentHeadsSource<F>
where
    IoFamily<F>: Read,
{
    type Error = PoisonableError<IoError<F>>;
    type Metadata = <IoFamily<F> as Read>::Metadata;

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        let LentHeadsView { loan, heads } = view.get_mut();
        loan.with(|access| {
            heads.with_io::<F, _>(access.into_pin(), |io, _| match io {
                Some(io) => <PoisonableSource<IoFamily<F>> as Read>::poll_read(
                    pin!(Pin::new(io).view()),
                    cx,
                    destination,
                ),
                None => Poll::Ready(Ok(None)),
            })
        })
    }
}

/// The poison state is that of the stream, or the fallback while none is
/// lent.
impl<F: LendFrameStream> Poison for LentHeadsSource<F> {
    fn visit_poison_state<'v, R>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        visit: impl FnOnce(&mut PoisonState) -> R,
    ) -> R
    where
        Self: 'v,
    {
        let LentHeadsView { loan, heads } = view.get_mut();
        loan.with(|access| {
            heads.with_io::<F, _>(access.into_pin(), |io, fallback| match io {
                Some(io) => <PoisonableSource<IoFamily<F>> as Poison>::visit_poison_state(
                    pin!(Pin::new(io).view()),
                    visit,
                ),
                None => visit(fallback),
            })
        })
    }
}
