//! The QPACK encoder and decoder streams as HTTP/3 has them
//! ([RFC 9204 §4.2]): unidirectional streams of type 0x02 and 0x03, each
//! critical, read instruction by instruction.
//!
//! A critical stream may not end. [`CriticalStream`] wraps the underlying IO
//! and makes the end of a stream a failure of the stream itself,
//! [`CriticalStreamError::Closed`], wherever it comes: at an instruction or
//! frame boundary, or inside one, where the bytes are read through a borrowed
//! source. The readers above pass the failure of the stream through, so its
//! code, H3_CLOSED_CRITICAL_STREAM, is that of every read that meets the end.
//! [`QpackEncoderStream`] and [`QpackDecoderStream`] hold the instruction
//! streams of `hatate_qpack` over this wrapper; the control stream
//! of `hatate_wire` uses it as well. The instructions this endpoint writes go
//! to the streams of `hatate_qpack` directly.
//!
//! [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
use bytes::BufMut;
use core::{
    future::Future,
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, ready},
};
use hatate_qpack::{
    decoder_instruction::{
        DecodeDecoderInstructionError, DecoderInstruction, DecoderStream, DecoderStreamLimits,
        NextDecoderInstruction,
    },
    encoder_instruction::{
        DecodeEncoderInstructionError, EncoderInstruction, EncoderStream, EncoderStreamLimits,
        NextEncoderInstruction,
    },
};
use nitori_call::{
    AccessMode, AccessOperation, AccessPlan, Lent, ProvideAccess, Receiver, ReceiverAccess,
    ReceiverFamily, ViewProjection, project_access,
};
use nitori_codec::{Poison, PoisonState, staged::MapIo};
use nitori_io::{AtEnd, ChunkSegment, Min, Read, ReadChunk, ReadSegment, Skip};
use snafu::{ResultExt, Snafu};

use crate::QpackMaxTableCapacity;

pin_project_lite::pin_project! {
    /// Wraps the IO of a critical stream. Its end is reported as
    /// [`CriticalStreamError::Closed`].
    #[derive(Debug)]
    pub struct CriticalStream<I> {
        #[pin]
        io: I,
        state: (),
    }
}

impl<I> CriticalStream<I> {
    /// Wrap a receiver or an access without reading from it.
    pub const fn new(io: I) -> Self {
        Self { io, state: () }
    }

    /// The wrapped receiver or access, giving up the wrapper.
    pub fn into_io(self) -> I {
        self.io
    }
}

impl<I> MapIo for CriticalStream<I> {
    type Io = I;
    type With<U> = CriticalStream<U>;

    fn map_io<U>(self, f: impl FnOnce(I) -> U) -> Self::With<U> {
        CriticalStream::new(f(self.io))
    }
}

/// The failures of a critical stream: it ended, or it failed. `E` is the
/// failure of the stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum CriticalStreamError<E> {
    /// The stream ended, which a critical stream may not
    /// ([RFC 9114 §6.2.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1),
    /// [RFC 9204 §4.2](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2)).
    #[snafu(display("a critical stream was closed"))]
    Closed,
    /// The stream failed.
    #[snafu(display("a critical stream failed"))]
    Host {
        /// The stream's error.
        source: E,
    },
}

/// The receiver family of a [`CriticalStream`] wrapping another stream.
/// It passes on [`Read`], [`ReadChunk`], [`Skip`] and [`AtEnd`] where the
/// parent has them, with the end of the stream as a failure.
pub struct CriticalSource<F>(PhantomData<fn(F) -> F>);

impl<F: ReceiverFamily> ReceiverFamily for CriticalSource<F> {
    type ReceiverView<'v>
        = CriticalStream<F::ReceiverView<'v>>
    where
        Self: 'v;
}

/// The wrapper keeps no record of its own: a visit goes on to the wrapped
/// stream, whose end it reports as a failure and whose bytes it passes on.
impl<F: Poison> Poison for CriticalSource<F> {
    fn visit_poison_state<'v, R>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        visit: impl FnOnce(&mut PoisonState) -> R,
    ) -> R
    where
        Self: 'v,
    {
        F::visit_poison_state(view.project().io, visit)
    }
}

struct CriticalProjection;

impl<F: ReceiverFamily> ViewProjection<F> for CriticalProjection {
    type State = ();
    type Family = CriticalSource<F>;

    fn project<'v>(view: F::ReceiverView<'v>, _: &'v mut ()) -> CriticalStream<F::ReceiverView<'v>>
    where
        F: 'v,
        Self::Family: 'v,
    {
        CriticalStream::new(view)
    }
}

impl<I: Receiver> Receiver for CriticalStream<I> {
    type Family = CriticalSource<I::Family>;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        CriticalStream::new(self.project().io.view())
    }
}

impl<I: ReceiverAccess> ProvideAccess for CriticalStream<I> {
    type AccessFamily = CriticalSource<Lent<I::Family>>;
    type Lentness = I::Lentness;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, CriticalProjection>(&mut self.io, &mut self.state)
    }
}

impl<F: Read> Read for CriticalSource<F> {
    type Error = CriticalStreamError<F::Error>;
    type Metadata = F::Metadata;
    fn poll_read<'v, O: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> Poll<Result<Option<ReadSegment<F::Metadata>>, Self::Error>>
    where
        Self: 'v,
    {
        let empty = destination.remaining_mut() == 0;
        Poll::Ready(
            match ready!(F::poll_read(host.project().io, cx, destination)) {
                Ok(None) if !empty => Err(CriticalStreamError::Closed),
                Ok(segment) => Ok(segment),
                Err(source) => Err(CriticalStreamError::Host { source }),
            },
        )
    }
}

impl<F: ReadChunk> ReadChunk for CriticalSource<F> {
    type Chunk = F::Chunk;
    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<F::Chunk, <F as Read>::Metadata>>, Self::Error>>
    where
        Self: 'v,
    {
        Poll::Ready(
            match ready!(F::poll_read_chunk(host.project().io, cx, maximum)) {
                Ok(Some(chunk)) => Ok(Some(chunk)),
                Ok(None) => Err(CriticalStreamError::Closed),
                Err(source) => Err(CriticalStreamError::Host { source }),
            },
        )
    }
}

impl<F: Skip> Skip for CriticalSource<F> {
    type Count = F::Count;
    fn poll_skip<'v, M: Min<F::Count, Output = F::Count> + Clone>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<F::Count>, Self::Error>>
    where
        Self: 'v,
    {
        Poll::Ready(match ready!(F::poll_skip(host.project().io, cx, maximum)) {
            Ok(Some(count)) => Ok(Some(count)),
            Ok(None) => Err(CriticalStreamError::Closed),
            Err(source) => Err(CriticalStreamError::Host { source }),
        })
    }
}

impl<F: AtEnd> AtEnd for CriticalSource<F> {
    type RemainderError = CriticalStreamError<F::RemainderError>;

    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        Poll::Ready(match ready!(F::poll_at_end(host.project().io, cx)) {
            Ok(true) => Err(CriticalStreamError::Closed),
            Ok(false) => Ok(false),
            Err(source) => Err(CriticalStreamError::Host { source }),
        })
    }
}

/// The QPACK encoder stream of the peer (stream type 0x02), on the IO
/// `A` wrapped in [`CriticalStream`].
///
/// [`Self::next_instruction`] reads an `EncoderInstruction<S, H, M>` with
/// each field's metadata, as from an [`EncoderStream`] with two differences. The
/// stream never ends: its end, at the boundary or inside the instruction, is
/// [`CriticalStreamError::Closed`] as the failure of the stream, so there is
/// no `None`. Its limits are always those of the dynamic table capacity this
/// endpoint allows ([`EncoderStreamLimits::for_table_capacity`]), so an
/// instruction beyond them is one the peer's encoder may not send, and
/// [`DecodeQpackEncoderInstructionError`] says so.
#[derive(Debug)]
pub struct QpackEncoderStream<A> {
    stream: EncoderStream<CriticalStream<A>>,
}

impl<A> QpackEncoderStream<A> {
    /// The stream on `io`, right after its type, reading instructions
    /// within the limits of a dynamic table of capacity 0, which the peer's
    /// encoder may not exceed until the SETTINGS this endpoint sent say
    /// otherwise. Nothing is read.
    ///
    /// The connection sets the SETTINGS_QPACK_MAX_TABLE_CAPACITY it sent
    /// with [`set_max_table_capacity`](Self::set_max_table_capacity).
    pub fn new(io: A) -> Self {
        Self {
            stream: EncoderStream::new(CriticalStream::new(io), Default::default()),
        }
    }

    /// The limits the next instruction is read within.
    pub const fn limits(&self) -> EncoderStreamLimits {
        self.stream.limits()
    }

    /// Reads the instructions after this call within the limits of a
    /// dynamic table of at most `capacity` octets, the
    /// SETTINGS_QPACK_MAX_TABLE_CAPACITY this endpoint sent
    /// ([`EncoderStreamLimits::for_table_capacity`]). An instruction begun
    /// before keeps the limits it began with.
    pub fn set_max_table_capacity(&mut self, capacity: QpackMaxTableCapacity) {
        let octets = u64::from(capacity.value().get());
        self.stream
            .set_limits(EncoderStreamLimits::for_table_capacity(octets));
    }

    /// Read one instruction with the merged metadata of each field.
    ///
    /// The stream may hold a receiver or an access within a call.
    ///
    /// # Errors
    ///
    /// [`DecodeQpackEncoderInstructionError`]; the end of the stream is
    /// [`CriticalStreamError::Closed`].
    pub fn next_instruction<S, H, M, How: AccessMode>(
        &mut self,
    ) -> impl Future<
        Output = <NextQpackEncoderInstruction<S, H, M> as AccessOperation<
            EncoderStream<CriticalStream<A>>,
            How,
        >>::Output,
    >
    where
        NextQpackEncoderInstruction<S, H, M>:
            AccessOperation<EncoderStream<CriticalStream<A>>, How>,
    {
        NextQpackEncoderInstruction(PhantomData).run_on(&mut self.stream)
    }

    /// The receiver or access, giving up the stream.
    pub fn into_io(self) -> A {
        self.stream.into_io().into_io()
    }
}

impl<A> MapIo for QpackEncoderStream<A> {
    type Io = A;
    type With<U> = QpackEncoderStream<U>;

    fn map_io<U>(self, f: impl FnOnce(A) -> U) -> Self::With<U> {
        QpackEncoderStream {
            stream: self.stream.map_io(|io| io.map_io(f)),
        }
    }
}

type InstructionValueMarker<S, H, M> = PhantomData<fn() -> EncoderInstruction<S, H, M>>;

/// The operation behind [`QpackEncoderStream::next_instruction`].
pub struct NextQpackEncoderInstruction<S, H, M>(InstructionValueMarker<S, H, M>);

impl<A, S, H, M, How: AccessMode, E> AccessOperation<EncoderStream<CriticalStream<A>>, How>
    for NextQpackEncoderInstruction<S, H, M>
where
    for<'s> NextEncoderInstruction<'s, S, H, M>: AccessOperation<
            CriticalStream<A>,
            How,
            Output = Result<Option<EncoderInstruction<S, H, M>>, DecodeEncoderInstructionError<E>>,
        >,
{
    type Output = Result<EncoderInstruction<S, H, M>, DecodeQpackEncoderInstructionError<E>>;

    async fn run_on(self, stream: &mut EncoderStream<CriticalStream<A>>) -> Self::Output {
        let instruction = stream
            .next_instruction::<S, H, M, How>()
            .await
            .context(DecodeQpackEncoderInstructionSnafu)?;
        // invariant: a critical stream reports its end as a failure, so the
        // instruction stream never sees it end at a boundary.
        Ok(instruction.expect("a critical stream does not end"))
    }
}

/// An instruction of the peer's QPACK encoder stream
/// ([`QpackEncoderStream`]) could not be read; `E` is the failure of the
/// stream.
///
/// The limits the instruction was read within are those of the dynamic table
/// capacity this endpoint allows. An insertion beyond them, by its decoded
/// literals or by its octets on the wire, or by the least of them that the
/// octets read so far allow, cannot fit in the table, which the peer's
/// encoder may not ask for (RFC 9204 §3.2.2): such a failure is the peer's,
/// unlike the same failure of an [`EncoderStream`] read within limits of the
/// caller's choice.
#[derive(Debug, Snafu)]
#[snafu(display("could not read an instruction of the QPACK encoder stream"))]
pub struct DecodeQpackEncoderInstructionError<E> {
    source: DecodeEncoderInstructionError<E>,
}

impl<E> DecodeQpackEncoderInstructionError<E> {
    /// The failure of reading the instruction.
    pub const fn instruction_error(&self) -> &DecodeEncoderInstructionError<E> {
        &self.source
    }

    /// The failure of reading the instruction, taken out.
    pub fn into_instruction_error(self) -> DecodeEncoderInstructionError<E> {
        self.source
    }

    /// The error of the stream itself, if the failure came from the stream.
    pub fn host_error(&self) -> Option<&E> {
        self.source.host_error()
    }
}

/// The QPACK decoder stream of the peer (stream type 0x03), on the IO
/// `A` wrapped in [`CriticalStream`].
///
/// [`Self::next_instruction`] reads a `DecoderInstruction<M>` with each
/// field's metadata, as from a [`DecoderStream`] except that the stream
/// never ends: its end is [`CriticalStreamError::Closed`] as the failure of
/// the stream, so there is no `None`.
#[derive(Debug)]
pub struct QpackDecoderStream<A> {
    stream: DecoderStream<CriticalStream<A>>,
}

impl<A> QpackDecoderStream<A> {
    /// The stream on `io`, right after its type, reading instructions
    /// within the default [`DecoderStreamLimits`]. Nothing is read.
    ///
    /// The connection may set another limit with
    /// [`set_limits`](Self::set_limits).
    pub fn new(io: A) -> Self {
        Self {
            stream: DecoderStream::new(CriticalStream::new(io), Default::default()),
        }
    }

    /// The limit the next instruction is read within.
    pub const fn limits(&self) -> DecoderStreamLimits {
        self.stream.limits()
    }

    /// Reads the instructions after this call within `limits`.
    pub fn set_limits(&mut self, limits: DecoderStreamLimits) {
        self.stream.set_limits(limits);
    }

    /// Read one instruction with the merged metadata of its field.
    ///
    /// The stream may hold a receiver or an access within a call.
    ///
    /// # Errors
    ///
    /// [`DecodeDecoderInstructionError`], whose failures of the stream are
    /// [`CriticalStreamError`]; the end of the stream is
    /// [`CriticalStreamError::Closed`].
    pub fn next_instruction<M, How: AccessMode>(
        &mut self,
    ) -> impl Future<
        Output = <NextQpackDecoderInstruction<M> as AccessOperation<
            DecoderStream<CriticalStream<A>>,
            How,
        >>::Output,
    >
    where
        NextQpackDecoderInstruction<M>: AccessOperation<DecoderStream<CriticalStream<A>>, How>,
    {
        NextQpackDecoderInstruction(PhantomData).run_on(&mut self.stream)
    }

    /// The receiver or access, giving up the stream.
    pub fn into_io(self) -> A {
        self.stream.into_io().into_io()
    }
}

impl<A> MapIo for QpackDecoderStream<A> {
    type Io = A;
    type With<U> = QpackDecoderStream<U>;

    fn map_io<U>(self, f: impl FnOnce(A) -> U) -> Self::With<U> {
        QpackDecoderStream {
            stream: self.stream.map_io(|io| io.map_io(f)),
        }
    }
}

/// The operation behind [`QpackDecoderStream::next_instruction`].
pub struct NextQpackDecoderInstruction<M>(PhantomData<fn() -> M>);

impl<A, M, How: AccessMode, E> AccessOperation<DecoderStream<CriticalStream<A>>, How>
    for NextQpackDecoderInstruction<M>
where
    for<'s> NextDecoderInstruction<'s, M>: AccessOperation<
            CriticalStream<A>,
            How,
            Output = Result<Option<DecoderInstruction<M>>, DecodeDecoderInstructionError<E>>,
        >,
{
    type Output = Result<DecoderInstruction<M>, DecodeDecoderInstructionError<E>>;

    async fn run_on(self, stream: &mut DecoderStream<CriticalStream<A>>) -> Self::Output {
        let instruction = stream.next_instruction::<M, How>().await?;
        // invariant: as for the encoder stream.
        Ok(instruction.expect("a critical stream does not end"))
    }
}
