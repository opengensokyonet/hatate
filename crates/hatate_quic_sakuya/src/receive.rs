//! The receiving end of a stream.
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf as _, BufMut};
use hatate_connection::quic::{
    AbortReading, LargestReceivedOffset, PeerFinalSize, PeerResetCode, PeerTermination,
    ResetReceived, StopSending, StreamId, StreamIdentity,
};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::{Receiver, family_receiver};
use nitori_io::{ChunkSegment, Min, Read, ReadChunk, ReadSegment, Skip};
use nitori_sync::{IntoShared, IsExclusive, SatisfiesShare};
use sakuya_connection::prelude::{self as sakuya, RemoteTermination};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::{read::ReadError, remote_reset::RemoteResetFacts},
};
use sakuya_var_int::VarInt;
use snafu::Snafu;

use crate::codes::{application_code, http3_code, stream_id};

/// A stream's reader as the receiving end an HTTP/3 connection reads.
#[derive(Clone, Debug)]
pub struct ReceiveAdapter<E> {
    reader: E,
}

impl<E> ReceiveAdapter<E> {
    pub(crate) const fn new(reader: E) -> Self {
        Self { reader }
    }
}

family_receiver!(impl [E] for ReceiveAdapter<E>);

/// A read from a stream fails: the reader's own failure, which has the same
/// meaning.
///
/// It names no HTTP/3 error code: a reset by the peer is no failure of the
/// transport, and its code is what [`PeerResetCode`] finds.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(transparent)]
pub struct ReceiveStreamError<X: core::error::Error + 'static> {
    source: X,
}

impl<X: core::error::Error + 'static> ReceiveStreamError<X> {
    /// The reader's failure.
    pub const fn get_ref(&self) -> &X {
        &self.source
    }

    /// The reader's failure.
    pub fn into_inner(self) -> X {
        self.source
    }
}

impl<X: core::error::Error + 'static> ErrorCodeOf<ErrorCode> for ReceiveStreamError<X> {
    fn error_code(&self) -> Option<ErrorCode> {
        None
    }
}

type FamilyOf<E> = <E as Receiver>::Family;

impl<E> Read for ReceiveAdapter<E>
where
    E: Receiver<Family: Read<Error: core::error::Error + 'static>> + Unpin,
{
    type Error = ReceiveStreamError<<FamilyOf<E> as Read>::Error>;
    type Metadata = <FamilyOf<E> as Read>::Metadata;

    fn poll_read<'visit, Output: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<Self::Metadata>>, Self::Error>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let view = core::pin::pin!(Pin::new(&mut this.reader).view());
        <FamilyOf<E> as Read>::poll_read(view, cx, destination)
            .map_err(|source| ReceiveStreamError { source })
    }
}

impl<E> ReadChunk for ReceiveAdapter<E>
where
    E: Receiver<Family: ReadChunk<Error: core::error::Error + 'static>> + Unpin,
{
    type Chunk = <FamilyOf<E> as ReadChunk>::Chunk;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<Self::Chunk, Self::Metadata>>, Self::Error>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        let view = core::pin::pin!(Pin::new(&mut this.reader).view());
        <FamilyOf<E> as ReadChunk>::poll_read_chunk(view, cx, maximum)
            .map_err(|source| ReceiveStreamError { source })
    }
}

/// Takes a chunk and drops it, which copies nothing. To skip nothing is an
/// empty read, which reports a failure that was told before.
impl<E> Skip for ReceiveAdapter<E>
where
    E: Receiver<Family: ReadChunk<Error: core::error::Error + 'static>> + Unpin,
{
    type Count = usize;

    fn poll_skip<'visit, M: Min<usize, Output = usize> + Clone>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'visit,
    {
        let Some(maximum) = NonZeroUsize::new(maximum.min(usize::MAX)) else {
            let mut nothing: &mut [u8] = &mut [];
            ready!(Self::poll_read(host, cx, &mut nothing))?;
            return Poll::Ready(Ok(Some(0)));
        };
        Self::poll_read_chunk(host, cx, maximum)
            .map_ok(|given| given.map(|segment| segment.chunk.remaining()))
    }
}

impl<E: sakuya::StreamIdAccess> StreamIdentity for ReceiveAdapter<E> {
    fn stream_id(&self) -> StreamId {
        stream_id(self.reader.stream_id())
    }
}

impl<E: sakuya::StopStream> StopSending for ReceiveAdapter<E> {
    fn stop_sending(&mut self, code: ErrorCode) {
        // It fails when there is nothing to stop any more, or when the peer
        // was asked with another code before, which stays.
        let _ = self.reader.stop(application_code(code));
    }
}

impl<E: sakuya::AbortReading + sakuya::IsReadingEnded> AbortReading for ReceiveAdapter<E> {
    fn abort_reading(&mut self, code: ErrorCode) {
        self.reader.abort_reading(application_code(code));
    }

    fn reading_ended(&self) -> bool {
        self.reader.is_reading_ended()
    }
}

impl<E, X> ResetReceived for ReceiveAdapter<E>
where
    E: sakuya::ResetReceived<Error = X>,
    X: core::error::Error + 'static,
{
    type Error = ReceiveStreamError<X>;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<Self::Error> {
        self.reader
            .poll_reset_received(cx)
            .map(|source| ReceiveStreamError { source })
    }
}

const fn peer_termination(end: RemoteTermination) -> PeerTermination {
    match end {
        RemoteTermination::Fin { final_size } => PeerTermination::Fin { final_size },
        RemoteTermination::Reset {
            final_size,
            owed_end,
        } => PeerTermination::Reset {
            final_size,
            reliable_size: owed_end,
        },
    }
}

const fn remote_termination(end: PeerTermination) -> RemoteTermination {
    match end {
        PeerTermination::Fin { final_size } => RemoteTermination::Fin { final_size },
        PeerTermination::Reset {
            final_size,
            reliable_size,
        } => RemoteTermination::Reset {
            final_size,
            owed_end: reliable_size,
        },
    }
}

impl<E, C> PeerFinalSize for ReceiveAdapter<E>
where
    E: sakuya::RemoteFinalSize<CloseCause = C>,
    LayerEndedError<C>: core::error::Error + 'static,
{
    type Error = LayerEndedError<C>;

    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<PeerTermination>,
    ) -> Poll<Result<PeerTermination, Self::Error>> {
        self.reader
            .poll_final_size(cx, known.map(remote_termination))
            .map_ok(peer_termination)
    }
}

impl<E, C> LargestReceivedOffset for ReceiveAdapter<E>
where
    E: sakuya::AccountedEnd<CloseCause = C>,
    LayerEndedError<C>: core::error::Error + 'static,
{
    type Error = LayerEndedError<C>;

    fn largest_received_offset(&self) -> Result<VarInt, Self::Error> {
        self.reader.accounted_end()
    }

    fn poll_received_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, Self::Error>> {
        self.reader.poll_accounted_beyond(cx, offset)
    }
}

impl<E, R, C, F> PeerResetCode<ReceiveStreamError<ReadError<R, C, F>>> for ReceiveAdapter<E>
where
    F: RemoteResetFacts,
    ReadError<R, C, F>: core::error::Error + 'static,
{
    fn reset_code(error: &ReceiveStreamError<ReadError<R, C, F>>) -> Option<ErrorCode> {
        match &error.source {
            ReadError::Reset { reset, .. } => Some(http3_code(reset.code())),
            _ => None,
        }
    }
}

impl<E: IsExclusive> IsExclusive for ReceiveAdapter<E> {
    fn is_exclusive(&self) -> bool {
        self.reader.is_exclusive()
    }
}

impl<R, E> IntoShared<R> for ReceiveAdapter<E>
where
    E: IntoShared<R>,
    ReceiveAdapter<E::Shared>: SatisfiesShare<R>,
{
    type Shared = ReceiveAdapter<E::Shared>;

    fn into_shared(self) -> Self::Shared {
        ReceiveAdapter::new(self.reader.into_shared())
    }
}
