//! The receiving end of a stream.
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use std::sync::{Arc, OnceLock};

use bytes::BufMut;
use hatate_connection::quic::{
    AbortReading, LargestReceivedOffset, PeerFinalSize, PeerResetCode, PeerTermination,
    ResetReceived, StopSending, StreamId, StreamIdentity,
};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment, Skip};
use nitori_sync::{IntoShared, IsExclusive, SatisfiesShare};
use sakuya_connection::{
    prelude as sakuya,
    v1::application_handles::stream::{OffsetProgress, PeerEnd, ResetWhen},
};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::{read::LiveReadError as ReadError, remote_reset::RemoteResetFacts},
    waker_registration::{WakerRegistration, WakerRegistry},
};
use sakuya_var_int::VarInt;
use snafu::Snafu;

use crate::codes::{application_code, http3_code, stream_id};

mod observations;
mod progress;
pub use observations::Observations;
use progress::Progress;

pin_project_lite::pin_project! {
    /// One native reader view and the local reset observers it can notify.
    pub struct ReceiveView<'a, V> {
        #[pin]
        inner: V,
        progress: &'a mut Progress,
    }
}

/// A stream's reader as the receiving end an HTTP/3 connection reads.
///
/// Each visit lends one native I/O view. The adapter also notifies reset
/// observers of local delivery and abandonment. The layer supplies the last
/// possible wake for an unreachable peer target.
///
/// Only the result of `into_shared` is cloneable. An already shared input
/// remains ineligible for exclusive takeover, even after an upgrade.
pub struct ReceiveAdapter<E, W = (), const SHARED: bool = false> {
    admitted: bool,
    reader: E,
    observations: W,
    progress: Progress,
    size: Option<Box<E>>,
    offset: Option<Box<E>>,
}

impl<E: IsExclusive, L: sakuya::EstablishedLayerEnded> ReceiveAdapter<E, Observations<L>> {
    pub(crate) fn new(reader: E, layer: L) -> Self {
        Self {
            admitted: reader.is_exclusive(),
            reader,
            observations: Observations::new(layer),
            progress: Progress::Exclusive(None),
            size: None,
            offset: None,
        }
    }
}

impl<E: Clone, W: Clone> Clone for ReceiveAdapter<E, W, true> {
    fn clone(&self) -> Self {
        Self {
            admitted: self.admitted,
            reader: self.reader.clone(),
            observations: self.observations.clone(),
            progress: self.progress.another_handle(),
            size: None,
            offset: None,
        }
    }
}

impl<E: core::fmt::Debug, W, const SHARED: bool> core::fmt::Debug for ReceiveAdapter<E, W, SHARED> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReceiveAdapter")
            .field("reader", &self.reader)
            .finish_non_exhaustive()
    }
}

impl<E: ReceiverFamily> ReceiverFamily for ReceiveAdapter<E> {
    type ReceiverView<'v>
        = ReceiveView<'v, E::ReceiverView<'v>>
    where
        Self: 'v;
}

impl<E: Receiver + Unpin, W: Unpin, const SHARED: bool> Receiver for ReceiveAdapter<E, W, SHARED> {
    type Family = ReceiveAdapter<E::Family>;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        let this = self.get_mut();
        ReceiveView {
            inner: Pin::new(&mut this.reader).view(),
            progress: &mut this.progress,
        }
    }
}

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

impl<E> Read for ReceiveAdapter<E>
where
    E: Read<Error: core::error::Error + 'static>,
{
    type Error = ReceiveStreamError<<E as Read>::Error>;
    type Metadata = <E as Read>::Metadata;

    fn poll_read<'visit, Output: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<Self::Metadata>>, Self::Error>>
    where
        Self: 'visit,
    {
        let view = host.project();
        let result = E::poll_read(view.inner, cx, destination);
        if result.is_ready() {
            view.progress.notify();
        }
        result.map_err(|source| ReceiveStreamError { source })
    }
}

impl<E> ReadChunk for ReceiveAdapter<E>
where
    E: ReadChunk<Error: core::error::Error + 'static>,
{
    type Chunk = <E as ReadChunk>::Chunk;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<Self::Chunk, Self::Metadata>>, Self::Error>>
    where
        Self: 'visit,
    {
        let view = host.project();
        let result = E::poll_read_chunk(view.inner, cx, maximum);
        if result.is_ready() {
            view.progress.notify();
        }
        result.map_err(|source| ReceiveStreamError { source })
    }
}

impl<E> Skip for ReceiveAdapter<E>
where
    E: Skip<Error: core::error::Error + 'static>,
{
    fn poll_skip<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: usize,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'visit,
    {
        let view = host.project();
        let result = E::poll_skip(view.inner, cx, maximum);
        if result.is_ready() {
            view.progress.notify();
        }
        result.map_err(|source| ReceiveStreamError { source })
    }
}

impl<E: sakuya::StreamIdAccess, W, const SHARED: bool> StreamIdentity
    for ReceiveAdapter<E, W, SHARED>
{
    fn stream_id(&self) -> StreamId {
        stream_id(self.reader.stream_id())
    }
}

impl<E: sakuya::StopStream, W, const SHARED: bool> StopSending for ReceiveAdapter<E, W, SHARED> {
    fn stop_sending(&mut self, code: ErrorCode) {
        // It fails when there is nothing to stop any more, or when the peer
        // was asked with another code before, which stays.
        let _ = self.reader.stop(application_code(code));
    }
}

impl<E: sakuya::AbortReading + sakuya::ReadProgress, W, const SHARED: bool> AbortReading
    for ReceiveAdapter<E, W, SHARED>
{
    fn abort_reading(&mut self, code: ErrorCode) {
        self.reader.abort_reading(application_code(code));
        self.progress.notify();
    }

    fn reading_ended(&self) -> bool {
        self.reader.reading_ended().unwrap_or(true)
    }
}

impl<E, R, C, F, L, const SHARED: bool> ResetReceived for ReceiveAdapter<E, Observations<L>, SHARED>
where
    L: sakuya::EstablishedLayerEnded<CloseCause = C> + Clone,
    E: sakuya::PeerReceive<CloseCause = C, Reset = F>
        + sakuya::ReadProgress
        + Unpin
        + Receiver<Family: Read<Error = ReadError<R, C, F>>>,
    F: RemoteResetFacts,
    ReadError<R, C, F>: core::error::Error + 'static,
{
    type Error = ReceiveStreamError<ReadError<R, C, F>>;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<Self::Error> {
        // Subscribe before the snapshot. Another share can read the last
        // reliable byte or abandon the stream without changing peer facts.
        self.progress.register(cx.waker());
        let result = self.poll_failure(cx);
        if result.is_ready() {
            self.progress.clear();
            self.reader.withdraw_peer_wait();
            self.observations.reset = None;
        }
        result.map(|source| ReceiveStreamError { source })
    }
}

impl<E, R, C, F, L, const SHARED: bool> ReceiveAdapter<E, Observations<L>, SHARED>
where
    L: sakuya::EstablishedLayerEnded<CloseCause = C> + Clone,
    E: sakuya::PeerReceive<CloseCause = C, Reset = F>
        + sakuya::ReadProgress
        + Unpin
        + Receiver<Family: Read<Error = ReadError<R, C, F>>>,
    F: RemoteResetFacts,
{
    fn poll_failure(&mut self, cx: &mut Context<'_>) -> Poll<ReadError<R, C, F>> {
        if self.reader.reading_ended().unwrap_or(true) {
            // Only a settled reader is probed. An empty read then gives the
            // actual failure, including local abandonment, and never waits.
            let view = Pin::new(&mut self.reader).view();
            let mut empty: &mut [u8] = &mut [];
            if let Poll::Ready(Err(error)) =
                E::Family::poll_read(core::pin::pin!(view), cx, &mut empty)
            {
                return Poll::Ready(error);
            }
            // A settled EOF remains normal, even if the transport also
            // has reset facts that its read policy suppressed.
            self.reader.withdraw_peer_wait();
            return self
                .observations
                .poll_reset_end(cx)
                .map(|source| ReadError::LayerEnded { source });
        }
        let delivered = match self.reader.delivered_end() {
            Ok(end) => end,
            Err(source) => return Poll::Ready(ReadError::LayerEnded { source }),
        };
        // A reliable reset becomes observable once its prefix is delivered.
        let when = VarInt::new(delivered.get() + 1).map_or(ResetWhen::Any, ResetWhen::OwedBelow);
        let source = match self.reader.poll_peer_reset(cx, when) {
            Poll::Ready(Err(source)) => source,
            Poll::Ready(Ok(Some(reset))) => {
                return Poll::Ready(ReadError::Reset {
                    reset,
                    complete: delivered == reset.final_size(),
                });
            }
            Poll::Ready(Ok(None)) => core::task::ready!(self.observations.poll_reset_end(cx)),
            Poll::Pending => return Poll::Pending,
        };
        Poll::Ready(ReadError::LayerEnded { source })
    }
}

fn peer_reset(reset: impl RemoteResetFacts) -> PeerTermination {
    PeerTermination::Reset {
        final_size: reset.final_size(),
        reliable_size: reset.owed_end(),
    }
}

impl<E, R, C, F, W, const SHARED: bool> PeerResetCode<ReceiveStreamError<ReadError<R, C, F>>>
    for ReceiveAdapter<E, W, SHARED>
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

impl<E, W, const SHARED: bool> IsExclusive for ReceiveAdapter<E, W, SHARED> {
    fn is_exclusive(&self) -> bool {
        self.admitted && self.progress.is_exclusive()
    }
}

impl<R, E, L> IntoShared<R> for ReceiveAdapter<E, Observations<L>>
where
    L: sakuya::EstablishedLayerEnded,
    E: IntoShared<R>,
    ReceiveAdapter<E::Shared, Observations<L>, true>: SatisfiesShare<R>,
{
    type Shared = ReceiveAdapter<E::Shared, Observations<L>, true>;

    fn into_shared(self) -> Self::Shared {
        ReceiveAdapter {
            admitted: self.admitted,
            reader: self.reader.into_shared(),
            observations: self.observations,
            progress: self.progress.into_shared(),
            size: None,
            offset: None,
        }
    }
}

impl<E: nitori_io::AtEnd> nitori_io::AtEnd for ReceiveAdapter<E> {
    type RemainderError = E::RemainderError;
    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        E::poll_at_end(host.project().inner, cx)
    }
}
impl<E: nitori_io::ExactLen> nitori_io::ExactLen for ReceiveAdapter<E> {
    type Length = E::Length;
    fn poll_remaining_len<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Length, Self::RemainderError>>
    where
        Self: 'v,
    {
        E::poll_remaining_len(host.project().inner, cx)
    }
}
