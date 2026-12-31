//! A peer target that has become impossible waits only for layer closure.
use super::*;
use sakuya_connection::prelude::{EstablishedLayerEnded, PeerReceive};
use sakuya_stream_v1::connection::LayerEnd;

pub(super) trait OwnedEnd: EstablishedLayerEnded {
    type End: Future<Output = LayerEnd<Self::CloseCause>>;
    fn into_end(self) -> Self::End;
}

impl<L: EstablishedLayerEnded> OwnedEnd for L {
    type End = impl Future<Output = LayerEnd<L::CloseCause>>;
    fn into_end(self) -> Self::End {
        async move { self.ended().await }
    }
}

// The future borrows its own handle. Pin it only for a target that
// sakuya has permanently retired, so moving the adapter stays cheap.
type EndWait<L> = Option<Pin<Box<<L as OwnedEnd>::End>>>;

pub struct Observations<L: EstablishedLayerEnded> {
    layer: L,
    pub(super) reset: EndWait<L>,
    size: EndWait<L>,
    offset: EndWait<L>,
}

impl<L: EstablishedLayerEnded> Observations<L> {
    pub(super) fn new(layer: L) -> Self {
        Self {
            layer,
            reset: None,
            size: None,
            offset: None,
        }
    }
}

impl<L: EstablishedLayerEnded + Clone> Clone for Observations<L> {
    fn clone(&self) -> Self {
        Self::new(self.layer.clone())
    }
}

fn layer_end<L: EstablishedLayerEnded + Clone>(
    layer: &L,
    waiting: &mut EndWait<L>,
    cx: &mut Context<'_>,
) -> Poll<LayerEndedError<L::CloseCause>> {
    let future = waiting.get_or_insert_with(|| Box::pin(layer.clone().into_end()));
    let end = core::task::ready!(future.as_mut().poll(cx));
    *waiting = None;
    Poll::Ready(LayerEndedError::new(end))
}

impl<L: EstablishedLayerEnded + Clone> Observations<L> {
    pub(super) fn poll_reset_end(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<LayerEndedError<L::CloseCause>> {
        layer_end(&self.layer, &mut self.reset, cx)
    }
}

// Each share has one peer slot. Keep distinct shares only for outstanding
// observations so neither can replace a reset wait on the reader itself.
fn observe<E, L, T>(
    reader: &E,
    share: &mut Option<Box<E>>,
    layer: &L,
    waiting: &mut EndWait<L>,
    cx: &mut Context<'_>,
    poll: impl FnOnce(
        &mut E,
        &mut Context<'_>,
    ) -> Poll<Result<Option<T>, LayerEndedError<L::CloseCause>>>,
) -> Poll<Result<T, LayerEndedError<L::CloseCause>>>
where
    L: EstablishedLayerEnded + Clone,
    E: Clone,
{
    let result = poll(share.get_or_insert_with(|| Box::new(reader.clone())), cx);
    if result.is_ready() {
        *share = None;
    }
    if !matches!(result, Poll::Ready(Ok(None))) {
        *waiting = None;
    }
    match result? {
        Poll::Ready(Some(value)) => Poll::Ready(Ok(value)),
        Poll::Ready(None) => layer_end(layer, waiting, cx).map(Err),
        Poll::Pending => Poll::Pending,
    }
}

impl<E, L, C, const SHARED: bool> PeerFinalSize for ReceiveAdapter<E, Observations<L>, SHARED>
where
    L: EstablishedLayerEnded<CloseCause = C> + Clone,
    E: PeerReceive<CloseCause = C> + Clone,
    LayerEndedError<C>: core::error::Error + 'static,
{
    type Error = LayerEndedError<C>;

    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<PeerTermination>,
    ) -> Poll<Result<PeerTermination, Self::Error>> {
        observe(
            &self.reader,
            &mut self.size,
            &self.observations.layer,
            &mut self.observations.size,
            cx,
            |reader, cx| {
                let when = match known {
                    None => {
                        return reader.poll_peer_end(cx).map_ok(|end| {
                            Some(match end {
                                PeerEnd::Fin { final_size } => PeerTermination::Fin { final_size },
                                PeerEnd::Reset(reset) => peer_reset(reset),
                            })
                        });
                    }
                    Some(PeerTermination::Fin { .. }) => ResetWhen::Any,
                    Some(PeerTermination::Reset { reliable_size, .. }) => {
                        ResetWhen::OwedBelow(reliable_size)
                    }
                };
                reader
                    .poll_peer_reset(cx, when)
                    .map_ok(|reset| reset.map(peer_reset))
            },
        )
    }
}

impl<E, L, C, const SHARED: bool> LargestReceivedOffset
    for ReceiveAdapter<E, Observations<L>, SHARED>
where
    L: EstablishedLayerEnded<CloseCause = C> + Clone,
    E: PeerReceive<CloseCause = C> + Clone,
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
        observe(
            &self.reader,
            &mut self.offset,
            &self.observations.layer,
            &mut self.observations.offset,
            cx,
            |reader, cx| {
                reader
                    .poll_beyond(cx, offset)
                    .map_ok(|progress| match progress {
                        OffsetProgress::Reached(end) => Some(end),
                        OffsetProgress::FinalSize(_) => None,
                    })
            },
        )
    }
}
