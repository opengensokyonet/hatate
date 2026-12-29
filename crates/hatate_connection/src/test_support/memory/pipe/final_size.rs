//! The final size of a pipe, and how far its data reaches.
use core::task::{Context, Poll};
use sakuya_var_int::VarInt;

use super::{
    End, MemoryReadError, MemoryReceiveStream, MemorySendStream, MemoryWriteError, Pipe, Waiting,
    lock, waiting::slot,
};
use crate::quic::{LargestReceivedOffset, LocalFinalSize, PeerFinalSize, PeerTermination};

/// The copies of either end that wait here. A copy of the receiving end can
/// wait for both, and for a read as well.
#[derive(Default)]
pub(super) struct SizeWaiters {
    peer_end: Waiting,
    received: Waiting,
    local_end: Waiting,
}

impl Pipe {
    fn receiving_failure(&self) -> Option<MemoryReadError> {
        if self.layer_closed {
            return Some(MemoryReadError::LayerClosed);
        }
        self.transport_failure
            .map(|code| MemoryReadError::TransportFailed { code })
    }

    fn peer_termination(&self) -> Option<PeerTermination> {
        let end = self.visible_end();
        let final_size = match end {
            End::Open => return None,
            _ => self.final_size()?,
        };
        Some(match end {
            End::Open | End::Finished => PeerTermination::Fin { final_size },
            End::Reset(_) => PeerTermination::Reset {
                final_size,
                reliable_size: VarInt::ZERO,
            },
            End::Reliable { size, .. } => PeerTermination::Reset {
                final_size,
                reliable_size: size,
            },
        })
    }

    fn largest_received(&self) -> VarInt {
        // Not from the queue: a reset drops bytes that arrived, and giving up
        // reading takes bytes that did not.
        let sent = self.final_size().or_else(|| self.submitted());
        let sent = sent.unwrap_or(VarInt::MAX);
        self.delivery_limit.map_or(sent, |limit| sent.min(limit))
    }

    /// Bytes or an end arrived, or the receiving end failed.
    pub(super) fn wake_received(&mut self) {
        let waiting = self.sizes.received.drain(..);
        self.woken.extend(waiting.map(|(_, waker)| waker));
        if self.visible_end() != End::Open || self.receiving_failure().is_some() {
            let waiting = self.sizes.peer_end.drain(..);
            self.woken.extend(waiting.map(|(_, waker)| waker));
        }
    }

    fn local_end(&self) -> Poll<Result<VarInt, MemoryWriteError>> {
        if self.write_layer_ended() {
            return Poll::Ready(Err(MemoryWriteError::LayerClosed));
        }
        if let Some(size) = self.final_size() {
            return Poll::Ready(Ok(size));
        }
        // STOP prevents further writes even when a headerless direction
        // does not generate a reset. A required prefix must finish first.
        if self.stopped.is_some()
            && !self.lacks_prefix()
            && let Some(size) = self.submitted()
        {
            return Poll::Ready(Ok(size));
        }
        Poll::Pending
    }

    /// The sending end may have ended, or failed.
    pub(super) fn wake_local_end(&mut self) {
        if self.local_end().is_ready() {
            let waiting = self.sizes.local_end.drain(..);
            self.woken.extend(waiting.map(|(_, waker)| waker));
        }
    }
}

impl PeerFinalSize for MemoryReceiveStream {
    type Error = MemoryReadError;

    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<PeerTermination>,
    ) -> Poll<Result<PeerTermination, MemoryReadError>> {
        // Swap under the lock and release the previous task after the guard.
        let mut task = cx.waker().clone();
        let mut pipe = lock(&self.pipe);
        if let Some(failure) = pipe.receiving_failure() {
            return Poll::Ready(Err(failure));
        }
        match pipe.peer_termination() {
            Some(end) if known != Some(end) => Poll::Ready(Ok(end)),
            _ => {
                core::mem::swap(slot(&mut pipe.sizes.peer_end, &mut self.copy), &mut task);
                Poll::Pending
            }
        }
    }
}

impl LargestReceivedOffset for MemoryReceiveStream {
    type Error = MemoryReadError;

    fn largest_received_offset(&self) -> Result<VarInt, MemoryReadError> {
        let pipe = lock(&self.pipe);
        match pipe.receiving_failure() {
            Some(failure) => Err(failure),
            None => Ok(pipe.largest_received()),
        }
    }

    fn poll_received_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, MemoryReadError>> {
        let mut task = cx.waker().clone();
        let mut pipe = lock(&self.pipe);
        if let Some(failure) = pipe.receiving_failure() {
            return Poll::Ready(Err(failure));
        }
        let received = pipe.largest_received();
        if received > offset {
            return Poll::Ready(Ok(received));
        }
        core::mem::swap(slot(&mut pipe.sizes.received, &mut self.copy), &mut task);
        Poll::Pending
    }
}

impl LocalFinalSize for MemorySendStream {
    type Error = MemoryWriteError;

    fn poll_final_size(&mut self, cx: &mut Context<'_>) -> Poll<Result<VarInt, MemoryWriteError>> {
        let mut task = cx.waker().clone();
        let mut pipe = lock(&self.pipe);
        let result = pipe.local_end();
        if result.is_pending() {
            core::mem::swap(slot(&mut pipe.sizes.local_end, &mut self.copy), &mut task);
        }
        result
    }
}

// A cancelled handle leaves no observer on the pipe. Return the displaced
// tasks from the locked scope, since dropping one can drop another handle.
impl Drop for MemorySendStream {
    fn drop(&mut self) {
        if self.copy.registered() {
            let _tasks = {
                let mut pipe = lock(&self.pipe);
                [
                    self.copy.withdraw(&mut pipe.observers),
                    self.copy.withdraw(&mut pipe.sizes.local_end),
                    pipe.budget
                        .as_mut()
                        .and_then(|budget| self.copy.withdraw(&mut budget.waiting)),
                ]
            };
        }
    }
}

impl Drop for MemoryReceiveStream {
    fn drop(&mut self) {
        if self.copy.registered() {
            let _tasks = {
                let mut pipe = lock(&self.pipe);
                [
                    self.copy.withdraw(&mut pipe.readers),
                    self.copy.withdraw(&mut pipe.reset_waiters),
                    self.copy.withdraw(&mut pipe.sizes.peer_end),
                    self.copy.withdraw(&mut pipe.sizes.received),
                ]
            };
        }
    }
}
