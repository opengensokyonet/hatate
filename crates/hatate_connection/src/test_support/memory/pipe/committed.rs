//! What the receiving end acknowledges, and the sending end that waits for it.
use core::task::{Context, Poll, Waker};
use sakuya_var_int::VarInt;

use super::{End, MemoryReceiveStream, MemorySendStream, MemoryWriteError, Pipe, lock, slot};
use crate::quic::{Committed, CommittedEnd};

impl Pipe {
    pub(super) fn wake_observers(&mut self) {
        self.woken
            .extend(self.observers.drain(..).map(|(_, task)| task));
    }
}

impl MemoryReceiveStream {
    /// How often the sender polled for acknowledgement.
    pub fn observations(&self) -> usize {
        lock(&self.pipe).observations
    }
    /// Request a wake during the next acknowledgement poll.
    pub fn wake_while_polling(&self) {
        lock(&self.pipe).wake_during_poll = true;
    }
    /// The last registered acknowledgement observer still waiting.
    pub fn commit_waker(&self) -> Option<Waker> {
        lock(&self.pipe)
            .observers
            .last()
            .map(|(_, task)| task.clone())
    }
    /// The transport acknowledged the named reset plus its entire prefix.
    pub fn acknowledge_reset(&self, applies_to: VarInt) -> bool {
        let mut state = lock(&self.pipe);
        if state.write_layer_ended()
            || !matches!(state.visible_end(),End::Reliable{size,..} if size==applies_to)
        {
            return false;
        }
        state.acknowledged = true;
        state.wake_observers();
        true
    }
    /// Acknowledge all bytes and FIN independently of reads.
    pub fn acknowledge_fin(&self) -> bool {
        let mut state = lock(&self.pipe);
        if state.visible_end() != End::Finished || state.write_layer_ended() {
            return false;
        }
        state.acknowledged = true;
        state.wake_observers();
        true
    }
}

impl Committed for MemorySendStream {
    type Error = MemoryWriteError;
    fn poll_committed(&mut self, cx: &mut Context<'_>) -> Poll<Result<CommittedEnd, Self::Error>> {
        // Keep the displaced waker outside the guard, also on unwind.
        let mut observer = cx.waker().clone();
        let mut state = lock(&self.pipe);
        state.observations += 1;
        let wake = core::mem::take(&mut state.wake_during_poll);
        let result = match state.end {
            End::Finished if state.acknowledged => Poll::Ready(Ok(CommittedEnd::Fin)),
            End::Reliable { code, size, .. } if state.acknowledged => {
                Poll::Ready(Ok(CommittedEnd::Reset {
                    code,
                    reliable_size: size,
                }))
            }
            End::Reset(code) => Poll::Ready(Err(MemoryWriteError::Reset { code })),
            _ if state.write_layer_ended() => Poll::Ready(Err(MemoryWriteError::LayerClosed)),
            _ => {
                core::mem::swap(slot(&mut state.observers, &mut self.copy), &mut observer);
                Poll::Pending
            }
        };
        drop(state);
        if wake {
            cx.waker().wake_by_ref();
        }
        result
    }
}

#[test]
fn observation_wakes_and_replacements_leave_the_pipe_unlocked() {
    use super::SharedPipe;
    use crate::{
        quic::{LargestReceivedOffset, LocalFinalSize, PeerFinalSize},
        test_support::memory_layers,
    };
    use alloc::{sync::Arc, task::Wake};
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    struct Probe(SharedPipe, Arc<AtomicUsize>);
    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            assert!(self.0.try_lock().is_ok());
            self.1.fetch_add(1, Relaxed);
        }
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            if self.0.try_lock().is_ok() {
                self.1.fetch_add(1, Relaxed);
            }
        }
    }

    fn check<T>(
        pipe: &SharedPipe,
        wakes: usize,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<T>,
    ) {
        let unlocked = Arc::new(AtomicUsize::new(0));
        let task = Waker::from(Arc::new(Probe(pipe.clone(), unlocked.clone())));
        assert!(poll(&mut Context::from_waker(&task)).is_pending());
        drop(task);
        assert_eq!(unlocked.load(Relaxed), wakes);
        assert!(poll(&mut Context::from_waker(Waker::noop())).is_pending());
        assert_eq!(unlocked.load(Relaxed), wakes + 1);
    }

    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let mut peer = server.accept_unidirectional().unwrap();
    let pipe = sender.pipe.clone();
    peer.wake_while_polling();
    check(&pipe, 1, |cx| sender.poll_committed(cx));
    check(&pipe, 0, |cx| sender.poll_final_size(cx));
    check(&pipe, 0, |cx| peer.poll_final_size(cx, None));
    check(&pipe, 0, |cx| peer.poll_received_beyond(cx, VarInt::ZERO));
}

#[test]
fn confirming_wakes_each_remaining_copy() {
    use crate::{quic::FinishSending, test_support::memory_layers};
    use alloc::{sync::Arc, task::Wake};
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }
    let (client, server) = memory_layers();
    let mut sender = client.open_unidirectional();
    let peer = server.accept_unidirectional().unwrap();
    sender.finish().unwrap();
    let mut other = sender.clone();
    let mut cancelled = sender.clone();
    let task = Arc::new(Count::default());
    let waker = Waker::from(task.clone());
    for handle in [&mut sender, &mut other, &mut cancelled] {
        assert!(
            handle
                .poll_committed(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    drop(cancelled);
    assert_eq!(Arc::strong_count(&task), 4);
    assert!(peer.acknowledge_fin());
    assert_eq!(task.0.load(Relaxed), 2);
}
