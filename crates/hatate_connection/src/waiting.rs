//! The task of a write that waits, left with the connection.
use core::task::Context;

use crate::{
    SharedConnection,
    composition::{WaitingWriteKey, WriteWaitsFor},
    error::ConnectionEndedError,
    quic::StreamId,
    shared::Operate as _,
};

/// Whether the connection keeps the waker of one write, and as which one.
///
/// An abort of a request and the end of the connection end the stream, which
/// wakes the reads and writes that wait on it. A write that waits for its
/// payload, or for its length, has left nothing with the stream, and the stream
/// may have lost the waker of one that waits for its first octet to another
/// write. So a write leaves its waker with the connection, whatever protocol
/// parts that has. It holds one of these while it runs, and takes the waker
/// back once it is over, completed or dropped, so that the connection does not
/// keep the memory of a task that does not wait. The last write to wait after
/// polling the stream wakes the other tasks, and if it waited inside a frame,
/// even its own task when it still waits for a first octet. The connection is
/// borrowed for this only when the write waits, and then once more when it is
/// over, unless a poll of the stream unwinds before the write can wait.
pub(crate) struct WaitingWrite<S: SharedConnection>(Option<(S, WaitingWriteKey)>);

impl<S: SharedConnection> WaitingWrite<S> {
    /// Nothing is kept of the write yet.
    pub(crate) const fn new() -> Self {
        Self(None)
    }

    /// The write of `stream` waits for `what`: the connection wakes its task when
    /// the connection ends, and when the sending side is aborted or the application
    /// ends it, if a protocol part tracks request streams. The write looks for an
    /// abort after this, not only before: one that came before the connection had
    /// the waker woke nothing. Gives the end of the connection if it ended before,
    /// when nothing would wake the task any more.
    pub(crate) fn on(
        &mut self,
        shared: &S,
        stream: StreamId,
        what: WriteWaitsFor,
        cx: &Context<'_>,
    ) -> Option<ConnectionEndedError> {
        let kept = self.0.as_ref().map(|(_, key)| *key);
        // Cloning the wrapper may panic, as may giving the borrow back.
        // Take the key between the two, as soon as the driver has the waker.
        let mut owner = kept.is_none().then(|| shared.clone());
        let registered = shared.operate(|driver| {
            let key = driver.write_waits(stream, kept, what, cx.waker())?;
            if let Some(owner) = owner.take() {
                self.0 = Some((owner, key));
            }
            Ok(())
        });
        registered.err().map(|end| {
            // The end took the waker.
            self.0 = None;
            ConnectionEndedError { end }
        })
    }

    /// The stream may have replaced another write's waker before this write
    /// could take responsibility for waking it. Withdraw our own waker first.
    pub(crate) fn unwound(&mut self, shared: &S, stream: StreamId) {
        let kept = self.0.take();
        shared.operate(|driver| {
            if let Some((_, key)) = &kept {
                driver.write_waits_no_more(*key);
            }
            driver.wake_first_octet_writes(stream);
        });
    }
}

/// The write is over: its waker is dropped, if one is kept.
impl<S: SharedConnection> Drop for WaitingWrite<S> {
    fn drop(&mut self) {
        if let Some((shared, key)) = self.0.take() {
            shared.operate(|driver| driver.write_waits_no_more(key));
        }
    }
}
