//! The task of a write that may wait for the application, left with the
//! connection.
use core::task::Context;

use crate::{SharedConnection, error::ConnectionEndedError, quic::StreamId, shared::Operate as _};

/// Whether the connection keeps the waker of one write, and for which stream.
///
/// An abort of a request and the end of the connection end the stream, which
/// wakes the reads and writes that wait on it. A write that waits for its
/// payload, or for its length, has left nothing with the stream, so it leaves
/// its waker with the connection, whatever protocol parts that has. It holds
/// one of these while it runs, and takes the waker back once it is over,
/// completed or dropped, so that the connection does not keep the memory of a
/// task that does not wait. The connection is borrowed for this only when the
/// write waits, and then once more when it is over.
pub(crate) struct WaitingWrite<S: SharedConnection>(Option<(S, StreamId)>);

impl<S: SharedConnection> WaitingWrite<S> {
    /// Nothing is kept of the write yet.
    pub(crate) const fn new() -> Self {
        Self(None)
    }

    /// The write of `stream` waits, maybe for the application and not for
    /// the stream: the connection wakes its task when the sending side is
    /// aborted or the connection ends. The write looks for an abort after
    /// this, not only before: one that came before the connection had the
    /// waker woke nothing. Gives the end of the connection if it ended before,
    /// when nothing would wake the task any more.
    pub(crate) fn on(
        &mut self,
        shared: &S,
        stream: StreamId,
        cx: &Context<'_>,
    ) -> Option<ConnectionEndedError> {
        let ended = shared.operate(|driver| driver.write_waits(stream, cx.waker()));
        if ended.is_some() {
            // The end took the waker.
            self.0 = None;
        } else if self.0.is_none() {
            self.0 = Some((shared.clone(), stream));
        }
        ended.map(|end| ConnectionEndedError { end })
    }
}

/// The write is over: its waker is dropped, if one is kept.
impl<S: SharedConnection> Drop for WaitingWrite<S> {
    fn drop(&mut self) {
        if let Some((shared, stream)) = self.0.take() {
            shared.operate(|driver| driver.write_waits_no_more(stream));
        }
    }
}
