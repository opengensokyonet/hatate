//! The task of a write that waits, left with the connection.
use core::task::Context;

use crate::{
    SharedConnection, error::ConnectionEndedError, quic::StreamId, request_record::RequestRecord,
    shared::Operate as _, unwinding::Steps, waiters::WriteAccess,
};

type Registration<S> = core::pin::Pin<alloc::boxed::Box<nitori_sync::Wait<WriteAccess<S>>>>;

/// Owns one registration and, only during encoding, the right to write.
pub(crate) struct WaitingWrite<S: SharedConnection> {
    stream: StreamId,
    request: RequestRecord,
    claimed: bool,
    kept: Option<Registration<S>>,
}

impl<S: SharedConnection> WaitingWrite<S> {
    /// Bind the write to the request before the next view is lent.
    pub(crate) fn new(stream: StreamId, request: &RequestRecord) -> Self {
        Self {
            stream,
            request: request.clone(),
            kept: None,
            claimed: false,
        }
    }

    /// A stream number alone identifies a stream only within one connection.
    pub(crate) fn is_for(&self, stream: StreamId, request: &RequestRecord) -> bool {
        self.stream == stream && self.request.same_request(request)
    }

    pub(crate) fn claim(&mut self) -> bool {
        self.claimed = self.claimed || self.request.claim_write();
        self.claimed
    }
    /// Transfer exclusive use to a sink that continues this DATA frame.
    pub(crate) fn take_claim(&mut self) -> WriteClaim {
        debug_assert!(self.claimed);
        self.claimed = false;
        WriteClaim(self.request.clone())
    }

    /// While the write waits, the connection wakes its task when
    /// the connection ends, and when the sending side is aborted or the application
    /// ends it, if a protocol part tracks request streams. The write looks for an
    /// abort after this, not only before: one that came before the connection had
    /// the waker woke nothing. Gives the end of the connection if it ended before,
    /// when nothing would wake the task any more.
    pub(crate) fn on(&mut self, shared: &S, cx: &mut Context<'_>) -> Option<ConnectionEndedError> {
        // A write may move between disjoint views. Only allocate the
        // pinned registration once the first poll actually blocks.
        let wait = self.kept.get_or_insert_with(|| {
            alloc::boxed::Box::pin(nitori_sync::Wait::new(
                WriteAccess(shared.clone(), self.stream),
                |queue| queue,
            ))
        });
        if wait.as_mut().poll_if(cx, |_| true).is_pending() {
            return None;
        }
        shared
            .operate(|op| op.end_mut().cloned())
            .map(|end| ConnectionEndedError { end })
    }
}
impl<S: SharedConnection> Drop for WaitingWrite<S> {
    fn drop(&mut self) {
        if self.claimed {
            self.request.release_write();
        }
        if let Some(wait) = self.kept.take() {
            let mut steps = Steps::new();
            steps.run(|| drop(wait));
            steps.finish();
        }
    }
}

/// Remains with a split DATA frame until its last byte, failure or drop.
#[derive(Debug)]
pub(crate) struct WriteClaim(RequestRecord);

impl Drop for WriteClaim {
    fn drop(&mut self) {
        self.0.release_write();
    }
}
