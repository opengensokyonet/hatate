//! The task of a write that waits, left with the connection.
use core::task::Context;

use crate::{
    SharedConnection,
    composition::{WaitingWriteKey, WriteWaitsFor},
    error::ConnectionEndedError,
    quic::StreamId,
    request_record::RequestRecord,
    shared::Operate as _,
    unwinding::Steps,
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
pub(crate) struct WaitingWrite<S: SharedConnection> {
    stream: StreamId,
    request: RequestRecord,
    kept: Option<(S, WaitingWriteKey)>,
    #[cfg(not(feature = "std"))]
    registering: bool,
}

impl<S: SharedConnection> WaitingWrite<S> {
    /// Bind the write to the request before the next view is lent.
    pub(crate) fn new(stream: StreamId, request: &RequestRecord) -> Self {
        Self {
            stream,
            request: request.clone(),
            kept: None,
            #[cfg(not(feature = "std"))]
            registering: false,
        }
    }

    /// A stream number alone identifies a stream only within one connection.
    pub(crate) fn is_for(&self, stream: StreamId, request: &RequestRecord) -> bool {
        self.stream == stream && self.request.same_request(request)
    }

    /// The write waits for `what`: the connection wakes its task when
    /// the connection ends, and when the sending side is aborted or the application
    /// ends it, if a protocol part tracks request streams. The write looks for an
    /// abort after this, not only before: one that came before the connection had
    /// the waker woke nothing. Gives the end of the connection if it ended before,
    /// when nothing would wake the task any more.
    pub(crate) fn on(
        &mut self,
        shared: &S,
        what: WriteWaitsFor,
        cx: &Context<'_>,
    ) -> Option<ConnectionEndedError> {
        let kept = self.kept.as_ref().map(|(_, key)| *key);
        // Cloning the wrapper may panic, as may giving the borrow back.
        // Take the key between the two, as soon as the driver has the waker.
        let mut owner = kept.is_none().then(|| shared.clone());
        // Without std a panic can cross the host borrow. Like HeldWakes,
        // do not borrow again if the operation never gave it back.
        #[cfg(not(feature = "std"))]
        {
            self.registering = true;
        }
        let registered = shared.operate(|driver| {
            let key = driver.write_waits(self.stream, kept, what, cx.waker())?;
            if let Some(owner) = owner.take() {
                self.kept = Some((owner, key));
            }
            Ok(())
        });
        #[cfg(not(feature = "std"))]
        {
            self.registering = false;
        }
        registered.err().map(|end| {
            // The end took the waker.
            self.kept = None;
            ConnectionEndedError { end }
        })
    }

    /// The stream may have replaced another write's waker before this write
    /// could take responsibility for waking it. Withdraw our own waker first.
    pub(crate) fn unwound(&mut self, shared: &S, stream: StreamId, request: &RequestRecord) {
        self.finish(Some((shared, stream, request)));
    }

    /// Only the owner can withdraw the key. For the same request, wake the
    /// other writes in that borrow, before a woken task can register again.
    fn finish(&mut self, mut polled: Option<(&S, StreamId, &RequestRecord)>) {
        #[cfg(not(feature = "std"))]
        if self.registering {
            return;
        }

        // The host can panic outside the driver's operation, even when
        // returning a borrow or dropping its handle. Protect each separately.
        let mut steps = Steps::new();
        if let Some((owner, key)) = self.kept.take() {
            let same = polled.is_some_and(|(_, stream, request)| self.is_for(stream, request));
            steps.run(|| {
                owner.operate(|driver| {
                    driver.write_waits_no_more(key);
                    if same {
                        driver.wake_first_octet_writes(self.stream);
                    }
                });
            });
            steps.run(|| drop(owner));
            if same {
                polled = None;
            }
        }
        if let Some((shared, stream, _)) = polled {
            steps.run(|| shared.operate(|driver| driver.wake_first_octet_writes(stream)));
        }
        steps.finish();
    }
}

/// The write is over: its waker is dropped, if one is kept.
impl<S: SharedConnection> Drop for WaitingWrite<S> {
    fn drop(&mut self) {
        self.finish(None);
    }
}
