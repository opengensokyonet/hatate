//! The task of an operation that waits on one end of a request stream, left
//! with the protocol parts that may abort that end, and with the connection
//! when its end is all that would wake the task.
use core::task::Context;

use crate::{
    ConnectionComposition, ConnectionDriver, SharedConnection,
    error::ConnectionEndedError,
    protocol::{StreamSide, TrackRequestStreams},
    quic::StreamId,
    shared::Operate as _,
};

/// Whether the protocol parts or the connection keep the waker of one
/// operation, and where.
///
/// An operation holds one while it runs. It takes the waker back once the
/// operation is over, completed or dropped, so that the connection does not
/// keep the memory of a task that does not wait.
pub(crate) struct Waiting<S: SharedConnection>(Option<(S, StreamId, StreamSide)>);

impl<S: SharedConnection> Waiting<S> {
    /// Nothing is kept of the operation yet.
    pub(crate) const fn new() -> Self {
        Self(None)
    }

    /// The operation of the `side` end of `stream` waits: a part that
    /// aborts that side wakes its task. The operation looks for an abort
    /// after this, not only before: a part may have left one before it had
    /// the waker.
    ///
    /// For an operation that waits for the stream, which the end of the
    /// connection wakes as well.
    pub(crate) fn on(&mut self, shared: &S, stream: StreamId, side: StreamSide, cx: &Context<'_>) {
        if !ConnectionDriver::<S::Composition>::TRACKS {
            return;
        }
        let kept = shared.operate(|driver| {
            <S::Composition as ConnectionComposition>::Protocol::waits(
                driver,
                stream,
                side,
                cx.waker(),
            )
        });
        if !kept {
            self.0 = None;
        } else if self.0.is_none() {
            self.0 = Some((shared.clone(), stream, side));
        }
    }

    /// The write of `stream` waits, maybe for the application and not for
    /// the stream: the end of the connection wakes its task, and so does a
    /// part that aborts the sending side, as with [`on`](Self::on). Gives the
    /// end of the connection if it ended before, when nothing would wake the
    /// task any more.
    pub(crate) fn write_on(
        &mut self,
        shared: &S,
        stream: StreamId,
        cx: &Context<'_>,
    ) -> Option<ConnectionEndedError> {
        let ended = shared.operate(|driver| {
            let ended = driver.write_waits(stream, cx.waker());
            if ConnectionDriver::<S::Composition>::TRACKS && ended.is_none() {
                <S::Composition as ConnectionComposition>::Protocol::waits(
                    driver,
                    stream,
                    StreamSide::Send,
                    cx.waker(),
                );
            }
            ended
        });
        if ended.is_some() {
            // The end took the wakers.
            self.0 = None;
        } else if self.0.is_none() {
            self.0 = Some((shared.clone(), stream, StreamSide::Send));
        }
        ended.map(|end| ConnectionEndedError { end })
    }

    /// The operation is over: its waker is dropped, if one is kept.
    pub(crate) fn over(&mut self) {
        if let Some((shared, stream, side)) = self.0.take() {
            shared.operate(|driver| {
                if matches!(side, StreamSide::Send) {
                    driver.write_waits_no_more(stream);
                }
                <S::Composition as ConnectionComposition>::Protocol::waits_no_more(
                    driver, stream, side,
                );
            });
        }
    }
}

impl<S: SharedConnection> Drop for Waiting<S> {
    fn drop(&mut self) {
        self.over();
    }
}
