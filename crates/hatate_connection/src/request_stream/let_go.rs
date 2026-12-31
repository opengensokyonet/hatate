//! How the HTTP components let go of their streams, on their own or as
//! components of an end.
//!
//! The connection is told in one borrow of it what became of the side: a
//! Stream Cancellation for the peer's QPACK encoder, that the side closed, and
//! that the application no longer holds the end. An abort of the request that
//! is due is found in the same borrow. The stream is stopped or reset, and
//! dropped, after the borrow.
use hatate_wire::{Role, error_code::ErrorCode};

use super::{
    receive::HttpReceive,
    send::{HttpSend, Step},
};
use crate::{
    ConnectionCore, ConnectionHandle, RequestStreamRole, SharedConnection,
    message::SendStreamOf,
    protocol::{RequestAbort, StreamSide},
    quic::{ResetStream as _, StreamId},
    request_record::RequestRecord,
    state::RequestIo,
    stream_ends::{StreamEndPart, finish_part},
    unwinding::Steps,
};

/// What stops the peer when the receiving end of a request stream, held by an
/// end of an endpoint in `role` or by the dispatch of the stream, is dropped
/// before the stream ended: H3_NO_ERROR for a server, which has the request
/// it needs or has answered it ([RFC 9114 §4.1]), unless its
/// [`ReservedValuePolicy`](crate::ReservedValuePolicy) gives another code to
/// the dispatch, and H3_REQUEST_CANCELLED for
/// a client, which does not want the response any more ([RFC 9114 §4.1.1]).
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
pub(crate) const fn stop_on_drop(role: Role) -> ErrorCode {
    match role {
        Role::Server => ErrorCode::H3_NO_ERROR,
        Role::Client => ErrorCode::H3_REQUEST_CANCELLED,
    }
}

/// The abort of `side` that is due, if the connection did not end.
fn due_abort<S: SharedConnection>(
    request: &RequestRecord,
    driver: &mut crate::ConnectionOp<'_, S::Composition>,
    side: StreamSide,
) -> Option<RequestAbort> {
    if !ConnectionCore::<S::Composition>::TRACKS || driver.end_mut().is_some() {
        return None;
    }
    request.take_abort(side)
}

/// The stream of an [`HttpReceive`] that let go of it.
pub struct LeftReceiveStream<S: SharedConnection> {
    /// The stream, unless it was read to its end, stopped or handed out. One
    /// that the component kept to stop the peer later is here as well.
    io: Option<RequestIo<S::Composition>>,
    /// Why the peer is stopped, if not only because the stream is dropped.
    abort: Option<RequestAbort>,
}

impl<S: SharedConnection> Default for LeftReceiveStream<S> {
    fn default() -> Self {
        Self {
            io: None,
            abort: None,
        }
    }
}

impl<S: SharedConnection, R: RequestStreamRole> StreamEndPart<S> for HttpReceive<S, R> {
    type Part = crate::Http;
    type DropKey = HttpDrop;
    type LocalDrop = LeftReceiveStream<S>;

    fn connection(&self) -> &ConnectionHandle<S> {
        self.0.0.connection()
    }

    fn stream_id(&self) -> StreamId {
        self.0.0.id
    }

    /// Until the stream is handed out, and without asking the stream. HTTP/3
    /// took over only a stream of which it had the only end, and this component
    /// cannot be copied. What can have a copy of its own on the stream is
    /// another component, which answers for itself.
    ///
    /// Where a protocol part aborts requests, the connection keeps a share of
    /// the stream for that. The end of the QUIC layer then says that it is
    /// shared for as long as the side is open, though nothing but this
    /// component reads or writes the stream.
    fn is_exclusive(&self) -> bool {
        self.0.0.cancellation.holds()
    }

    fn needs_driver(&mut self, _: crate::stream_ends::Dropping<Self>) -> bool {
        self.0.0.cancellation.tells()
    }

    fn prepare_in_driver(
        &mut self,
        _: crate::stream_ends::Dropping<Self>,
        driver: Option<&mut crate::ConnectionOp<'_, S::Composition>>,
        local: &mut LeftReceiveStream<S>,
    ) {
        let open = self.0.0.take_io();
        let is_open = open.is_some();
        // A stream that a read gave up before stops the peer here at the
        // latest, with the code of that read.
        local.io = open.or_else(|| self.0.0.given_up.take());
        let left = self.0.0.cancellation.let_go();
        let Some(driver) = driver else {
            return;
        };
        if is_open {
            local.abort = due_abort::<S>(&self.0.0.request, driver, StreamSide::Receive);
        }
        left.tell(driver);
    }

    fn finish_outside_driver(local: LeftReceiveStream<S>, steps: &mut Steps) {
        let LeftReceiveStream { io, abort } = local;
        let Some(mut io) = io else {
            return;
        };
        steps.run(|| match abort {
            Some(reason) => io.stop_borrowed(reason.code()),
            None => io.stop_as_dropped(),
        });
        steps.run(|| drop(io));
    }
}

/// Dropped before the stream ended, it stops the peer: with the code of an
/// abort that is due, or else with the one of the role of this endpoint.
impl<S: SharedConnection, R: RequestStreamRole> Drop for HttpReceive<S, R> {
    fn drop(&mut self) {
        finish_part::<S, _>(self, HttpDrop(()));
    }
}

/// The stream of an [`HttpSend`] that let go of it.
pub struct LeftSendStream<S: SharedConnection> {
    /// The stream, unless it was handed out.
    stream: Option<SendStreamOf<S>>,
    /// The code to reset it with, unless it was finished or reset.
    reset: Option<ErrorCode>,
}

impl<S: SharedConnection> Default for LeftSendStream<S> {
    fn default() -> Self {
        Self {
            stream: None,
            reset: None,
        }
    }
}

impl<S: SharedConnection, R: RequestStreamRole> StreamEndPart<S> for HttpSend<S, R> {
    type Part = crate::Http;
    type DropKey = HttpDrop;
    type LocalDrop = LeftSendStream<S>;

    fn connection(&self) -> &ConnectionHandle<S> {
        self.0.0.connection()
    }

    fn stream_id(&self) -> StreamId {
        self.0.0.id
    }

    /// Until the stream is handed out, as an [`HttpReceive`] is.
    fn is_exclusive(&self) -> bool {
        self.0.0.stream.is_some()
    }

    fn needs_driver(&mut self, _: crate::stream_ends::Dropping<Self>) -> bool {
        self.0.0.side.tells()
    }

    fn prepare_in_driver(
        &mut self,
        _: crate::stream_ends::Dropping<Self>,
        driver: Option<&mut crate::ConnectionOp<'_, S::Composition>>,
        local: &mut LeftSendStream<S>,
    ) {
        local.stream = self.0.0.stream.take();
        if let Step::Ready | Step::InFrame | Step::InPayload { .. } = self.0.0.step {
            self.0.0.step = Step::Ended;
            local.reset = Some(ErrorCode::H3_REQUEST_CANCELLED);
        }
        let left = self.0.0.side.let_go();
        let Some(driver) = driver else {
            return;
        };
        if local.reset.is_some()
            && let Some(reason) = due_abort::<S>(&self.0.0.request, driver, StreamSide::Send)
        {
            local.reset = Some(reason.code());
        }
        left.tell(driver);
    }

    fn finish_outside_driver(local: LeftSendStream<S>, steps: &mut Steps) {
        let LeftSendStream { stream, reset } = local;
        let Some(mut stream) = stream else {
            return;
        };
        if let Some(code) = reset {
            steps.run(|| stream.reset(code));
        }
        steps.run(|| drop(stream));
    }
}

/// Dropped before the message is finished, it resets the stream with
/// H3_REQUEST_CANCELLED, or with the code of an abort that is due.
impl<S: SharedConnection, R: RequestStreamRole> Drop for HttpSend<S, R> {
    fn drop(&mut self) {
        finish_part::<S, _>(self, HttpDrop(()));
    }
}

/// Only the HTTP component destructor can initiate standalone cleanup.
pub struct HttpDrop(());

#[cfg(test)]
pub(super) const TEST_DROP_KEY: HttpDrop = HttpDrop(());
