//! What is left of a session that this endpoint closed: the peer still has to
//! end its side of the CONNECT stream ([draft-ietf-webtrans-http3-17 §6]).
//!
//! [draft-ietf-webtrans-http3-17 §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
use core::{
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use hatate_connection::{
    RequestStreamReader, RequestStreamRole,
    protocol::request_ends::HandedReceiveOf,
    quic::{ReceiveStream, StopSending as _},
};
use hatate_wire::error_code::ErrorCode;
use nitori_io::Skip;

use crate::WebTransportConnection;

/// The receiving end of the CONNECT stream, until the peer ends it. What still
/// comes is no part of the session, and is dropped.
///
/// It does not stop the peer: a transport can answer that with a reset before the
/// application there has read the close (RFC 9000 §3.5). Dropping it does.
pub(super) struct Closing<S: WebTransportConnection> {
    /// Its end takes it.
    stream: Option<HandedReceiveOf<S>>,
    code: ErrorCode,
}

/// How often a poll drops what arrived before it lets the other tasks run: the
/// peer may send as fast as this endpoint drops.
const SKIPS_PER_POLL: usize = 64;

impl<S: WebTransportConnection> Closing<S> {
    /// It stops the peer with `code` if it is dropped early. `None` if there is
    /// nothing to wait for: the stream ended or failed already.
    pub(super) fn new<R: RequestStreamRole>(
        reader: RequestStreamReader<S, R>,
        code: ErrorCode,
    ) -> Option<Self> {
        Some(Self {
            stream: Some(reader.into_unframed_stream()?),
            code,
        })
    }

    /// Waits until the peer finished or reset the stream, or the connection ended.
    pub(super) fn poll_ended(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(stream) = &mut self.stream {
            ready!(poll_ended(stream, cx));
        }
        self.stream = None;
        Poll::Ready(())
    }
}

impl<S: WebTransportConnection> Drop for Closing<S> {
    fn drop(&mut self) {
        if let Some(stream) = &mut self.stream {
            stream.stop_sending(self.code);
        }
    }
}

fn poll_ended<T: ReceiveStream>(stream: &mut T, cx: &mut Context<'_>) -> Poll<()> {
    for _ in 0..SKIPS_PER_POLL {
        let view = pin!(Pin::new(&mut *stream).view());
        match ready!(<T::Family as Skip>::poll_skip(view, cx, usize::MAX)) {
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return Poll::Ready(()),
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}
