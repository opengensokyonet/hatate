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
pub(super) struct Closing<S: WebTransportConnection>(HandedReceiveOf<S>);

/// How often a poll drops what arrived before it lets the other tasks run: the
/// peer may send as fast as this endpoint drops.
const SKIPS_PER_POLL: usize = 64;

impl<S: WebTransportConnection> Closing<S> {
    /// Stops the peer with `code`. `None` if there is nothing to wait for: the
    /// stream ended or failed already.
    pub(super) fn new<R: RequestStreamRole>(
        reader: RequestStreamReader<S, R>,
        code: ErrorCode,
    ) -> Option<Self> {
        let mut stream = reader.into_unframed_stream()?;
        stream.stop_sending(code);
        Some(Self(stream))
    }

    /// Waits until the peer finished or reset the stream, or the connection ended.
    pub(super) fn poll_ended(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        poll_ended(&mut self.0, cx)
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
