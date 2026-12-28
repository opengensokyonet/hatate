//! The application already has a read half for a bidirectional stream it
//! opened before the CONNECT received its final response.
mod common;
use common::{
    at_end, complete, connect, default_pair, poll, read_response, request_streams, response,
    settle, write_response,
};
use hatate_connection::quic::ResetStream;
use hatate_connection_web_transport::{Session, StreamError};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::StreamErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use nitori_io::prelude::*;
use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

#[derive(Default)]
struct Notified(AtomicBool);
impl Wake for Notified {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn a_successful_server_can_send_a_reply_before_the_client_reads_connect() {
    let (c, s) = default_pair();
    let request = request_streams(&c, &s, connect("/early"));
    let client = Session::declare(request.client).unwrap();
    let server = Session::declare(request.server).unwrap();
    let ends = &[&c, &s];
    let mut outgoing = complete(ends, client.share().open_bidirectional()).unwrap();
    assert!(outgoing.receive.header().is_none());
    complete(
        ends,
        Pin::new(&mut outgoing.send).write_all(b"request".as_slice(), ()),
    )
    .unwrap();
    outgoing.send.finish().unwrap();
    settle(&c, &s);
    let streams = server.share();
    let mut accepting = pin!(streams.accept_bidirectional());
    assert!(poll(accepting.as_mut()).is_pending());
    let _server = crate::common::running(write_response(ends, server, response(200)));
    let mut incoming = complete(ends, accepting).unwrap();
    let mut data = Vec::new();
    complete(ends, Pin::new(&mut incoming.receive).read_to_end(&mut data)).unwrap();
    assert_eq!(data, b"request");
    complete(
        ends,
        Pin::new(&mut incoming.send).write_all(b"return".as_slice(), ()),
    )
    .unwrap();
    incoming.send.finish().unwrap();
    let mut response_bytes = Vec::new();
    let old = Arc::new(Notified::default());
    let current = Arc::new(Notified::default());
    for signal in [&old, &current] {
        let waker = Waker::from(Arc::clone(signal));
        let result = Pin::new(&mut outgoing.receive)
            .poll_read(&mut Context::from_waker(&waker), &mut response_bytes);
        assert!(result.is_pending());
        assert!(response_bytes.is_empty());
        assert!(!signal.0.load(Ordering::Relaxed));
    }
    let _client = crate::common::running(read_response(&c, &s, client, 200));
    assert!(current.0.load(Ordering::Relaxed));
    assert!(!old.0.load(Ordering::Relaxed));
    complete(
        ends,
        Pin::new(&mut outgoing.receive).read_to_end(&mut response_bytes),
    )
    .unwrap();
    assert_eq!(response_bytes, b"return");
}

#[test]
fn a_refused_connect_never_releases_data_from_the_reply_half() {
    let (c, s) = default_pair();
    let request = request_streams(&c, &s, connect("/refused"));
    let client = Session::declare(request.client).unwrap();
    // The raw peer writes a response on a client-initiated stream without
    // giving that stream to the server application.
    let mut outgoing = complete(&[&c], client.share().open_bidirectional()).unwrap();
    let raw = s.layer.accept_bidirectional().unwrap();
    raw.send.write(b"early");
    raw.send.end();
    let signal = Arc::new(Notified::default());
    let waker = Waker::from(signal.clone());
    let mut chunk = pin!(
        outgoing
            .receive
            .read_chunk_unpin(NonZeroUsize::new(10).unwrap())
    );
    let start = chunk.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(start.is_pending());
    assert!(!signal.0.load(Ordering::Relaxed));
    let server = Session::declare(request.server).unwrap();
    let _server = crate::common::rejected(write_response(&[&c, &s], server, response(403)), 403);
    let _client = crate::common::rejected(read_response(&c, &s, client, 403), 403);
    assert!(signal.0.load(Ordering::Relaxed));
    assert!(matches!(
        poll(chunk),
        Poll::Ready(Err(StreamError::Ended { .. }))
    ));
    // The end of the reply had arrived: there is nothing left to stop, and
    // the session discards what the application did not read.
    assert_eq!(raw.send.stopped(), None);
    assert_eq!(raw.send.abandoned(), Some(WT_SESSION_GONE));
    assert_eq!(raw.receive.reset_code(), Some(WT_SESSION_GONE));
}

#[test]
fn a_client_may_stop_its_read_half_immediately_after_opening() {
    let (c, s) = default_pair();
    let request = request_streams(&c, &s, connect("/stop"));
    let client = Session::declare(request.client).unwrap();
    let mut outgoing = complete(&[&c], client.share().open_bidirectional()).unwrap();
    let mut raw = s.layer.accept_bidirectional().unwrap();
    raw.send.write(b"early");
    outgoing
        .receive
        .stop_sending(StreamErrorCode::new(17))
        .unwrap();
    assert_eq!(
        raw.send.stopped(),
        Some(StreamErrorCode::new(17).http_code())
    );
    complete(
        &[&c],
        Pin::new(&mut outgoing.send).write_all(b"send".as_slice(), ()),
    )
    .unwrap();
    assert_eq!(
        raw.receive.read_available(),
        [0x40, 0x41, 0, b's', b'e', b'n', b'd']
    );
    raw.send.reset(ErrorCode::H3_REQUEST_CANCELLED);
}

#[test]
fn normal_eof_and_reset_become_visible_only_after_the_opening_handshake() {
    use hatate_connection::quic::ResetStreamAt;
    use sakuya_var_int::VarInt;
    for reset in [true, false] {
        let (c, s) = default_pair();
        let ends = &[&c, &s];
        let request = request_streams(&c, &s, connect("/terminal"));
        let client = Session::declare(request.client).unwrap();
        let mut stream = complete(&[&c], client.share().open_bidirectional()).unwrap();
        let mut raw = s.layer.accept_bidirectional().unwrap();
        raw.send.write(b"ok");
        let code = StreamErrorCode::new(31).http_code();
        if reset {
            raw.send.reset_stream_at(code, VarInt::from_u32(2)).unwrap();
        } else {
            raw.send.end();
        }
        assert!(poll(pin!(stream.receive.skip_unpin(1usize))).is_pending());
        assert!(poll(pin!(at_end(&mut stream.receive))).is_pending());
        let server = Session::declare(request.server).unwrap();
        let _server = crate::common::running(write_response(ends, server, response(200)));
        assert!(poll(pin!(at_end(&mut stream.receive))).is_pending());
        let _client = crate::common::running(read_response(&c, &s, client, 200));
        assert!(!complete(ends, at_end(&mut stream.receive)).unwrap());
        assert_eq!(
            complete(ends, stream.receive.skip_unpin(1usize)).unwrap(),
            Some(1)
        );
        let rest = complete(ends, stream.receive.read_chunk_unpin(NonZeroUsize::MIN))
            .unwrap()
            .unwrap();
        assert_eq!(rest.chunk.as_ref(), b"k");
        let end = complete(ends, at_end(&mut stream.receive));
        if reset {
            let error = end.unwrap_err();
            assert_eq!(error.peer_code(), Some(code));
            assert_eq!(error.application_code().unwrap().get(), 31);
        } else {
            assert!(end.unwrap());
        }
    }
}

#[test]
fn a_cancelled_poll_and_a_released_read_half_have_different_lifetimes() {
    let (c, s) = default_pair();
    let ends = &[&c, &s];
    let request = request_streams(&c, &s, connect("/wakes"));
    let client = Session::declare(request.client).unwrap();
    let server = Session::declare(request.server).unwrap();
    let streams = client.share();
    let mut kept = complete(&[&c], streams.open_bidirectional()).unwrap();
    let mut released = complete(&[&c], streams.open_bidirectional()).unwrap();
    let kept_wake = Arc::new(Notified::default());
    let released_wake = Arc::new(Notified::default());
    for (read, signal) in [
        (&mut kept.receive, &kept_wake),
        (&mut released.receive, &released_wake),
    ] {
        let waker = Waker::from(signal.clone());
        let mut once = pin!(read.read_chunk_unpin(NonZeroUsize::MIN));
        assert!(
            once.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    drop(released.receive);
    assert!(!kept_wake.0.load(Ordering::Relaxed));
    assert!(!released_wake.0.load(Ordering::Relaxed));
    let _server = crate::common::running(write_response(ends, server, response(200)));
    let _client = crate::common::running(read_response(&c, &s, client, 200));
    let retained = kept_wake.0.load(Ordering::Relaxed);
    let removed = released_wake.0.load(Ordering::Relaxed);
    assert!(retained);
    assert!(!removed);
}

#[test]
fn an_abort_before_establishment_wakes_a_waiting_reader_without_peer_activity() {
    let (c, s) = default_pair();
    let request = request_streams(&c, &s, connect("/abort"));
    let client = Session::declare(request.client).unwrap();
    let mut stream = complete(&[&c], client.share().open_bidirectional()).unwrap();
    let raw = s.layer.accept_bidirectional().unwrap();
    let signal = Arc::new(Notified::default());
    let waker = Waker::from(signal.clone());
    let mut pending = pin!(at_end(&mut stream.receive));
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(!signal.0.load(Ordering::Relaxed));
    pin!(client).abort(ErrorCode::H3_REQUEST_CANCELLED).unwrap();
    assert!(signal.0.load(Ordering::Relaxed));
    assert!(matches!(
        poll(pending),
        Poll::Ready(Err(StreamError::Ended { .. }))
    ));
    assert_eq!(raw.send.stopped(), Some(WT_SESSION_GONE));
}
