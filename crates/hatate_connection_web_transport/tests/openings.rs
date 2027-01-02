//! Opening WebTransport streams and writing their headers under backpressure.
mod common;
use common::{
    EstablishedPair, complete, connect, default_pair, poll, read_response, request_streams,
    response, settle, write_response,
};
use hatate_connection::quic::StreamIdentity;
use hatate_connection_web_transport::Session;
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::StreamErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use nitori_io::prelude::*;
use sakuya_var_int::VarInt;
use std::{
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

#[derive(Default)]
struct Counter(AtomicUsize);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}
impl Counter {
    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

#[test]
fn early_opening_allows_server_access_only_after_establishment() {
    let (c, s) = default_pair();
    let r = request_streams(&c, &s, connect("/declared"));
    let a = Session::declare(r.client).unwrap();
    let b = Session::declare(r.server).unwrap();
    let h = a.share();
    let other = b.share();
    let mut send = complete(&[&c, &s], h.open_unidirectional()).ok().unwrap();
    complete(
        &[&c, &s],
        Pin::new(&mut send).write_all(b"early".as_slice(), ()),
    )
    .unwrap();
    send.finish().unwrap();
    let mut waiting = pin!(other.accept_unidirectional());
    settle(&c, &s);
    assert!(poll(waiting.as_mut()).is_pending());
    let _b = crate::common::running(write_response(&[&c, &s], b, response(200)));
    let mut received = complete(&[&c, &s], waiting).unwrap();
    assert_eq!(
        received.header().unwrap().signal.value.get().value().get(),
        0x54
    );
    assert_eq!(received.id(), send.id());
    let mut data = Vec::new();
    complete(&[&c, &s], Pin::new(&mut received).read_to_end(&mut data)).unwrap();
    assert_eq!(data, b"early");
    let _a = crate::common::running(read_response(&c, &s, a, 200));
}

#[test]
fn both_peers_exchange_payload_and_headers_are_directional() {
    let pair = EstablishedPair::new();
    let (c, s) = (&pair.client, &pair.server);
    let a = pair.client_session.session.clone();
    let b = pair.server_session.session.clone();
    for (initiator, peer) in [(&a, &b), (&b, &a)] {
        let mut local = complete(&[c, s], initiator.open_bidirectional())
            .ok()
            .unwrap();
        let mut remote = complete(&[c, s], peer.accept_bidirectional()).unwrap();
        assert!(local.receive.header().is_none());
        let h = remote.receive.header().unwrap();
        assert_eq!(h.signal.value.get().value().get(), 0x41);
        assert_eq!(h.session.value.get().get(), peer.id().get());
        assert_eq!(remote.receive.id(), local.send.id());
        assert_eq!(remote.send.id(), local.receive.id());
        complete(
            &[c, s],
            Pin::new(&mut local.send).write_all(b"ab".as_slice(), ()),
        )
        .unwrap();
        complete(
            &[c, s],
            Pin::new(&mut remote.send).write_all(b"reply".as_slice(), ()),
        )
        .unwrap();
        local.send.finish().unwrap();
        remote.send.finish().unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        complete(&[c, s], Pin::new(&mut remote.receive).read_to_end(&mut a)).unwrap();
        complete(&[c, s], Pin::new(&mut local.receive).read_to_end(&mut b)).unwrap();
        assert_eq!(a, b"ab");
        assert_eq!(b, b"reply");
    }
}

#[test]
fn a_cancelled_open_leaves_the_first_number_and_write_budget_unused() {
    for cut in 0..3 {
        let pair = EstablishedPair::new();
        let h = pair.client_session.session.clone();
        pair.client.layer.limit_unidirectional_streams(3);
        pair.client.layer.limit_next_write(cut);
        {
            let mut opening = pin!(h.open_unidirectional());
            assert!(poll(opening.as_mut()).is_pending());
            assert!(pair.server.layer.accept_unidirectional().is_none());
        }
        pair.client.layer.limit_unidirectional_streams(4);
        let Poll::Ready(Ok(sent)) = poll(pin!(h.open_unidirectional())) else {
            panic!("the header budget must not delay the open");
        };
        assert_eq!(sent.id().get().get(), 14);
        let raw = pair.server.layer.accept_unidirectional().unwrap();
        let mut seen = raw.read_available();
        assert_eq!(seen.len(), cut);
        raw.grant_write(3 - cut);
        pair.client.poll_driver();
        seen.extend(raw.read_available());
        assert_eq!(seen, [0x40, 0x54, 0]);
        assert!(pair.server.layer.accept_unidirectional().is_none());
    }
}

#[test]
fn a_rejected_application_write_can_never_overtake_a_pending_header() {
    for cut in 0..3 {
        let pair = EstablishedPair::new();
        let client = pair.client_session.session.clone();
        pair.client.layer.limit_next_write(cut);
        let signal = Arc::new(Counter::default());
        let waker = Waker::from(signal.clone());
        let mut opened = complete(&[&pair.client], client.open_bidirectional()).unwrap();
        let peer = pair.server.layer.accept_bidirectional().unwrap();
        let mut write = pin!(Pin::new(&mut opened.send).write_all(b"payload".as_slice(), ()));
        assert!(
            write
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let before = signal.count();
        pin!(pair.client_session)
            .writer
            .abort(ErrorCode::H3_REQUEST_CANCELLED)
            .unwrap();
        assert!(signal.count() > before);
        assert!(matches!(poll(write), Poll::Ready(Err(_))));
        let mut seen = peer.receive.read_available();
        assert_eq!(seen.len(), cut);
        assert_eq!(peer.receive.reset_code(), None);
        peer.receive.grant_write(3 - cut);
        pair.client.poll_driver();
        seen.extend(peer.receive.read_available());
        assert_eq!(seen, [0x40, 0x41, 0]);
        assert_eq!(peer.receive.reset_code(), Some(WT_SESSION_GONE));
        assert_eq!(peer.receive.reliable_size(), Some(VarInt::from_u32(3)));
        assert_eq!(peer.send.stopped(), Some(WT_SESSION_GONE));
        assert!(matches!(
            poll(pin!(client.open_unidirectional())),
            Poll::Ready(Err(_))
        ));
    }
}

#[test]
fn opening_in_the_other_order_assigns_a_write_budget_to_the_stream_that_opened_first() {
    let pair = EstablishedPair::new();
    let handle = pair.server_session.session.clone();
    pair.server.layer.limit_bidirectional_streams(0);
    pair.server.layer.limit_next_write(1);
    let mut a = pin!(handle.open_bidirectional());
    let mut b = pin!(handle.open_bidirectional());
    assert!(poll(a.as_mut()).is_pending());
    assert!(poll(b.as_mut()).is_pending());
    assert!(pair.client.layer.accept_bidirectional().is_none());
    pair.server.layer.limit_bidirectional_streams(2);
    let second = complete(&[&pair.server], b).unwrap();
    let first = complete(&[&pair.server], a).unwrap();
    let slow = pair.client.layer.accept_bidirectional().unwrap();
    let quick = pair.client.layer.accept_bidirectional().unwrap();
    assert_eq!(slow.receive.stream_id(), second.receive.id());
    assert_eq!(quick.receive.stream_id(), first.receive.id());
    assert_eq!(slow.receive.read_available(), [0x40]);
    assert_eq!(quick.receive.read_available(), [0x40, 0x41, 0]);
    slow.receive.grant_write(2);
    pair.server.poll_driver();
    assert_eq!(slow.receive.read_available(), [0x41, 0]);
}

#[test]
fn a_wait_for_quic_credit_cannot_create_a_stream_after_termination() {
    let pair = EstablishedPair::new();
    pair.client.layer.limit_bidirectional_streams(1);
    let handle = pair.client_session.session.clone();
    let mut waiting = pin!(handle.open_bidirectional());
    let wake = Arc::new(Counter::default());
    let waker = Waker::from(wake.clone());
    assert!(
        waiting
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert_eq!(wake.count(), 0);
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert!(wake.count() > 0);
    pair.client.layer.limit_bidirectional_streams(2);
    assert!(matches!(poll(waiting.as_mut()), Poll::Ready(Err(_))));
    assert!(pair.server.layer.accept_bidirectional().is_none());
}

#[test]
fn reset_preserves_the_header_and_only_the_requested_payload_after_delayed_admission() {
    let pair = EstablishedPair::new();
    let handle = pair.client_session.session.clone();
    pair.client.layer.limit_next_write(1);
    let Poll::Ready(Ok(mut app)) = poll(pin!(handle.open_unidirectional())) else {
        panic!("stream credit is available");
    };
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    raw.grant_write(16);
    assert_eq!(app.id(), raw.stream_id());
    complete(
        &[&pair.client],
        Pin::new(&mut app).write_all(b"abc".as_slice(), ()),
    )
    .unwrap();
    assert!(
        app.reset_at(StreamErrorCode::new(30), VarInt::from_u32(4))
            .is_err()
    );
    assert_eq!(raw.reset_code(), None);
    app.reset_at(StreamErrorCode::new(30), VarInt::from_u32(2))
        .unwrap();
    let code = ErrorCode::new(VarInt::new(0x52e4_a40f_a8fa).unwrap());
    assert_eq!(raw.reset_code(), Some(code));
    assert_eq!(raw.reliable_size(), Some(VarInt::from_u32(5)));
    assert_eq!(raw.final_size(), Some(VarInt::from_u32(6)));
    assert!(
        app.reset_at(StreamErrorCode::new(29), VarInt::from_u32(1))
            .is_err()
    );
    app.reset_at(StreamErrorCode::new(30), VarInt::from_u32(1))
        .unwrap();
    app.reset_at(StreamErrorCode::new(30), VarInt::from_u32(1))
        .unwrap();
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_eq!(raw.reset_code(), Some(code));
    assert_eq!(raw.reliable_size(), Some(VarInt::from_u32(4)));
    assert_eq!(raw.read_available(), [0x40, 0x54, 0, b'a']);
}

#[test]
fn pending_application_io_wakes_on_session_end_and_cannot_continue() {
    let pair = EstablishedPair::new();
    let handle = pair.client_session.session.clone();
    pair.client.layer.limit_next_write(3);
    let mut app = complete(&[&pair.client], handle.open_bidirectional())
        .ok()
        .unwrap();
    let raw = pair.server.layer.accept_bidirectional().unwrap();
    let read = Arc::new(Counter::default());
    let write = Arc::new(Counter::default());
    let mut buf = Vec::new();
    let mut reading = pin!(Pin::new(&mut app.receive).read_to_end(&mut buf));
    let mut writing = pin!(Pin::new(&mut app.send).write_all(b"cannot add".as_slice(), ()));
    assert!(
        reading
            .as_mut()
            .poll(&mut Context::from_waker(&Waker::from(read.clone())))
            .is_pending()
    );
    assert!(
        writing
            .as_mut()
            .poll(&mut Context::from_waker(&Waker::from(write.clone())))
            .is_pending()
    );
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert!(read.count() > 0 && write.count() > 0);
    assert_eq!(raw.send.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(raw.receive.reset_code(), Some(WT_SESSION_GONE));
    assert_eq!(raw.receive.reliable_size(), Some(VarInt::from_u32(3)));
    assert!(matches!(poll(reading.as_mut()), Poll::Ready(Err(_))));
    assert!(matches!(poll(writing.as_mut()), Poll::Ready(Err(_))));
}
