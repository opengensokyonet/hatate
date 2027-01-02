//! Concurrent CONNECT handshakes, independently driven over one HTTP/3 connection.
mod common;

use bytes::Bytes;
use common::*;
use hatate_connection::{Http, OpenRequestError, quic::StreamDirection::Unidirectional};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    DeclareSessionError, FlowControlError, Session, SessionEnd, SetMaxSessionsError,
    set_max_sessions,
};
use hatate_wire::{error_code::ErrorCode, frame::GoawayId};
use hatate_wire_web_transport::{
    WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE, WtInitialMaxData, WtInitialMaxStreamsBidi,
    WtInitialMaxStreamsUni,
};
use nitori_io::prelude::*;
use sakuya_var_int::VarInt;
use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
};

fn limits() -> Locals {
    let mut locals = Locals::default();
    let one = VarInt::from_u32(1);
    locals.web_transport.initial_max_streams_uni = Some(WtInitialMaxStreamsUni::new(one).unwrap());
    locals.web_transport.initial_max_streams_bidi =
        Some(WtInitialMaxStreamsBidi::new(one).unwrap());
    locals.web_transport.initial_max_data = Some(WtInitialMaxData::new(VarInt::from_u32(4)));
    locals
}

fn pooled() -> (End<Wt>, End<Wt>) {
    let (c, s) = pair(limits(), limits());
    settle(&c, &s);
    for end in [&c, &s] {
        set_max_sessions(&end.handle, NonZeroUsize::new(2).unwrap()).unwrap();
    }
    (c, s)
}

#[test]
fn pooling_requires_bilateral_flow_control_and_complete_settings() {
    let two = NonZeroUsize::new(2).unwrap();
    for (client, server) in [(limits(), Locals::default()), (Locals::default(), limits())] {
        let (c, s) = pair(client, server);
        assert_eq!(
            set_max_sessions(&c.handle, two),
            Err(SetMaxSessionsError::SettingsPending)
        );
        settle(&c, &s);
        for end in [&c, &s] {
            assert_eq!(
                set_max_sessions(&end.handle, two),
                Err(SetMaxSessionsError::FlowControlDisabled)
            );
        }
        let _first = establish(&c, &s, "/one");
        let second = request_streams(&c, &s, connect("/two"));
        assert!(matches!(
            Session::declare(second.server),
            Err(DeclareSessionError::ExcessiveSession)
        ));
    }
}

#[test]
fn both_limits_count_pending_and_established_sessions_and_recover_on_rejection() {
    let (c, s) = pooled();
    let first = establish(&c, &s, "/first");
    let second = request_streams(&c, &s, connect("/second"));
    let client = Session::declare(second.client).unwrap();
    let server = Session::declare(second.server).unwrap();
    for end in [&c, &s] {
        assert_eq!(
            set_max_sessions(&end.handle, NonZeroUsize::MIN),
            Err(SetMaxSessionsError::InUse)
        );
    }
    let third = request_streams(&c, &s, connect("/excess"));
    let Err(DeclareSessionError::AnotherSession { mut request }) = Session::declare(third.client)
    else {
        panic!("the client must return both CONNECT ends");
    };
    assert!(matches!(
        Session::declare(third.server),
        Err(DeclareSessionError::ExcessiveSession)
    ));
    let read = complete(
        &[&c, &s],
        request.receive.part_mut::<Http>().next_frame::<Headers>(),
    );
    assert_eq!(reset_code(read), ErrorCode::H3_REQUEST_REJECTED);

    let _rejected_server = rejected(write_response(&[&c, &s], server, response(404)), 404);
    let _rejected_client = rejected(read_response(&c, &s, client, 404), 404);
    let replacement = establish(&c, &s, "/replacement");
    assert_ne!(
        first.client_session.session.id(),
        replacement.client_session.session.id()
    );
    assert!(
        first
            .server_session
            .session
            .can_open(Unidirectional)
            .unwrap()
    );
    assert!(s.layer.closed().is_none());
}

#[test]
fn interleaved_early_streams_and_datagrams_follow_their_connect() {
    let (c, s) = pooled();
    let a = request_streams(&c, &s, connect("/a"));
    let b = request_streams(&c, &s, connect("/b"));
    let ca = Session::declare(a.client).unwrap();
    let cb = Session::declare(b.client).unwrap();
    let mut ua = complete(&[&c], ca.open_unidirectional()).unwrap();
    let mut ub = complete(&[&c], cb.open_unidirectional()).unwrap();
    complete(&[&c], ua.write_all_unpin(&b"a"[..], ())).unwrap();
    complete(&[&c], ub.write_all_unpin(&b"b"[..], ())).unwrap();
    ua.finish().unwrap();
    ub.finish().unwrap();
    for (session, payload) in [(&ca, b"A"), (&cb, b"B")] {
        send(
            &mut session.datagram_sender().clone(),
            Bytes::from_static(payload),
        )
        .unwrap();
    }
    settle(&c, &s);
    let sb = Session::declare(b.server).unwrap();
    let sa = Session::declare(a.server).unwrap();
    let a_handle = sa.share();
    let b_handle = sb.share();
    let mut wa = pin!(a_handle.accept_unidirectional());
    let mut wb = pin!(b_handle.accept_unidirectional());
    let a_signal = Arc::<Signal>::default();
    let b_signal = Arc::<Signal>::default();
    assert!(a_signal.poll(wa.as_mut()).is_pending());
    assert!(b_signal.poll(wb.as_mut()).is_pending());
    let sb = running(write_response(&[&c, &s], sb, response(200)));
    assert!(b_signal.take());
    assert!(!a_signal.take());
    let mut rb = complete(&[&s], wb).unwrap();
    assert_eq!(rb.id(), ub.id());
    let mut body = Vec::new();
    complete(&[&s], rb.read_to_end_unpin(&mut body)).unwrap();
    assert_eq!(body, b"b");
    assert!(poll(pin!(receive(&mut a_handle.datagram_receiver().clone()))).is_pending());
    let sa = running(write_response(&[&c, &s], sa, response(200)));
    assert!(a_signal.take());
    let mut ra = complete(&[&s], wa).unwrap();
    assert_eq!(ra.id(), ua.id());
    body.clear();
    complete(&[&s], ra.read_to_end_unpin(&mut body)).unwrap();
    assert_eq!(body, b"a");
    let ca = running(read_response(&c, &s, ca, 200));
    let cb = running(read_response(&c, &s, cb, 200));
    for (session, payload) in [(&sa.session, b"A"), (&sb.session, b"B")] {
        let packet = complete(&[&s], receive(&mut session.datagram_receiver().clone())).unwrap();
        assert_eq!(packet, Some(Bytes::from_static(payload)));
        send(
            &mut session.datagram_sender().clone(),
            Bytes::from_static(payload),
        )
        .unwrap();
    }

    let mut ba = complete(&[&s], sa.session.open_bidirectional()).unwrap();
    let mut bb = complete(&[&s], sb.session.open_bidirectional()).unwrap();
    for (stream, data) in [(&mut ba, b"1"), (&mut bb, b"2")] {
        complete(&[&s], stream.send.write_all_unpin(&data[..], ())).unwrap();
        stream.send.finish().unwrap();
    }
    for (session, stream, data, packet) in [
        (&cb.session, &mut bb, b"2", b"B"),
        (&ca.session, &mut ba, b"1", b"A"),
    ] {
        let mut incoming = complete(&[&c, &s], session.accept_bidirectional()).unwrap();
        assert_eq!(incoming.receive.id(), stream.send.id());
        body.clear();
        complete(&[&c, &s], incoming.receive.read_to_end_unpin(&mut body)).unwrap();
        assert_eq!(&body[..], data);
        complete(&[&c], incoming.send.write_all_unpin(&data[..], ())).unwrap();
        incoming.send.finish().unwrap();
        body.clear();
        complete(&[&c, &s], stream.receive.read_to_end_unpin(&mut body)).unwrap();
        assert_eq!(&body[..], data);
        let reply = complete(&[&c, &s], receive(&mut session.datagram_receiver().clone())).unwrap();
        assert_eq!(reply, Some(Bytes::from_static(packet)));
    }
}

#[test]
fn only_the_matching_driver_returns_stream_and_byte_credit() {
    let (c, s) = pooled();
    let mut a = establish(&c, &s, "/a");
    let mut b = establish(&c, &s, "/b");
    let first = &a.client_session.session;
    let second = &b.client_session.session;
    let mut tx = complete(&[&c], first.open_unidirectional()).unwrap();
    assert!(!first.can_open(Unidirectional).unwrap());
    assert!(second.can_open(Unidirectional).unwrap());
    let mut rx = complete(&[&c, &s], a.server_session.session.accept_unidirectional()).unwrap();
    {
        let mut write = pin!(tx.write_all_unpin(&b"12345"[..], ()));
        assert!(poll(write.as_mut()).is_pending());
        let mut other = complete(&[&c], second.open_unidirectional()).unwrap();
        complete(&[&c], other.write_all_unpin(&b"abcd"[..], ())).unwrap();
        let chunk = complete(&[&s], rx.read_chunk_unpin(NonZeroUsize::new(4).unwrap()))
            .unwrap()
            .unwrap();
        assert_eq!(chunk.chunk.as_ref(), b"1234");
        assert!(poll(Pin::new(&mut b.server_session.driver)).is_pending());
        assert!(poll(Pin::new(&mut b.client_session.driver)).is_pending());
        assert!(poll(write.as_mut()).is_pending());
        assert!(poll(Pin::new(&mut a.server_session.driver)).is_pending());
        assert!(poll(Pin::new(&mut a.client_session.driver)).is_pending());
        assert!(matches!(poll(write.as_mut()), Poll::Ready(Ok(_))));
        assert!(!second.can_open(Unidirectional).unwrap());
    }
    tx.finish().unwrap();
    complete(&[&c, &s], rx.read_to_end_unpin(&mut Vec::new())).unwrap();
    settle(&c, &s);
    assert!(poll(Pin::new(&mut a.server_session.driver)).is_pending());
    assert!(poll(Pin::new(&mut a.client_session.driver)).is_pending());
    assert!(first.can_open(Unidirectional).unwrap());
    assert!(!second.can_open(Unidirectional).unwrap());
}

#[test]
fn pending_sessions_share_the_early_budget_and_rejection_releases_only_its_part() {
    let mut server = limits();
    server.web_transport.initial_max_streams_uni =
        Some(WtInitialMaxStreamsUni::new(VarInt::from_u32(4)).unwrap());
    let (c, s) = pair(limits(), server);
    settle(&c, &s);
    set_max_sessions(&s.handle, NonZeroUsize::new(2).unwrap()).unwrap();
    let a = request_streams(&c, &s, connect("/reject"));
    let b = request_streams(&c, &s, connect("/keep"));
    let sa = Session::declare(a.server).unwrap();
    let sb = Session::declare(b.server).unwrap();
    let early = |id: u8| {
        let tx = c.layer.open_unidirectional();
        tx.write(&[0x40, 0x54, id]);
        settle(&c, &s);
        tx
    };
    let keep = [early(4), early(4)];
    let reject = [early(0), early(0)];
    let excess = early(4);
    assert_eq!(excess.stopped(), Some(WT_BUFFERED_STREAM_REJECTED));
    let _refusal = rejected(write_response(&[&c, &s], sa, response(404)), 404);
    for tx in reject {
        assert_eq!(tx.stopped(), Some(WT_SESSION_GONE));
    }
    let last = early(4);
    assert_eq!(last.stopped(), None);
    let sb = running(write_response(&[&c, &s], sb, response(200)));
    for tx in keep.into_iter().chain([last]) {
        use hatate_connection::quic::StreamIdentity;
        assert_eq!(tx.stopped(), None);
        let rx = complete(&[&s], sb.session.accept_unidirectional()).unwrap();
        assert_eq!(rx.id(), tx.stream_id());
    }
}

#[test]
fn two_flow_violations_discard_both_early_datagram_queues() {
    let (c, s) = pooled();
    let a = request_streams(&c, &s, connect("/a"));
    let b = request_streams(&c, &s, connect("/b"));
    let ca = Session::declare(a.client).unwrap();
    let cb = Session::declare(b.client).unwrap();
    let sa = Session::declare(a.server).unwrap();
    let sb = Session::declare(b.server).unwrap();
    for session in [&ca, &cb] {
        send(
            &mut session.datagram_sender().clone(),
            Bytes::from_static(b"early"),
        )
        .unwrap();
    }
    settle(&c, &s);
    let mut ra = sa.datagram_receiver().clone();
    let mut rb = sb.datagram_receiver().clone();
    let mut wait_a = pin!(receive(&mut ra));
    let mut wait_b = pin!(receive(&mut rb));
    let wake_a = Arc::<Signal>::default();
    let wake_b = Arc::<Signal>::default();
    assert!(wake_a.poll(wait_a.as_mut()).is_pending());
    assert!(wake_b.poll(wait_b.as_mut()).is_pending());
    // Register both watches before exceeding both byte windows in one turn.
    let first = c.layer.open_unidirectional();
    let second = c.layer.open_unidirectional();
    first.write(&[0x40, 0x54, 0]);
    second.write(&[0x40, 0x54, 4]);
    settle(&c, &s);
    first.write(b"12345");
    second.write(b"abcde");
    settle(&c, &s);
    assert!(wake_a.take());
    assert!(wake_b.take());
    assert!(matches!(poll(wait_a), Poll::Ready(Ok(None))));
    assert!(matches!(poll(wait_b), Poll::Ready(Ok(None))));
    for session in [sa, sb] {
        use hatate_connection_web_transport::{ResponseError, WriteResponseError};
        assert!(matches!(
            poll(pin!(session.write_response(response(200)))),
            Poll::Ready(Err(ResponseError::Terminated {
                source: WriteResponseError::Inactive { source }
            })) if source.end == SessionEnd::FlowControl { source: FlowControlError::DataLimitExceeded }
        ));
    }
    assert!(s.layer.closed().is_none());
}

#[test]
fn goaway_blocks_new_requests_but_existing_sessions_can_drain_independently() {
    let (c, s) = pooled();
    let mut a = establish(&c, &s, "/a");
    let b = establish(&c, &s, "/b");
    let cutoff = GoawayId::new(VarInt::from_u32(8));
    s.handle.send_goaway(cutoff).unwrap();
    settle(&c, &s);
    assert_eq!(c.handle.peer_goaway(), Some(cutoff));
    assert!(
        matches!(poll(pin!(c.handle.open_request())), Poll::Ready(Err(OpenRequestError::Goaway { goaway })) if goaway == cutoff)
    );
    let mut first = pin!(a.server_session.session.accept_unidirectional());
    let mut second = pin!(b.server_session.session.accept_unidirectional());
    let wa = Arc::<Signal>::default();
    let wb = Arc::<Signal>::default();
    assert!(wa.poll(first.as_mut()).is_pending());
    assert!(wb.poll(second.as_mut()).is_pending());
    a.server_session.writer.finish().unwrap();
    assert!(wa.take());
    assert!(!wb.take());
    assert!(matches!(poll(first), Poll::Ready(Err(_))));
    let tx = complete(&[&c], b.client_session.session.open_unidirectional()).unwrap();
    settle(&c, &s);
    assert!(wb.take());
    assert_eq!(complete(&[&s], second).unwrap().id(), tx.id());
    send(
        &mut b.server_session.session.datagram_sender().clone(),
        Bytes::from_static(b"live"),
    )
    .unwrap();
    assert_eq!(
        complete(
            &[&c, &s],
            receive(&mut b.client_session.session.datagram_receiver().clone())
        )
        .unwrap(),
        Some(Bytes::from_static(b"live"))
    );
}

#[test]
fn connection_end_discards_all_handshake_queues_and_preserves_established_data() {
    let (c, s) = pooled();
    let three = NonZeroUsize::new(3).unwrap();
    set_max_sessions(&s.handle, three).unwrap();
    set_max_sessions(&c.handle, three).unwrap();
    let first = establish(&c, &s, "/established");
    let a = request_streams(&c, &s, connect("/a"));
    let b = request_streams(&c, &s, connect("/b"));
    let ca = Session::declare(a.client).unwrap();
    let cb = Session::declare(b.client).unwrap();
    let sa = Session::declare(a.server).unwrap();
    let sb = Session::declare(b.server).unwrap();
    for session in [ca.share(), cb.share(), first.client_session.session.clone()] {
        send(
            &mut session.datagram_sender().clone(),
            Bytes::from_static(b"queued"),
        )
        .unwrap();
    }
    settle(&c, &s);
    s.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&c, &s);
    assert!(matches!(
        set_max_sessions(&s.handle, three),
        Err(SetMaxSessionsError::ConnectionEnded { .. })
    ));
    for session in [sa, sb] {
        assert_eq!(
            complete(&[&s], receive(&mut session.datagram_receiver().clone())).unwrap(),
            None
        );
    }
    let mut rx = first.server_session.session.datagram_receiver().clone();
    assert_eq!(
        complete(&[&s], receive(&mut rx)).unwrap(),
        Some(Bytes::from_static(b"queued"))
    );
    assert_eq!(complete(&[&s], receive(&mut rx)).unwrap(), None);
}

#[test]
fn server_goaway_retires_unclaimed_ids_even_without_connect() {
    let (c, s) = pooled();
    let _live = establish(&c, &s, "/live");
    let early = |id| {
        let stream = c.layer.open_unidirectional();
        stream.write(&[0x40, 0x54, id]);
        settle(&c, &s);
        stream
    };
    let lower = early(4);
    let higher = early(8);
    assert_eq!(higher.stopped(), None);
    s.handle
        .send_goaway(GoawayId::new(VarInt::from_u32(8)))
        .unwrap();
    assert_eq!(higher.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(lower.stopped(), None);
    assert_eq!(early(12).stopped(), Some(WT_SESSION_GONE));
    s.handle
        .send_goaway(GoawayId::new(VarInt::from_u32(4)))
        .unwrap();
    assert_eq!(lower.stopped(), Some(WT_SESSION_GONE));
}

#[test]
fn retired_prefix_finishes_without_resetting_another_session() {
    let (c, s) = pooled();
    let mut a = establish(&c, &s, "/a");
    let b = establish(&c, &s, "/b");
    c.layer.limit_next_write(1);
    let _tx = complete(&[&c], a.client_session.session.open_unidirectional()).unwrap();
    let peer = s.layer.accept_unidirectional().unwrap();
    assert_eq!(peer.read_available(), [0x40]);
    c.poll_driver();
    a.client_session
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_eq!(peer.reset_code(), None);
    peer.grant_write(2);
    c.poll_driver();
    assert_eq!(peer.read_available(), [0x54, 0]);
    assert_eq!(peer.reset_code(), Some(WT_SESSION_GONE));
    assert_eq!(peer.reliable_size(), Some(VarInt::from_u32(3)));
    let tx = complete(&[&c], b.client_session.session.open_unidirectional()).unwrap();
    let rx = complete(&[&c, &s], b.server_session.session.accept_unidirectional()).unwrap();
    assert_eq!(rx.id(), tx.id());
}

#[test]
fn different_nonzero_settings_on_each_side_suffice() {
    let mut client = Locals::default();
    client.web_transport.initial_max_streams_uni =
        Some(WtInitialMaxStreamsUni::new(VarInt::from_u32(1)).unwrap());
    let mut server = Locals::default();
    server.web_transport.initial_max_data = Some(WtInitialMaxData::new(VarInt::from_u32(1)));
    let (c, s) = pair(client, server);
    settle(&c, &s);
    for end in [&c, &s] {
        set_max_sessions(&end.handle, NonZeroUsize::new(2).unwrap()).unwrap();
    }
    let first = establish(&c, &s, "/one");
    let second = establish(&c, &s, "/two");
    for pair in [&first, &second] {
        assert!(
            !pair
                .client_session
                .session
                .can_open(Unidirectional)
                .unwrap()
        );
        assert!(
            pair.server_session
                .session
                .can_open(Unidirectional)
                .unwrap()
        );
    }
}

#[test]
fn a_stream_violation_aborts_only_the_named_connect() {
    let (c, s) = pooled();
    let mut a = establish(&c, &s, "/a");
    let b = establish(&c, &s, "/b");
    let first = c.layer.open_unidirectional();
    let excess = c.layer.open_unidirectional();
    first.write(&[0x40, 0x54, 0]);
    excess.write(&[0x40, 0x54, 0]);
    settle(&c, &s);
    assert_eq!(
        poll(Pin::new(&mut a.server_session.driver)),
        Poll::Ready(SessionEnd::FlowControl {
            source: FlowControlError::StreamLimitExceeded,
        })
    );
    assert_eq!(first.stopped(), Some(WT_SESSION_GONE));
    assert!(a.server_session.session.can_open(Unidirectional).is_err());
    let tx = complete(&[&c], b.client_session.session.open_unidirectional()).unwrap();
    let rx = complete(&[&s, &c], b.server_session.session.accept_unidirectional()).unwrap();
    assert_eq!(rx.id(), tx.id());
    assert!(s.layer.closed().is_none());
}
