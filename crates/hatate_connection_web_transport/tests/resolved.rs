//! Once the peer's bidirectional stream is known to be unusable as a request,
//! unrelated arrivals must not be squeezed out by its pending traffic.
mod common;
use bytes::Bytes;
use common::{
    End, EstablishedPair, Locals, Wt, complete, establish, pair, poll, receive, settle, var_int,
    wire_connect,
};
use common::{default_pair, response, write_response};
use hatate_connection::{
    RequestStreamFrame,
    quic::{DatagramLayer, ResetStream, StreamIdentity},
    test_support::MemorySendStream,
};
use hatate_connection_datagram::QueueBounds;
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::Session;
use hatate_wire::frame::GoawayId;
use hatate_wire_web_transport::{WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE};
use sakuya_var_int::VarInt;
use std::{pin::pin, task::Poll};

fn early(peer: &End<Wt>, id: u64) -> MemorySendStream {
    let w = peer.layer.open_unidirectional();
    w.write(&[0x40, 0x54]);
    w.write(&var_int(id));
    w.write(b"abc");
    w
}
#[derive(Debug)]
enum Target {
    Data,
    Unknown,
    Empty,
    Interrupted,
    TurnedAway,
    ResetBeforeBytes,
}
fn verify_released(reason: Target) {
    let pair = EstablishedPair::new();
    let (c, s) = (&pair.client, &pair.server);
    let mut target = c.layer.open_bidirectional();
    let id = target.send.stream_id().get().get();
    assert_eq!(id, 4);
    let blocked = early(c, id);
    let blocked_bi = c.layer.open_bidirectional();
    blocked_bi.send.write(&[0x40, 0x41, 4]);
    let others = [early(c, 12), early(c, 16)];
    let observe = early(c, 0);
    let observed = complete(
        &[c, s],
        pair.server_session.session.clone().accept_unidirectional(),
    )
    .unwrap();
    assert_eq!(observed.id(), observe.stream_id());
    let beyond = early(c, 20);
    settle(c, s);
    assert_eq!(beyond.stopped(), Some(WT_BUFFERED_STREAM_REJECTED));
    assert_eq!(blocked.stopped(), None);
    assert_eq!(blocked_bi.send.stopped(), None);
    match reason {
        Target::Data => target.send.write(&[0x40, 0x41, 0]),
        Target::Unknown => {
            target.send.write(&[0x10, 0x00]);
            settle(c, s);
            assert_eq!(blocked.stopped(), None);
            assert_eq!(blocked_bi.send.stopped(), None);
            target.send.end();
        }
        Target::Empty => target.send.end(),
        Target::ResetBeforeBytes => target
            .send
            .reset(hatate_wire::error_code::ErrorCode::H3_REQUEST_CANCELLED),
        Target::Interrupted => {
            target.send.write(&[0x40, 0x41, 0x40]);
            target.send.end();
        }
        Target::TurnedAway => {
            s.handle
                .send_goaway(GoawayId::new(VarInt::from_u32(4)))
                .unwrap();
            target.send.write(&wire_connect());
        }
    }
    settle(c, s);
    assert_eq!(s.layer.closed(), None);
    assert_eq!(blocked.stopped(), Some(WT_SESSION_GONE), "{reason:?}");
    assert_eq!(blocked_bi.send.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(blocked_bi.receive.reset_code(), Some(WT_SESSION_GONE));
    let late = early(c, 4);
    let other = early(c, 24);
    settle(c, s);
    assert_eq!(late.stopped(), Some(WT_SESSION_GONE));
    // GOAWAY(4) also rules out the buffered IDs 12 and 16 and the later ID 24.
    // The other cases retire only ID 4.
    let expected = if matches!(reason, Target::TurnedAway) {
        assert_eq!(
            target.receive.reset_code(),
            Some(hatate_wire::error_code::ErrorCode::H3_REQUEST_REJECTED)
        );
        assert_eq!(observe.stopped(), None);
        Some(WT_SESSION_GONE)
    } else {
        None
    };
    assert_eq!(other.stopped(), expected);
    for u in others {
        assert_eq!(u.stopped(), expected);
    }
    if matches!(reason, Target::Data) {
        let _accepted = complete(
            &[c, s],
            pair.server_session.session.clone().accept_bidirectional(),
        )
        .unwrap();
        assert_eq!(target.send.stopped(), None);
    }
}

#[test]
fn data_instead_of_connect() {
    verify_released(Target::Data)
}
#[test]
fn unknown_instead_of_connect() {
    verify_released(Target::Unknown)
}
#[test]
fn truncated_extension_header() {
    verify_released(Target::Interrupted)
}
#[test]
fn empty_request() {
    verify_released(Target::Empty)
}
#[test]
fn a_reset_before_any_bytes_releases_early_streams() {
    verify_released(Target::ResetBeforeBytes)
}
#[test]
fn turned_away_at_dispatch() {
    verify_released(Target::TurnedAway)
}

fn check_datagrams(stale: bool, late: bool, bytes: usize) {
    check_target(stale, late, bytes, false);
}
fn check_target(stale: bool, late: bool, bytes: usize, reset: bool) {
    let mut local = Locals::default();
    local.datagram.unclaimed = QueueBounds {
        bytes: 2 * hatate_connection_datagram::DATAGRAM_OVERHEAD + bytes,
    };
    let (c, s) = pair(Locals::default(), local);
    let sessions = establish(&c, &s, "/barrier");
    let server = &sessions.server_session;
    let barrier = server.session.datagram_receiver();
    let mut target = c.layer.open_bidirectional();
    let other = c.layer.open_bidirectional();
    assert_eq!(target.send.stream_id().get().get(), 4);
    assert_eq!(other.send.stream_id().get().get(), 8);
    let queue = |data: &'static [u8]| c.layer.send_datagram(Bytes::from_static(data)).unwrap();
    let observed = || {
        queue(b"\x00sent");
        assert_eq!(
            complete(&[&c, &s], receive(&mut barrier.clone())).unwrap(),
            Some(Bytes::from_static(b"sent"))
        );
    };
    queue(b"\x02keep");
    if stale {
        queue(b"\x01drop");
    }
    observed();
    if reset {
        let code = hatate_wire::error_code::ErrorCode::H3_REQUEST_CANCELLED;
        target.send.reset(code);
        settle(&c, &s);
        assert_eq!(target.receive.reset_code(), Some(code));
    } else {
        target.send.write(&[0x40, 0x41, 0]);
        let _stream = complete(&[&c, &s], server.session.clone().accept_bidirectional()).unwrap();
    }
    if late {
        queue(b"\x01gone");
    }
    queue(b"\x03next");
    observed();
    other.send.write(&wire_connect());
    let mut request = complete(&[&c, &s], s.handle.accept_request()).unwrap();
    assert_eq!(request.receive.id(), other.send.stream_id());
    assert!(matches!(
        complete(
            &[&c, &s],
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    let mut receiver = request
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    assert_eq!(
        poll(pin!(receive(&mut receiver))),
        std::task::Poll::Ready(Ok(Some(Bytes::from_static(b"keep"))))
    );
}
#[test]
fn reset_only_streams_free_their_datagrams_and_reject_later_ones() {
    for bound in [8, 32] {
        check_target(true, false, bound, true);
        check_target(false, true, bound, true);
    }
}
#[test]
fn previously_buffered_datagrams_lose_their_slot() {
    check_datagrams(true, false, 32);
}
#[test]
fn previously_buffered_datagrams_release_bytes() {
    check_datagrams(true, false, 8);
}
#[test]
fn a_late_datagram_for_a_non_request_never_evicts_a_valid_one() {
    check_datagrams(false, true, 32);
}
#[test]
fn only_potential_request_datagrams_fit() {
    check_datagrams(false, false, 8);
}

#[test]
fn a_cutoff_wt_id_never_cancels_an_http_field_section() {
    use hatate_connection::test_support::memory_layers;
    use hatate_wire::{Role, error_code::ErrorCode};
    for reset in [false, true] {
        let (client, server) = memory_layers();
        let s = End::<Wt>::new(server, Role::Server, Locals::default().list());
        s.poll_driver();
        let _ctrl = client.accept_unidirectional().unwrap();
        let _enc = client.accept_unidirectional().unwrap();
        let decoder = client.accept_unidirectional().unwrap();
        assert_eq!(decoder.read_available(), [3]);
        let mut ext = client.open_bidirectional();
        let mut http = client.open_bidirectional();
        ext.send.write(&[0x40, 0x41, 0x40]);
        http.send.write(&[1]);
        // Wait until both streams have been classified, then abort their headers.
        s.poll_driver();
        if reset {
            ext.send.reset(ErrorCode::H3_INTERNAL_ERROR);
        } else {
            ext.send.end();
        }
        s.poll_driver();
        http.send.reset(ErrorCode::H3_INTERNAL_ERROR);
        for _ in 0..4 {
            s.poll_driver();
        }
        assert_eq!(client.closed(), None);
        assert_eq!(
            http.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_CANCELLED)
        );
        assert_eq!(
            decoder.read_available(),
            [0x44],
            "stream 4 is HTTP, stream 0 is WT"
        );
        assert_eq!(
            ext.receive.reset_code(),
            Some(ErrorCode::H3_STREAM_CREATION_ERROR)
        );
        assert_eq!(ext.receive.reliable_size(), Some(VarInt::ZERO));
    }
}
#[test]
fn lower_stream_datagram_waits_while_its_request_is_still_being_classified() {
    use common::wire_connect;
    use hatate_connection::quic::{DatagramLayer, StreamIdentity};

    let (c, s) = default_pair();
    settle(&c, &s);
    let lower = c.layer.open_bidirectional();
    let head = wire_connect();
    assert_eq!(head[0], 1);
    // Split the legal two-byte encoding of HEADERS. Its first byte alone
    // cannot distinguish it from a WebTransport stream signal.
    lower.send.write(&[0x40]);
    let mut accepting = pin!(s.handle.accept_request());
    s.poll_driver();
    assert!(poll(accepting.as_mut()).is_pending());

    let higher = c.layer.open_bidirectional();
    higher.send.write(&head);
    let mut first = complete(&[&c, &s], accepting).unwrap();
    assert_eq!(first.receive.id(), higher.send.stream_id());
    assert!(matches!(
        complete(
            &[&c, &s],
            first
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    let mut barrier = first
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut second = pin!(s.handle.accept_request());
    assert!(poll(second.as_mut()).is_pending());

    // The memory layer receives in FIFO order. Seeing the second datagram
    // proves the server processed the first before the lower stream resumed.
    c.layer
        .send_datagram(Bytes::from_static(b"\x00lower"))
        .unwrap();
    c.layer
        .send_datagram(Bytes::from_static(b"\x01higher"))
        .unwrap();
    assert_eq!(
        complete(&[&c, &s], receive(&mut barrier)).unwrap(),
        Some(Bytes::from_static(b"higher"))
    );
    assert!(poll(second.as_mut()).is_pending());

    lower.send.write(&head);
    let mut request = complete(&[&c, &s], second).unwrap();
    assert_eq!(request.receive.id(), lower.send.stream_id());
    assert!(matches!(
        complete(
            &[&c, &s],
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    let session = Session::declare(request).unwrap();
    assert_eq!(
        poll(pin!(receive(&mut session.datagram_receiver().clone()))),
        Poll::Pending
    );
    let session = crate::common::running(write_response(&[&c, &s], session, response(200)));
    assert_eq!(
        poll(pin!(receive(
            &mut session.session.datagram_receiver().clone()
        ))),
        Poll::Ready(Ok(Some(Bytes::from_static(b"lower"))))
    );
    assert_eq!(
        poll(pin!(receive(
            &mut session.session.datagram_receiver().clone()
        ))),
        Poll::Pending
    );
}
