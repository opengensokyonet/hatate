//! Compare admission at a single connection-wide limit.
mod common;
use common::{
    End, Locals, Wt, complete, connect, poll, receive, request_streams, response, settle, var_int,
    write_response,
};
use hatate_connection::{
    quic::StreamIdentity,
    test_support::{MemoryBidirectionalStream, MemorySendStream, memory_layers},
};
use hatate_connection_web_transport::{Config, Session};
use hatate_wire::Role;
use hatate_wire_web_transport::{WT_BUFFERED_STREAM_REJECTED as FULL, WT_SESSION_GONE};
use nitori_driver::nitori_hetero::list::list;
use sakuya_var_int::VarInt;
use std::pin::pin;

fn pair(limit: usize) -> (End<Wt>, End<Wt>) {
    let (client, server) = memory_layers();
    (
        End::new(client, Role::Client, Locals::default().list()),
        End::new(
            server,
            Role::Server,
            hatate_connection::protocol::PartLocals(list![
                (),
                hatate_connection_extended_connect::Settings::enabled(),
                hatate_connection_datagram::Config::enabled(),
                Config {
                    early: hatate_connection_web_transport::EarlyStreams {
                        limit,
                        prefer_declared: true
                    },
                    ..Config::enabled()
                }
            ]),
        ),
    )
}
fn uni(c: &End<Wt>, id: u64) -> MemorySendStream {
    let u = c.layer.open_unidirectional();
    u.write(&[0x40, 0x54]);
    u.write(&var_int(id));
    u
}
fn bi(c: &End<Wt>, id: u64) -> MemoryBidirectionalStream {
    let b = c.layer.open_bidirectional();
    b.send.write(&[0x40, 0x41]);
    b.send.write(&var_int(id));
    b
}
fn full(b: &MemoryBidirectionalStream) {
    assert_eq!(b.send.stopped(), Some(FULL));
    assert_eq!(b.receive.reset_code(), Some(FULL));
    assert_eq!(b.receive.reliable_size(), Some(VarInt::ZERO));
}
#[test]
fn a_zero_budget_applies_only_before_the_session_is_established() {
    let (c, s) = pair(0);
    let request = request_streams(&c, &s, connect("/none"));
    let early = uni(&c, 0);
    settle(&c, &s);
    assert_eq!(early.stopped(), Some(FULL));
    let server = Session::declare(request.server).unwrap();
    let later = bi(&c, 0);
    settle(&c, &s);
    full(&later);
    let server = crate::common::running(write_response(&[&c, &s], server, response(200)));
    let current = bi(&c, 0);
    let stream = complete(&[&c, &s], server.session.clone().accept_bidirectional()).unwrap();
    assert_eq!(stream.receive.id(), current.send.stream_id());
    assert_eq!(current.receive.reset_code(), None);
}

#[test]
fn a_declared_session_can_replace_the_oldest_unclaimed_stream_without_reordering_others() {
    let (c, s) = pair(3);
    let request = request_streams(&c, &s, connect("/known"));
    let u = uni(&c, 0);
    settle(&c, &s);
    let oldest_other = bi(&c, 40);
    settle(&c, &s);
    let later_other = uni(&c, 44);
    settle(&c, &s);
    let server = Session::declare(request.server).unwrap();
    let streams = server.share();
    let b = bi(&c, 0);
    settle(&c, &s);
    full(&oldest_other);
    assert_eq!(later_other.stopped(), None);
    assert_eq!(u.stopped(), None);
    assert_eq!(b.send.stopped(), None);
    let later = uni(&c, 0);
    settle(&c, &s);
    assert_eq!(later_other.stopped(), Some(FULL));
    let too_late = bi(&c, 0);
    settle(&c, &s);
    full(&too_late);
    assert!(poll(pin!(streams.accept_unidirectional())).is_pending());
    let _server = crate::common::running(write_response(&[&c, &s], server, response(200)));
    for expected in [&u, &later] {
        let read = complete(&[&c, &s], streams.accept_unidirectional()).unwrap();
        assert_eq!(read.id(), expected.stream_id());
    }
    let duplex = complete(&[&c, &s], streams.accept_bidirectional()).unwrap();
    assert_eq!(duplex.receive.id(), b.send.stream_id());
    assert!(poll(pin!(streams.accept_bidirectional())).is_pending());
    assert_eq!(s.layer.closed(), None);
}

#[test]
fn an_unclaimed_arrival_cannot_displace_one_that_is_already_associated() {
    let (c, s) = pair(1);
    let request = request_streams(&c, &s, connect("/known"));
    let first = uni(&c, 0);
    settle(&c, &s);
    let server = Session::declare(request.server).unwrap();
    let other = bi(&c, 40);
    settle(&c, &s);
    full(&other);
    assert_eq!(first.stopped(), None);
    let server = crate::common::running(write_response(&[&c, &s], server, response(200)));
    let read = complete(&[&c, &s], server.session.clone().accept_unidirectional()).unwrap();
    assert_eq!(read.id(), first.stream_id());
    let queued = bi(&c, 44);
    settle(&c, &s);
    assert_eq!(queued.send.stopped(), None);
    let extra = uni(&c, 48);
    settle(&c, &s);
    assert_eq!(extra.stopped(), Some(FULL));
    pin!(server)
        .as_mut()
        .writer
        .abort(hatate_wire::error_code::ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_eq!(first.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(queued.send.stopped(), None);
}

#[test]
fn pending_ids_share_one_limit_even_when_the_claimed_id_has_not_been_selected() {
    let (c, s) = pair(2);
    let request = request_streams(&c, &s, connect("/eventual"));
    let oldest = uni(&c, 48);
    let second = uni(&c, 44);
    settle(&c, &s);
    let newer = bi(&c, 0);
    settle(&c, &s);
    full(&newer);
    assert_eq!(oldest.stopped(), None);
    assert_eq!(second.stopped(), None);
    let server = Session::declare(request.server).unwrap();
    let server = crate::common::running(write_response(&[&c, &s], server, response(200)));
    assert!(poll(pin!(server.session.clone().accept_bidirectional())).is_pending());
    let retry = bi(&c, 0);
    let stream = complete(&[&c, &s], server.session.clone().accept_bidirectional()).unwrap();
    assert_eq!(stream.receive.id(), retry.send.stream_id());
}

#[test]
fn a_client_buffers_early_streams_before_the_application_declares() {
    let (c, s) = pair(3);
    let request = request_streams(&c, &s, connect("/client"));
    let server = Session::declare(request.server).unwrap();
    let remote = server.share();
    let u = complete(&[&s], remote.open_unidirectional()).unwrap();
    let b = complete(&[&s], remote.open_bidirectional()).unwrap();
    settle(&c, &s);
    let client = Session::declare(request.client).unwrap();
    let streams = client.share();
    let mut read = pin!(streams.accept_unidirectional());
    let mut duplex = pin!(streams.accept_bidirectional());
    assert!(poll(read.as_mut()).is_pending());
    assert!(poll(duplex.as_mut()).is_pending());
    let _server = crate::common::running(write_response(&[&c, &s], server, response(200)));
    assert!(poll(read.as_mut()).is_pending());
    assert!(poll(duplex.as_mut()).is_pending());
    let _client = crate::common::running(common::read_response(&c, &s, client, 200));
    assert_eq!(complete(&[&c, &s], read).unwrap().id(), u.id());
    assert_eq!(
        complete(&[&c, &s], duplex).unwrap().receive.id(),
        b.send.id()
    );
}

#[test]
fn rejecting_one_session_keeps_unclaimed_streams_for_the_next() {
    let (c, s) = pair(2);
    let first = request_streams(&c, &s, connect("/no"));
    let b = uni(&c, 4);
    let a = uni(&c, 0);
    settle(&c, &s);
    let no = Session::declare(first.server).unwrap();
    let first_handles = no.share();
    let mut old = pin!(first_handles.accept_unidirectional());
    assert!(poll(old.as_mut()).is_pending());
    let _no = crate::common::rejected(write_response(&[&c, &s], no, response(404)), 404);
    assert_eq!(a.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(b.stopped(), None);
    let next = request_streams(&c, &s, connect("/yes"));
    assert_eq!(next.server.receive.id().get().get(), 4);
    let yes = Session::declare(next.server).unwrap();
    let extra = bi(&c, 4);
    settle(&c, &s);
    let yes = crate::common::running(write_response(&[&c, &s], yes, response(200)));
    assert!(matches!(poll(old), std::task::Poll::Ready(Err(_))));
    let next_handles = yes.session.clone();
    assert_eq!(
        complete(&[&c, &s], next_handles.accept_unidirectional())
            .unwrap()
            .id(),
        b.stream_id()
    );
    assert_eq!(
        complete(&[&c, &s], next_handles.accept_bidirectional())
            .unwrap()
            .receive
            .id(),
        extra.send.stream_id()
    );
}

#[test]
fn establishment_returns_the_entire_early_budget_before_the_first_accept() {
    let (c, s) = pair(1);
    let selected = request_streams(&c, &s, connect("/early"));
    let held = uni(&c, 0);
    settle(&c, &s);
    let server = Session::declare(selected.server).unwrap();
    let server = crate::common::running(write_response(&[&c, &s], server, response(200)));
    let unknown = uni(&c, 8);
    settle(&c, &s);
    let excess = uni(&c, 12);
    settle(&c, &s);
    assert_eq!(unknown.stopped(), None);
    assert_eq!(excess.stopped(), Some(FULL));
    assert_eq!(held.stopped(), None);
    let h = server.session.clone();
    assert_eq!(
        complete(&[&c, &s], h.accept_unidirectional()).unwrap().id(),
        held.stream_id()
    );
}

#[test]
fn selecting_which_stream_to_refuse_never_selects_which_datagram_to_drop() {
    use bytes::Bytes;
    use hatate_connection::quic::DatagramLayer as _;
    use hatate_connection_datagram::{Config as DatagramConfig, QueueBounds};
    use hatate_connection_web_transport::EarlyStreams;
    use std::task::Poll;

    for prefer_declared in [false, true] {
        let one = QueueBounds {
            bytes: hatate_connection_datagram::DATAGRAM_OVERHEAD + 1,
        };
        let (c, s) = memory_layers();
        let c = End::<Wt>::new(c, Role::Client, Locals::default().list());
        let s = End::<Wt>::new(
            s,
            Role::Server,
            hatate_connection::protocol::PartLocals(list![
                (),
                hatate_connection_extended_connect::Settings::enabled(),
                DatagramConfig {
                    stream_queue: one,
                    unclaimed: one,
                    ..DatagramConfig::enabled()
                },
                Config {
                    early: EarlyStreams {
                        limit: 1,
                        prefer_declared
                    },
                    ..Config::enabled()
                }
            ]),
        );
        let first = request_streams(&c, &s, connect("/one"));
        let mut second = request_streams(&c, &s, connect("/two"));
        assert_eq!(first.server.receive.id().get(), VarInt::ZERO);
        assert_eq!(second.server.receive.id().get(), VarInt::from_u32(4));

        // While nobody has declared, protect the newest unclaimed datagram.
        let older = uni(&c, 4);
        let send = |bytes: &'static [u8]| c.layer.send_datagram(Bytes::from_static(bytes)).unwrap();
        send(b"\0a");
        send(b"\0b");
        s.poll_driver();
        let session = Session::declare(first.server).unwrap();
        let mut receiver = session.datagram_receiver().clone();
        let mut early = receiver.clone();
        let mut waiting = pin!(receive(&mut early));
        assert!(poll(waiting.as_mut()).is_pending());

        // Now a declared request already has its own full datagram queue.
        // The other request still has use of the entire shared queue.
        let newer = bi(&c, 0);
        send(b"\x01d");
        send(b"\0c");
        s.poll_driver();
        if prefer_declared {
            assert_eq!(older.stopped(), Some(FULL));
            assert_eq!(newer.send.stopped(), None);
        } else {
            full(&newer);
            assert_eq!(older.stopped(), None);
        }
        let mut other = second
            .server
            .receive
            .part_mut::<hatate_connection_datagram::Part>()
            .share_receiver();
        assert_eq!(
            poll(pin!(receive(&mut other))),
            Poll::Ready(Ok(Some(Bytes::from_static(b"d"))))
        );
        assert!(poll(waiting.as_mut()).is_pending());
        let session = crate::common::running(write_response(&[&c, &s], session, response(200)));
        assert_eq!(
            poll(waiting),
            Poll::Ready(Ok(Some(Bytes::from_static(b"b"))))
        );
        assert!(poll(pin!(receive(&mut receiver))).is_pending());
        let handles = session.session.clone();
        let mut accepted = pin!(handles.accept_bidirectional());
        if prefer_declared {
            let Poll::Ready(Ok(accepted)) = poll(accepted.as_mut()) else {
                panic!("the declared session kept the bidirectional stream");
            };
            assert_eq!(accepted.receive.id(), newer.send.stream_id());
        } else {
            assert!(poll(accepted.as_mut()).is_pending());
        }
        assert_eq!(s.layer.closed(), None);
    }
}
