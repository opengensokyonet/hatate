//! Which requests become sessions, and what becomes of the datagrams of one
//! that is declared and not established yet.
mod common;

use std::{
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
};

use bytes::Bytes;
use common::{
    End, Locals, Signal, Wt, WtSession, complete, connect, connect_for, default_pair, pair, poll,
    read_response, receive, request_streams, response, send, settle, share_sender, write_response,
};
use hatate_connection::{Client, ReadRequestStreamError, RequestStreamRole, Server};
use hatate_connection_datagram::{
    Config as DatagramConfig, SendHttpDatagramError, StopReceivingDatagrams as _,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    DeclareSessionError, ReadResponseError, Session, SessionState,
};
use hatate_wire::error_code::ErrorCode;
use iku_semantics::protocol::Protocol;

/// A session that both ends declared, and neither established.
struct Declared {
    client: End<Wt>,
    server: End<Wt>,
    local: WtSession<Client>,
    remote: WtSession<Server>,
}

impl Declared {
    fn new() -> Self {
        let (client, server) = default_pair();
        let request = request_streams(&client, &server, connect("/session"));
        Self {
            local: Session::declare(request.client).unwrap(),
            remote: Session::declare(request.server).unwrap(),
            client,
            server,
        }
    }
}

fn assert_send_side_closed<R: RequestStreamRole>(session: &WtSession<R>) {
    assert_eq!(
        send(
            &mut session.datagram_sender().clone(),
            Bytes::from_static(b"late")
        ),
        Err(SendHttpDatagramError::SendSideClosed)
    );
}

/// Such a reader reads no final response any more, so that the session could
/// never be established.
#[test]
fn a_client_whose_reader_failed_or_was_stopped_declares_no_session() {
    for fails in [false, true] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server, connect("/session"));
        let code = ErrorCode::H3_REQUEST_CANCELLED;
        if fails {
            streams.server.send.reset(code);
            let read = complete(
                &[&client, &server],
                streams.client.receive.next_frame::<Headers>(),
            );
            assert!(matches!(read, Err(ReadRequestStreamError::Stream { .. })));
        } else {
            streams.client.receive.stop_sending(code);
        }
        let id = streams.client.send.http().id();
        let Err(DeclareSessionError::FinalResponseReached { mut request }) =
            Session::declare(streams.client)
        else {
            panic!("the client reads no final response any more");
        };
        assert_eq!(request.send.http().id(), id);
        assert!(request.send.http().is_paired_with(request.receive.http()));

        // The request took no place of a session.
        let next = request_streams(&client, &server, connect("/next"));
        assert!(Session::declare(next.client).is_ok());
    }
}

/// The application says that it uses the datagrams of a protocol, which wait
/// for it from the first one on. Nothing of that is a use of them.
#[test]
fn a_request_of_a_protocol_that_uses_datagrams_can_be_declared() {
    let locals = || Locals {
        datagram: DatagramConfig {
            datagram_protocols: vec![Protocol::from_static("listed").unwrap()],
            ..DatagramConfig::default()
        },
        ..Locals::default()
    };
    let (client, server) = pair(locals(), locals());
    let request = request_streams(&client, &server, connect_for("listed", "/session"));
    let (mut sender, _writer) = share_sender(request.client.send);
    send(&mut sender, Bytes::from_static(b"early")).unwrap();
    settle(&client, &server);

    let mut session = Session::declare(request.server).unwrap();
    let mut receiver = session.datagram_receiver().clone();
    assert!(poll(pin!(receive(&mut receiver))).is_pending());
    write_response(&[&client, &server], &mut session, response(200));
    assert_eq!(
        poll(pin!(receive(&mut receiver))),
        Poll::Ready(Ok(Some(Bytes::from_static(b"early"))))
    );
}

#[test]
fn stopping_the_datagrams_with_none_queued_ends_the_wait_during_the_handshake() {
    fn check<R: RequestStreamRole>(session: &WtSession<R>) {
        let mut receiver = session.datagram_receiver().clone();
        let mut waiting = pin!(receive(&mut receiver));
        let signal = Arc::<Signal>::default();
        assert!(signal.poll(waiting.as_mut()).is_pending());
        signal.take();
        session.datagram_receiver().stop_receiving().unwrap();
        assert!(signal.take(), "the receiver was not woken");
        assert_eq!(poll(waiting), Poll::Ready(Ok(None)));
        assert_eq!(session.state(), SessionState::Declared);
    }
    let Declared { local, remote, .. } = Declared::new();
    check(&local);
    check(&remote);
}

#[test]
fn a_rejected_session_sends_no_datagrams() {
    let Declared {
        client,
        server,
        mut local,
        mut remote,
    } = Declared::new();
    write_response(&[&client, &server], &mut remote, response(404));
    assert_send_side_closed(&remote);
    assert_eq!(read_response(&client, &server, &mut local), 404);
    assert_send_side_closed(&local);
}

#[test]
fn a_terminated_session_sends_no_datagrams_whether_it_was_established_or_not() {
    fn check<R: RequestStreamRole>(
        session: WtSession<R>,
        end: impl FnOnce(Pin<&mut WtSession<R>>),
    ) {
        let mut session = pin!(session);
        end(session.as_mut());
        assert_send_side_closed(&session);
    }
    for established in [false, true] {
        let Declared {
            client,
            server,
            mut local,
            mut remote,
        } = Declared::new();
        if established {
            write_response(&[&client, &server], &mut remote, response(200));
            assert_eq!(read_response(&client, &server, &mut local), 200);
        }
        check(local, |session| session.finish().unwrap());
        check(remote, |session| {
            session.abort(ErrorCode::H3_REQUEST_CANCELLED).unwrap();
        });
    }
}

#[test]
fn a_dropped_session_sends_no_datagrams_whether_it_was_established_or_not() {
    for established in [false, true] {
        let Declared {
            client,
            server,
            local: _local,
            mut remote,
        } = Declared::new();
        if established {
            write_response(&[&client, &server], &mut remote, response(200));
        }
        let mut sender = remote.datagram_sender().clone();
        drop(remote);
        assert_eq!(
            send(&mut sender, Bytes::from_static(b"late")),
            Err(SendHttpDatagramError::SendSideClosed)
        );
    }
}

/// A client that cannot read the response ends the session by itself.
#[test]
fn a_session_whose_response_cannot_be_read_sends_no_datagrams() {
    let (client, server) = default_pair();
    let request = request_streams(&client, &server, connect("/session"));
    let mut session = Session::declare(request.client).unwrap();
    request.server.send.reset(ErrorCode::H3_REQUEST_CANCELLED);
    assert!(matches!(
        complete(
            &[&client, &server],
            session.read_response::<hatate_connection_web_transport::ResponseHeaders>()
        ),
        Err(ReadResponseError::Read { .. })
    ));
    assert_send_side_closed(&session);
}
