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
    End, Signal, Wt, WtSession, complete, connect, default_pair, poll, read_response, receive,
    request_streams, response, send, write_response,
};
use hatate_connection::{Client, ReadRequestStreamError, RequestStreamRole, Server};
use hatate_connection_datagram::{SendHttpDatagramError, StopReceivingDatagrams as _};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{DeclareSessionError, ReadResponseError, Session};
use hatate_wire::error_code::ErrorCode;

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

fn assert_send_side_closed(
    session: &hatate_connection_web_transport::SharedSession<common::Shared<Wt>>,
) {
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
fn a_client_whose_reader_failed_declares_no_session() {
    {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server, connect("/session"));
        let code = ErrorCode::H3_REQUEST_CANCELLED;
        streams
            .server
            .send
            .take::<hatate_connection::Http>()
            .value
            .reset(code);
        let read = complete(
            &[&client, &server],
            streams
                .client
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        assert!(matches!(read, Err(ReadRequestStreamError::Stream { .. })));
        let id = streams.client.send.id();
        let Err(DeclareSessionError::FinalResponseReached { request }) =
            Session::declare(streams.client)
        else {
            panic!("the client reads no final response any more");
        };
        assert_eq!(request.send.id(), id);
        assert!(
            request
                .send
                .part::<hatate_connection::Http>()
                .is_paired_with(request.receive.part::<hatate_connection::Http>())
        );

        // The request took no place of a session.
        let next = request_streams(&client, &server, connect("/next"));
        assert!(Session::declare(next.client).is_ok());
    }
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
        local,
        remote,
    } = Declared::new();
    let a = remote.share();
    let b = local.share();
    let _remote = crate::common::rejected(
        write_response(&[&client, &server], remote, response(404)),
        404,
    );
    assert_send_side_closed(&a);
    let _local = crate::common::rejected(read_response(&client, &server, local, 404), 404);
    assert_send_side_closed(&b);
}

#[test]
fn a_terminated_session_sends_no_datagrams_whether_it_was_established_or_not() {
    fn check<R: RequestStreamRole>(
        session: WtSession<R>,
        end: impl FnOnce(Pin<&mut WtSession<R>>),
    ) {
        let mut session = pin!(session);
        end(session.as_mut());
        assert_send_side_closed(&session.share());
    }
    for established in [false, true] {
        let Declared {
            client,
            server,
            local,
            remote,
        } = Declared::new();
        if established {
            let mut remote =
                crate::common::running(write_response(&[&client, &server], remote, response(200)));
            let mut local = crate::common::running(read_response(&client, &server, local, 200));
            local.writer.finish().unwrap();
            remote
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED)
                .unwrap();
            assert_send_side_closed(&local.session);
            assert_send_side_closed(&remote.session);
            continue;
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
            remote,
        } = Declared::new();
        let mut sender = remote.datagram_sender().clone();
        if established {
            let remote =
                crate::common::running(write_response(&[&client, &server], remote, response(200)));
            drop(remote);
        } else {
            drop(remote);
        }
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
    let session = Session::declare(request.client).unwrap();
    let copy = session.share();
    request
        .server
        .send
        .take::<hatate_connection::Http>()
        .value
        .reset(ErrorCode::H3_REQUEST_CANCELLED);
    assert!(matches!(
        complete(
            &[&client, &server],
            session.read_response::<hatate_connection_web_transport::ResponseHeaders>()
        ),
        Err(hatate_connection_web_transport::ResponseError::FinishOnly {
            source: ReadResponseError::Read { .. },
            ..
        })
    ));
    assert_send_side_closed(&copy);
}
