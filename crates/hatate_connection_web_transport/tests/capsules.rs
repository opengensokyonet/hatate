//! The capsules of established WebTransport sessions, on the in-memory
//! layer: the negotiation fields of the request and the response, the
//! CONNECT stream that the session lends only after rejection, its
//! events, closing and draining both ways, the ending of the CONNECT stream
//! without a capsule, and what a bare peer makes of them and makes them face
//! (draft-ietf-webtrans-http3-17 §3.2, §3.3, §4.7, §5.4, §6; RFC 9297 §3).
#[path = "capsules/bare_client.rs"]
mod bare_client;
#[path = "capsules/bare_server.rs"]
mod bare_server;
mod common;
#[path = "capsules/waiting.rs"]
mod waiting;
#[path = "capsules/write.rs"]
mod write;

use std::pin::{Pin, pin};

use bytes::Bytes;
use common::{
    End, EstablishedPair, Shared, Wt, WtSession, bytes, complete, connect, default_pair, drive,
    establish, poll, read_response, read_response_head, receive, request_streams,
    request_streams_with_head, response, send, stays_pending, write_response,
};
use hatate_connection::{Data, HeadersFrame, RequestStreamFrame, RequestStreamRole};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_extended_connect::{
    Headers, headers_from_request, headers_from_response, into_request, into_response,
};
use hatate_connection_web_transport::{
    CloseSessionError, FinishSessionError, NextEventError, ReadResponseError, ReceivedClose,
    RequestDrainError, ResponseHeaders, Session, SessionDriver, SessionEnd, SessionEvent,
    SessionReader, SessionWriter, TerminatedSessionError, WtDatagramSender,
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::field::{ReadField as _, SetField as _};
use iku_web_transport::{
    ApplicationErrorMessage, AvailableProtocols, AvailableProtocolsKey, CloseSession,
    SelectedProtocol, SelectedProtocolKey,
};
use nitori_codec::EncodeInto as _;

/// `text` as an sf-string.
fn sf_string(text: &'static str) -> iku_structured_fields::String {
    iku_structured_fields::String::from_static(text).unwrap()
}

/// A WT_CLOSE_SESSION value with `code` and `message`.
fn close_session(code: u32, message: &str) -> CloseSession {
    CloseSession::new(
        code,
        ApplicationErrorMessage::new(message.to_owned()).unwrap(),
    )
}

/// Keep a sender borrowed before startup to check termination independently.
struct Live<R: RequestStreamRole> {
    driver:
        SessionDriver<Shared<Wt>, R, hatate_connection_web_transport::LocalSession<Shared<Wt>, R>>,
    reader:
        SessionReader<Shared<Wt>, R, hatate_connection_web_transport::LocalSession<Shared<Wt>, R>>,
    writer:
        SessionWriter<Shared<Wt>, R, hatate_connection_web_transport::LocalSession<Shared<Wt>, R>>,
    sender: WtDatagramSender<Shared<Wt>>,
}

impl<R: RequestStreamRole> Live<R> {
    fn new(running: common::Running<R>) -> Self {
        let sender = running.session.datagram_sender().clone();
        Self {
            driver: running.driver,
            reader: running.reader,
            writer: running.writer,
            sender,
        }
    }

    fn cancel_wait(&mut self) {
        let wait = drive(&mut self.driver, self.reader.next_event());
        assert!(poll(pin!(wait)).is_pending());
    }
}

fn expect_closed(ends: &[&End<Wt>], session: &mut Live<impl RequestStreamRole>) -> CloseSession {
    match complete(
        ends,
        drive(&mut session.driver, session.reader.next_event()),
    ) {
        Ok(SessionEvent::Closed(ReceivedClose::Capsule { value, .. })) => value,
        other => panic!("expected the session to be closed, got {other:?}"),
    }
}

fn sends_no_datagrams(sender: &WtDatagramSender<Shared<Wt>>) {
    assert_eq!(
        send(&mut sender.clone(), Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
}

fn ended_before_start(mut session: Pin<&mut WtSession<impl RequestStreamRole>>, end: SessionEnd) {
    let reason = TerminatedSessionError { end };
    assert!(matches!(
        session.as_mut().finish(),
        Err(FinishSessionError::Terminated { source }) if source == reason
    ));
    assert_eq!(
        session.as_mut().abort(ErrorCode::H3_REQUEST_CANCELLED),
        Err(reason)
    );

    sends_no_datagrams(session.datagram_sender());
}

fn terminated(ends: &[&End<Wt>], session: &mut Live<impl RequestStreamRole>, end: SessionEnd) {
    let reason = TerminatedSessionError { end };
    assert!(matches!(
        complete(ends, session.reader.next_event()),
        Err(NextEventError::Inactive { source }) if source == reason
    ));
    assert!(matches!(
        complete(ends, session.writer.close(&close_session(1, ""))),
        Err(CloseSessionError::Inactive { source }) if source == reason
    ));
    assert!(matches!(
        complete(ends, session.writer.request_drain()),
        Err(RequestDrainError::Inactive { source }) if source == reason
    ));
    assert!(matches!(
        session.writer.finish(),
        Err(FinishSessionError::Terminated { source }) if source == reason
    ));
    assert_eq!(
        session.writer.abort(ErrorCode::H3_REQUEST_CANCELLED),
        Err(reason)
    );
    sends_no_datagrams(&session.sender);
}

#[test]
fn the_negotiation_fields_go_in_the_request_and_the_response() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut request = into_request(connect("/session")).unwrap();
    let offered: AvailableProtocols = [sf_string("chat-v2"), sf_string("chat-v1")]
        .into_iter()
        .collect();
    let Ok(()) = request.set_field(AvailableProtocolsKey, offered);
    let (streams, head) =
        request_streams_with_head(&client, &server, headers_from_request(&request));

    // The server reads the protocols the client offers, in its order.
    let received = into_request(head.unwrap()).unwrap();
    let offered = received.read_field(AvailableProtocolsKey).unwrap().unwrap();
    assert_eq!(
        offered
            .protocols()
            .iter()
            .map(|protocol| protocol.as_str())
            .collect::<Vec<_>>(),
        ["chat-v2", "chat-v1"]
    );
    let server_session = Session::declare(streams.server).unwrap();
    let client_session = Session::declare(streams.client).unwrap();

    // It selects one in its response, which the client reads.
    let mut head = into_response(response(200)).unwrap();
    let Ok(()) = head.set_field(
        SelectedProtocolKey,
        SelectedProtocol::new(offered.protocols()[1].clone()),
    );
    let _remote = common::running(write_response(
        &ends,
        server_session,
        headers_from_response(&head),
    ));
    let read = read_response_head(&ends, client_session);
    let _local = common::running(read.handshake);
    let head = read.headers.unwrap();
    let selected = head.read_field(SelectedProtocolKey).unwrap().unwrap();
    assert_eq!(selected.protocol().as_str(), "chat-v1");
}

#[test]
fn a_rejected_session_is_finished_after_the_rest_of_the_response() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/session"));
    let server_session = Session::declare(streams.server).unwrap();
    let client_session = Session::declare(streams.client).unwrap();
    let server_session =
        crate::common::rejected(write_response(&ends, server_session, response(404)), 404);

    let client_session =
        crate::common::rejected(read_response(&client, &server, client_session, 404), 404);

    // A rejected session has no events; the server writes the rest of the
    // response, and finishes it.
    let mut client_session = client_session;
    let mut server_session = server_session;
    let mut stream = server_session.connect_stream().unwrap();
    complete(
        &ends,
        Data(nitori_call::DirectAccess(&b"not here"[..])).encode_into(&mut stream.writer),
    )
    .unwrap();
    server_session.finish().unwrap();
    // The client reads the whole response, to the end of the stream.
    let mut stream = client_session.connect_stream().unwrap();
    let frame = complete(&ends, stream.reader.next_frame::<Headers>()).unwrap();
    let Some(RequestStreamFrame::Data(_)) = frame else {
        panic!("expected the content of the response");
    };
    let frame = complete(&ends, stream.reader.next_frame::<Headers>()).unwrap();
    assert!(frame.is_none(), "expected the end of the response");
    client_session.finish().unwrap();
}

#[test]
fn a_declared_session_is_aborted_with_a_code() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/session"));
    let mut server_session = pin!(Session::declare(streams.server).unwrap());
    let client_session = Session::declare(streams.client).unwrap();
    // The server rejects the session without a response.
    server_session
        .as_mut()
        .abort(ErrorCode::H3_REQUEST_REJECTED)
        .unwrap();
    ended_before_start(
        server_session.as_mut(),
        SessionEnd::Aborted {
            code: ErrorCode::H3_REQUEST_REJECTED,
        },
    );
    // The connection no longer keeps it.
    let streams = request_streams(&client, &server, connect("/again"));
    let again = Session::declare(streams.server).unwrap();
    // The client finds its request reset.
    let read = complete(&ends, client_session.read_response::<ResponseHeaders>());
    let Err(hatate_connection_web_transport::ResponseError::FinishOnly {
        source: ReadResponseError::Read { source },
        session: _closing,
    }) = read
    else {
        panic!("expected the response read to fail on reset")
    };
    assert_eq!(
        common::reset_code::<()>(Err(source)),
        ErrorCode::H3_REQUEST_REJECTED
    );
    let _again = crate::common::running(write_response(&ends, again, response(200)));
}

#[test]
fn a_reset_during_the_handshake_ends_early_access_without_dropping_the_session() {
    use hatate_connection_web_transport::{OpenError, StreamAccessError, StreamsEndedError};
    use hatate_wire_web_transport::WT_SESSION_GONE;
    use std::{sync::Arc, task::Poll};

    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/reset"));
    let session = Session::declare(streams.client).unwrap();
    let copy = session.share();
    let _opened = complete(&[&client], copy.open_bidirectional()).unwrap();
    let peer = server.layer.accept_bidirectional().unwrap();
    let signal = Arc::new(common::Signal::default());
    let mut waiting = pin!(copy.accept_bidirectional());
    assert!(signal.poll(waiting.as_mut()).is_pending());
    assert!(!signal.take());

    streams
        .server
        .send
        .take::<hatate_connection::Http>()
        .value
        .reset(ErrorCode::H3_REQUEST_REJECTED);
    let Err(hatate_connection_web_transport::ResponseError::FinishOnly {
        source: ReadResponseError::Read { source },
        session: closing,
    }) = complete(&ends, session.read_response::<ResponseHeaders>())
    else {
        panic!("the reset should fail the handshake");
    };
    assert_eq!(
        common::reset_code::<()>(Err(source)),
        ErrorCode::H3_REQUEST_REJECTED
    );
    sends_no_datagrams(copy.datagram_sender());
    assert!(signal.take());
    assert!(matches!(
        signal.poll(waiting.as_mut()),
        Poll::Ready(Err(StreamsEndedError))
    ));
    assert_eq!(peer.receive.reset_code(), Some(WT_SESSION_GONE));
    assert_eq!(peer.send.stopped(), Some(WT_SESSION_GONE));
    assert!(matches!(
        poll(pin!(copy.open_unidirectional())),
        Poll::Ready(Err(OpenError::Access {
            source: StreamAccessError::Ended { .. }
        }))
    ));
    // Cleanup still owns the slot.
    let busy = request_streams(&client, &server, connect("/busy"));
    assert!(matches!(
        Session::declare(busy.client),
        Err(hatate_connection_web_transport::DeclareSessionError::AnotherSession { .. })
    ));
    closing.abort(ErrorCode::H3_REQUEST_CANCELLED).unwrap();
    let next = request_streams(&client, &server, connect("/again"));
    let _next = Session::declare(next.client).unwrap();
}

#[test]
fn the_session_writer_refuses_a_forbidden_status_before_accepting_the_head() {
    use hatate_connection_web_transport::WriteResponseError;

    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/session"));
    let mut remote = Session::declare(streams.server).unwrap();
    let local = Session::declare(streams.client).unwrap();
    for status in [204, 205, 206] {
        let Err(hatate_connection_web_transport::ResponseError::Retry {
            source: WriteResponseError::ForbiddenStatus { source },
            session,
        }) = complete(&ends, remote.write_response(response(status)))
        else {
            panic!("expected invalid status")
        };
        assert_eq!(source.status().get(), status);
        remote = session;
    }
    let _remote = crate::common::running(write_response(&ends, remote, response(200)));
    let _local = crate::common::running(read_response(&client, &server, local, 200));
}

#[test]
fn a_client_rejects_a_forbidden_success_status_from_an_ordinary_http_peer() {
    for status in [204, 205, 206] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let mut streams = request_streams(&client, &server, connect("/session"));
        let client_session = Session::declare(streams.client).unwrap();
        complete(
            &ends,
            HeadersFrame(response(status))
                .encode_into(streams.server.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let sender = client_session.datagram_sender().clone();
        let client_session = crate::common::rejected(
            read_response(&client, &server, client_session, status),
            status,
        );
        sends_no_datagrams(&sender);
        client_session.abort(ErrorCode::H3_MESSAGE_ERROR).unwrap();
        assert_eq!(
            common::stop_code(
                &mut streams
                    .server
                    .send
                    .take::<hatate_connection::Http>()
                    .value
                    .into_stream()
            ),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        establish(&client, &server, "/again");
    }
}

/// The transport of the server can reset by itself what the client stops, before
/// the application read anything (RFC 9000 §3.5), as sakuya does.
fn closing_pair(resets_when_stopped: bool) -> (End<Wt>, End<Wt>) {
    let (client, server) = default_pair();
    if resets_when_stopped {
        server.layer.enable_reliable_replies();
    }
    (client, server)
}

/// Either endpoint can close a session.
fn closes(
    ends: &[&End<Wt>],
    closing: common::Running<impl RequestStreamRole>,
    closed: common::Running<impl RequestStreamRole>,
) {
    let mut closing = Live::new(closing);
    let mut closed = Live::new(closed);
    complete(
        ends,
        drive(
            &mut closing.driver,
            closing.writer.close(&close_session(7, "bye")),
        ),
    )
    .unwrap();
    // The other side has not read the close yet, let alone answered it.
    stays_pending(ends, Pin::new(&mut closing.driver));
    assert_eq!(complete(ends, &mut closed.driver), SessionEnd::PeerClosed);
    assert_eq!(
        complete(ends, &mut closing.driver),
        SessionEnd::LocallyClosed
    );
    // The peer close remains available once, even after the driver returned.
    let Ok(SessionEvent::Closed(ReceivedClose::Capsule { value, .. })) =
        complete(ends, closed.reader.next_event())
    else {
        panic!("expected the saved peer close")
    };
    assert_eq!(value, close_session(7, "bye"));
    terminated(ends, &mut closing, SessionEnd::LocallyClosed);
    terminated(ends, &mut closed, SessionEnd::PeerClosed);
}

#[test]
fn a_client_closes_the_session_with_a_code_and_a_message() {
    for resets_when_stopped in [false, true] {
        let (client, server) = closing_pair(resets_when_stopped);
        let sessions = establish(&client, &server, "/session");
        closes(
            &[&client, &server],
            sessions.client_session,
            sessions.server_session,
        );
        // A terminated session is not kept: another is declared, at both ends.
        let _sessions = establish(&client, &server, "/again");
    }
}

#[test]
fn a_server_closes_the_session_with_a_code_and_a_message() {
    let (client, server) = default_pair();
    let sessions = establish(&client, &server, "/session");
    closes(
        &[&client, &server],
        sessions.server_session,
        sessions.client_session,
    );
    establish(&client, &server, "/again");
}

#[test]
fn drain_is_requested_both_ways_and_the_session_goes_on() {
    let pair = EstablishedPair::new();
    let ends = [&pair.client, &pair.server];
    let mut receiver = pair.server_session.session.datagram_receiver().clone();
    let mut client = Live::new(pair.client_session);
    let mut server = Live::new(pair.server_session);
    complete(
        &ends,
        drive(&mut client.driver, client.writer.request_drain()),
    )
    .unwrap();
    assert!(matches!(
        complete(&ends, drive(&mut server.driver, server.reader.next_event())).unwrap(),
        SessionEvent::DrainRequested(_)
    ));
    for _ in 0..2 {
        complete(
            &ends,
            drive(&mut server.driver, server.writer.request_drain()),
        )
        .unwrap();
    }
    for _ in 0..2 {
        assert!(matches!(
            complete(&ends, drive(&mut client.driver, client.reader.next_event())).unwrap(),
            SessionEvent::DrainRequested(_)
        ));
    }

    send(&mut client.sender, Bytes::from_static(b"still")).unwrap();
    let received = complete(&ends, receive(&mut receiver)).unwrap().unwrap();
    assert_eq!(bytes(received), b"still");
    complete(
        &ends,
        drive(
            &mut server.driver,
            server.writer.close(&close_session(0, "")),
        ),
    )
    .unwrap();
    assert_eq!(expect_closed(&ends, &mut client), close_session(0, ""));
}
