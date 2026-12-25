//! Receivers of a declared session wait for its local establishment.
mod common;

use std::{
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::Bytes;
use common::{
    End, Wt, WtSession, bytes, connect, default_pair, poll, read_response, request_streams,
    response, settle, write_response,
};
use hatate_connection::quic::DatagramLayer as _;
use hatate_connection_datagram::{DatagramDecision, DatagramDeclaration, SendHttpDatagramError};
use hatate_connection_web_transport::{Session, SessionState};
use hatate_wire::error_code::ErrorCode;

#[derive(Default)]
struct Signal(AtomicBool);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn wait_for_transition(future: Pin<&mut impl Future>) -> Arc<Signal> {
    let signal = Arc::<Signal>::default();
    let waker = Waker::from(signal.clone());
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
    signal.0.store(false, Ordering::Relaxed);
    signal
}

struct Declared {
    client: End<Wt>,
    server: End<Wt>,
    local: WtSession<hatate_connection::Client>,
    remote: WtSession<hatate_connection::Server>,
}

impl Declared {
    fn with_early_datagrams() -> Self {
        let (client, server) = default_pair();
        let request = request_streams(&client, &server, connect("/early"));
        let local = Session::declare(request.client).unwrap();
        let remote = Session::declare(request.server).unwrap();
        assert_eq!(local.state(), SessionState::Declared);
        assert_eq!(remote.state(), SessionState::Declared);
        for (sender, payload) in [
            (local.datagram_sender(), b"client"),
            (remote.datagram_sender(), b"server"),
        ] {
            sender.clone().send(Bytes::from_static(payload)).unwrap();
        }
        settle(&client, &server);
        // Cancel receives on the original handles after the datagrams arrived.
        for receiver in [local.datagram_receiver(), remote.datagram_receiver()] {
            assert!(poll(pin!(receiver.receive())).is_pending());
        }
        Self {
            client,
            server,
            local,
            remote,
        }
    }
}

#[test]
fn each_side_delivers_early_datagrams_once_and_only_after_its_own_success() {
    let Declared {
        client,
        server,
        mut local,
        mut remote,
    } = Declared::with_early_datagrams();
    let client_rx = local.datagram_receiver().clone();
    let server_rx = remote.datagram_receiver().clone();
    let mut at_client = pin!(client_rx.receive());
    let mut at_server = pin!(server_rx.receive());
    assert!(poll(at_client.as_mut()).is_pending());
    let server_signal = wait_for_transition(at_server.as_mut());

    write_response(&[&client, &server], &mut remote, response(200));
    assert!(server_signal.0.load(Ordering::Relaxed));
    let Poll::Ready(Ok(Some(first))) = poll(at_server.as_mut()) else {
        panic!("server should have the client's early datagram")
    };
    assert_eq!(bytes(first), b"client");
    assert!(poll(pin!(remote.datagram_receiver().receive())).is_pending());

    // Sending the response did not establish the client's session.
    assert_eq!(local.state(), SessionState::Declared);
    let client_signal = wait_for_transition(at_client.as_mut());
    assert_eq!(read_response(&client, &server, &mut local), 200);
    assert!(client_signal.0.load(Ordering::Relaxed));
    let Poll::Ready(Ok(Some(second))) = poll(at_client.as_mut()) else {
        panic!("client should have the server's early datagram")
    };
    assert_eq!(bytes(second), b"server");
    assert!(poll(pin!(local.datagram_receiver().receive())).is_pending());
}

#[test]
fn rejection_wakes_both_receivers_without_delivering_the_queue() {
    let Declared {
        client,
        server,
        mut local,
        mut remote,
    } = Declared::with_early_datagrams();
    let client_rx = local.datagram_receiver().clone();
    let server_rx = remote.datagram_receiver().clone();
    let mut at_client = pin!(client_rx.receive());
    let mut at_server = pin!(server_rx.receive());
    assert!(poll(at_client.as_mut()).is_pending());
    let server_signal = wait_for_transition(at_server.as_mut());

    write_response(&[&client, &server], &mut remote, response(404));
    assert!(server_signal.0.load(Ordering::Relaxed));
    assert!(matches!(poll(at_server.as_mut()), Poll::Ready(Ok(None))));
    let client_signal = wait_for_transition(at_client.as_mut());
    assert_eq!(read_response(&client, &server, &mut local), 404);
    assert!(client_signal.0.load(Ordering::Relaxed));
    assert!(matches!(poll(at_client.as_mut()), Poll::Ready(Ok(None))));
    for receiver in [local.datagram_receiver(), remote.datagram_receiver()] {
        assert!(matches!(
            poll(pin!(receiver.receive())),
            Poll::Ready(Ok(None))
        ));
    }
}

#[test]
fn ending_before_establishment_wakes_waiters_and_discards_early_datagrams() {
    fn check<R: hatate_connection::RequestStreamRole>(
        mut session: Pin<&mut WtSession<R>>,
        end: impl FnOnce(Pin<&mut WtSession<R>>),
    ) {
        let sender = session.datagram_sender().clone();
        let receiver = session.datagram_receiver().clone();
        let mut waiting = pin!(receiver.receive());
        let signal = wait_for_transition(waiting.as_mut());
        end(session.as_mut());
        assert!(signal.0.load(Ordering::Relaxed));
        assert!(matches!(poll(waiting.as_mut()), Poll::Ready(Ok(None))));
        assert!(matches!(
            poll(pin!(session.datagram_receiver().receive())),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(
            sender.send(Bytes::new()),
            Err(SendHttpDatagramError::SendSideClosed)
        );
    }
    let first = Declared::with_early_datagrams();
    check(pin!(first.local), |s| s.finish().unwrap());
    let second = Declared::with_early_datagrams();
    check(pin!(second.remote), |s| {
        s.abort(ErrorCode::H3_REQUEST_CANCELLED).unwrap()
    });
}

#[test]
fn a_datagram_queued_before_declaration_waits_too() {
    use hatate_connection_datagram::DatagramSendExt as _;

    let (client, server) = default_pair();
    let request = request_streams(&client, &server, connect("/before"));
    let initial = request.client.send.datagram_sender().unwrap();
    initial.declare(DatagramDeclaration::Use).unwrap();
    initial.send(Bytes::from_static(b"first")).unwrap();
    settle(&client, &server);
    drop(initial);
    let local = Session::declare(request.client).unwrap();
    let mut remote = Session::declare(request.server).unwrap();
    let receiver = remote.datagram_receiver().clone();
    let mut incoming = pin!(receiver.receive());
    assert!(poll(incoming.as_mut()).is_pending());
    local
        .datagram_sender()
        .send(Bytes::from_static(b"second"))
        .unwrap();
    settle(&client, &server);
    let signal = wait_for_transition(incoming.as_mut());
    write_response(&[&client, &server], &mut remote, response(200));
    assert!(signal.0.load(Ordering::Relaxed));
    let Poll::Ready(Ok(Some(first))) = poll(incoming.as_mut()) else {
        panic!("expected the first queued datagram")
    };
    assert_eq!(bytes(first), b"first");
    let Poll::Ready(Ok(Some(second))) = poll(pin!(receiver.receive())) else {
        panic!("expected the second queued datagram")
    };
    assert_eq!(bytes(second), b"second");
}

#[test]
fn an_established_session_drains_only_the_datagrams_queued_before_termination() {
    use iku_web_transport::{ApplicationErrorMessage, CloseSession};

    enum EndSession {
        Finish,
        Abort,
        Close,
        Drop,
        Connection,
    }

    for mode in [
        EndSession::Finish,
        EndSession::Abort,
        EndSession::Close,
        EndSession::Drop,
        EndSession::Connection,
    ] {
        let Declared {
            client,
            server,
            mut local,
            mut remote,
        } = Declared::with_early_datagrams();
        write_response(&[&client, &server], &mut remote, response(200));
        assert_eq!(read_response(&client, &server, &mut local), 200);
        local
            .datagram_sender()
            .send(Bytes::from_static(b"second"))
            .unwrap();
        settle(&client, &server);
        let receiver = remote.datagram_receiver().clone();
        let other = receiver.clone();
        let sender = remote.datagram_sender().clone();
        match mode {
            EndSession::Finish => pin!(remote).finish().unwrap(),
            EndSession::Abort => pin!(remote).abort(ErrorCode::H3_REQUEST_CANCELLED).unwrap(),
            EndSession::Close => {
                let close = CloseSession::new(0, ApplicationErrorMessage::default());
                let mut running = remote.start::<common::Sync>().unwrap();
                common::complete(
                    &[&client, &server],
                    common::drive(&mut running.driver, running.writer.close(&close)),
                )
                .unwrap();
                pin!(local).finish().unwrap();
                assert_eq!(
                    poll(pin!(running.driver)),
                    Poll::Ready(hatate_connection_web_transport::SessionEnd::LocallyClosed)
                );
            }
            EndSession::Drop => drop(remote),
            EndSession::Connection => {
                server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
                settle(&client, &server);
                assert!(server.handle.end().is_some());
            }
        }
        if matches!(mode, EndSession::Connection) {
            assert!(matches!(
                sender.send(Bytes::new()),
                Err(SendHttpDatagramError::ConnectionEnded { .. })
            ));
        } else {
            assert_eq!(
                sender.send(Bytes::new()),
                Err(SendHttpDatagramError::SendSideClosed)
            );
            // The peer may not have learned about termination yet.
            client
                .layer
                .send_datagram(Bytes::from_static(b"\x00late"))
                .unwrap();
            settle(&client, &server);
        }
        for (rx, expected) in [(&receiver, b"client"), (&other, b"second")] {
            let Poll::Ready(Ok(Some(datagram))) = poll(pin!(rx.receive())) else {
                panic!("the established session lost a queued datagram")
            };
            assert_eq!(bytes(datagram), expected);
        }
        assert!(matches!(
            poll(pin!(receiver.receive())),
            Poll::Ready(Ok(None))
        ));
        assert!(matches!(poll(pin!(other.receive())), Poll::Ready(Ok(None))));
    }
}

#[test]
fn connection_end_cannot_establish_a_declared_session_or_expose_its_queue() {
    let pair = Declared::with_early_datagrams();
    let receiver = pair.remote.datagram_receiver().clone();
    let mut incoming = pin!(receiver.receive());
    let signal = wait_for_transition(incoming.as_mut());
    pair.server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&pair.client, &pair.server);
    assert!(pair.server.handle.end().is_some());
    assert_eq!(pair.remote.state(), SessionState::Declared);
    assert!(signal.0.load(Ordering::Relaxed));
    assert!(matches!(poll(incoming.as_mut()), Poll::Ready(Ok(None))));
}

#[test]
fn dropping_a_declared_session_disposes_of_the_early_queue() {
    let pair = Declared::with_early_datagrams();
    let receiver = pair.remote.datagram_receiver().clone();
    let sender = pair.remote.datagram_sender().clone();
    let mut incoming = pin!(receiver.receive());
    let signal = wait_for_transition(incoming.as_mut());
    drop(pair.remote);
    assert!(signal.0.load(Ordering::Relaxed));
    assert!(matches!(poll(incoming.as_mut()), Poll::Ready(Ok(None))));
    assert!(matches!(
        poll(pin!(receiver.receive())),
        Poll::Ready(Ok(None))
    ));
    assert_eq!(
        sender.send(Bytes::new()),
        Err(SendHttpDatagramError::SendSideClosed)
    );
}

#[test]
fn a_received_close_freezes_the_queue_before_fin_and_releases_the_session_slot() {
    use common::{close_capsule, complete, establish, stays_pending};
    use hatate_connection_datagram::DatagramSendExt as _;
    use hatate_connection_web_transport::SessionEvent;

    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut request = request_streams(&client, &server, connect("/old"));
    // Keep the client's HTTP writer so the capsule and FIN can arrive separately.
    let peer = request.client.send.datagram_sender().unwrap();
    peer.declare(DatagramDeclaration::Use).unwrap();
    let mut session = Session::declare(request.server).unwrap();
    let sender = session.datagram_sender().clone();
    let receiver = session.datagram_receiver().clone();

    peer.send(Bytes::from_static(b"early")).unwrap();
    settle(&client, &server);
    write_response(&ends, &mut session, response(200));
    assert_eq!(session.state(), SessionState::Established);
    peer.send(Bytes::from_static(b"open")).unwrap();
    settle(&client, &server);

    let mut running = session.start::<common::Sync>().unwrap();
    let close = close_capsule(7, b"bye");
    complete(
        &ends,
        request
            .client
            .send
            .write_data(nitori_call::DirectAccess(&close[..])),
    )
    .unwrap();
    {
        let mut event = pin!(common::drive(
            &mut running.driver,
            running.reader.next_event()
        ));
        stays_pending(&ends, event.as_mut());
        assert_eq!(
            sender.send(Bytes::new()),
            Err(SendHttpDatagramError::SendSideClosed)
        );
        peer.send(Bytes::from_static(b"late")).unwrap();
        settle(&client, &server);
        for expected in [b"early".as_slice(), b"open"] {
            let Poll::Ready(Ok(Some(payload))) = poll(pin!(receiver.receive())) else {
                panic!("lost a datagram queued before the close")
            };
            assert_eq!(bytes(payload), expected);
        }
        match poll(pin!(receiver.receive())) {
            Poll::Ready(Ok(None)) => {}
            Poll::Ready(Err(error)) => panic!("session lost its declaration: {error}"),
            Poll::Ready(Ok(Some(payload))) => {
                panic!("received a late datagram: {:?}", bytes(payload))
            }
            Poll::Pending => panic!("the datagram receiver is still waiting for FIN"),
        }
        assert!(poll(event.as_mut()).is_pending());
    }

    // The old event was cancelled. A new session can use the connection
    // even while the old peer still owes FIN.
    let common::Sessions {
        client_session: next_client,
        server_session: next_server,
    } = establish(&client, &server, "/new");
    request.client.send.finish().unwrap();
    let Ok(SessionEvent::Closed(received)) = complete(
        &ends,
        common::drive(&mut running.driver, running.reader.next_event()),
    ) else {
        panic!("expected the saved close after FIN")
    };
    assert_eq!(received.application_error_code(), 7);
    assert_eq!(received.application_error_message(), "bye");
    next_client
        .datagram_sender()
        .send(Bytes::from_static(b"new"))
        .unwrap();
    let payload = complete(&ends, next_server.datagram_receiver().receive())
        .unwrap()
        .unwrap();
    assert_eq!(bytes(payload), b"new");
}

#[test]
fn early_receivers_can_stop_and_discard_but_cannot_decide_the_handshake() {
    for status in [200, 403] {
        let Declared {
            client,
            server,
            mut local,
            mut remote,
        } = Declared::with_early_datagrams();
        let server_rx = remote.datagram_receiver().clone();
        let client_rx = local.datagram_receiver().clone();
        let mut at_server = pin!(server_rx.receive());
        let mut at_client = pin!(client_rx.receive());
        let client_signal = wait_for_transition(at_client.as_mut());
        for receiver in [&server_rx, &client_rx] {
            assert_eq!(
                receiver.decide(DatagramDecision::Accept),
                Err(hatate_connection_datagram::DatagramDecisionError::ProtocolControlled)
            );
            assert_eq!(
                receiver.decide(DatagramDecision::Reject),
                Err(hatate_connection_datagram::DatagramDecisionError::ProtocolControlled)
            );
            assert_eq!(
                receiver.declare(DatagramDeclaration::Defer),
                Err(hatate_connection_datagram::DatagramDecisionError::ProtocolControlled)
            );
            assert_eq!(
                receiver.declare(DatagramDeclaration::WithoutSemantics),
                Err(hatate_connection_datagram::DatagramDecisionError::ProtocolControlled)
            );
        }
        for sender in [remote.datagram_sender(), local.datagram_sender()] {
            assert_eq!(
                sender.decide(DatagramDecision::Accept),
                Err(hatate_connection_datagram::DatagramDecisionError::ProtocolControlled)
            );
            assert_eq!(
                sender.decide(DatagramDecision::Reject),
                Err(hatate_connection_datagram::DatagramDecisionError::ProtocolControlled)
            );
        }
        remote.datagram_receiver().stop_receiving().unwrap();
        assert!(poll(at_server.as_mut()).is_pending());
        local.datagram_receiver().drain().unwrap();
        assert!(client_signal.0.load(Ordering::Relaxed));
        assert_eq!(poll(at_client), Poll::Ready(Ok(None)));
        for sender in [remote.datagram_sender(), local.datagram_sender()] {
            sender.send(Bytes::from_static(b"after")).unwrap();
        }
        settle(&client, &server);
        assert!(poll(at_server.as_mut()).is_pending());
        let next = wait_for_transition(at_server.as_mut());
        write_response(&[&client, &server], &mut remote, response(status));
        assert!(next.0.load(Ordering::Relaxed));
        if status == 200 {
            let Poll::Ready(Ok(Some(first))) = poll(at_server) else {
                panic!("expected the early datagram")
            };
            assert_eq!(bytes(first), b"client");
        } else {
            assert_eq!(poll(at_server), Poll::Ready(Ok(None)));
        }
        assert_eq!(read_response(&client, &server, &mut local), status);
        assert_eq!(poll(pin!(client_rx.receive())), Poll::Ready(Ok(None)));
        assert_eq!(poll(pin!(server_rx.receive())), Poll::Ready(Ok(None)));
    }
}
