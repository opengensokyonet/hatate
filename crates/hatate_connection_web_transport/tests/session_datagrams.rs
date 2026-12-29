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
    End, Wt, WtSession, bytes, complete, connect, default_pair, poll, read_response, receive,
    request_streams, response, send, settle, write_response,
};
use hatate_connection::{Data, HeadersFrame, WriteRequestStreamError, quic::DatagramLayer as _};
use hatate_connection_datagram::{SendHttpDatagramError, StopReceivingDatagrams as _};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    DeclareSessionError, OpenError, ResponseError, Session, SessionEnd, StreamAccessError,
    StreamsEndedError, TerminatedSessionError, WriteResponseError,
};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use nitori_codec::EncodeInto as _;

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
        for (sender, payload) in [
            (local.datagram_sender(), b"client"),
            (remote.datagram_sender(), b"server"),
        ] {
            send(&mut sender.clone(), Bytes::from_static(payload)).unwrap();
        }
        settle(&client, &server);
        // Cancel receives on the original handles after the datagrams arrived.
        for receiver in [local.datagram_receiver(), remote.datagram_receiver()] {
            assert!(poll(pin!(receive(&mut receiver.clone()))).is_pending());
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
        local,
        remote,
    } = Declared::with_early_datagrams();
    let mut client_rx = local.datagram_receiver().clone();
    let mut server_rx = remote.datagram_receiver().clone();
    let mut at_client = pin!(receive(&mut client_rx));
    let mut at_server = pin!(receive(&mut server_rx));
    assert!(poll(at_client.as_mut()).is_pending());
    let server_signal = wait_for_transition(at_server.as_mut());

    let remote = crate::common::running(write_response(&[&client, &server], remote, response(200)));
    assert!(server_signal.0.load(Ordering::Relaxed));
    let Poll::Ready(Ok(Some(first))) = poll(at_server.as_mut()) else {
        panic!("server should have the client's early datagram")
    };
    assert_eq!(bytes(first), b"client");
    assert!(
        poll(pin!(receive(
            &mut remote.session.datagram_receiver().clone()
        )))
        .is_pending()
    );

    // Sending the response did not establish the client's session.
    let client_signal = wait_for_transition(at_client.as_mut());
    let local = crate::common::running(read_response(&client, &server, local, 200));
    assert!(client_signal.0.load(Ordering::Relaxed));
    let Poll::Ready(Ok(Some(second))) = poll(at_client.as_mut()) else {
        panic!("client should have the server's early datagram")
    };
    assert_eq!(bytes(second), b"server");
    assert!(
        poll(pin!(receive(
            &mut local.session.datagram_receiver().clone()
        )))
        .is_pending()
    );
}

#[test]
fn rejection_wakes_both_receivers_without_delivering_the_queue() {
    let Declared {
        client,
        server,
        local,
        remote,
    } = Declared::with_early_datagrams();
    let mut client_rx = local.datagram_receiver().clone();
    let mut server_rx = remote.datagram_receiver().clone();
    let mut at_client = pin!(receive(&mut client_rx));
    let mut at_server = pin!(receive(&mut server_rx));
    assert!(poll(at_client.as_mut()).is_pending());
    let server_signal = wait_for_transition(at_server.as_mut());

    let copies = [
        local.datagram_receiver().clone(),
        remote.datagram_receiver().clone(),
    ];
    let _remote = crate::common::rejected(
        write_response(&[&client, &server], remote, response(404)),
        404,
    );
    assert!(server_signal.0.load(Ordering::Relaxed));
    assert!(matches!(poll(at_server.as_mut()), Poll::Ready(Ok(None))));
    let client_signal = wait_for_transition(at_client.as_mut());
    let _local = crate::common::rejected(read_response(&client, &server, local, 404), 404);
    assert!(client_signal.0.load(Ordering::Relaxed));
    assert!(matches!(poll(at_client.as_mut()), Poll::Ready(Ok(None))));
    for receiver in &copies {
        assert!(matches!(
            poll(pin!(receive(&mut receiver.clone()))),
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
        let mut sender = session.datagram_sender().clone();
        let mut receiver = session.datagram_receiver().clone();
        let mut waiting = pin!(receive(&mut receiver));
        let signal = wait_for_transition(waiting.as_mut());
        end(session.as_mut());
        assert!(signal.0.load(Ordering::Relaxed));
        assert!(matches!(poll(waiting.as_mut()), Poll::Ready(Ok(None))));
        assert!(matches!(
            poll(pin!(receive(&mut session.datagram_receiver().clone()))),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(
            send(&mut sender, Bytes::new()),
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
    let (client, server) = default_pair();
    let request = request_streams(&client, &server, connect("/before"));
    client
        .layer
        .send_datagram(Bytes::from_static(b"\x00first"))
        .unwrap();
    settle(&client, &server);
    let local = Session::declare(request.client).unwrap();
    let remote = Session::declare(request.server).unwrap();
    let mut receiver = remote.datagram_receiver().clone();
    let mut other = receiver.clone();
    let mut incoming = pin!(receive(&mut other));
    assert!(poll(incoming.as_mut()).is_pending());
    send(
        &mut local.datagram_sender().clone(),
        Bytes::from_static(b"second"),
    )
    .unwrap();
    settle(&client, &server);
    let signal = wait_for_transition(incoming.as_mut());
    let _remote =
        crate::common::running(write_response(&[&client, &server], remote, response(200)));
    assert!(signal.0.load(Ordering::Relaxed));
    let Poll::Ready(Ok(Some(first))) = poll(incoming.as_mut()) else {
        panic!("expected the first queued datagram")
    };
    assert_eq!(bytes(first), b"first");
    let Poll::Ready(Ok(Some(second))) = poll(pin!(receive(&mut receiver))) else {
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
            local,
            remote,
        } = Declared::with_early_datagrams();
        let remote =
            crate::common::running(write_response(&[&client, &server], remote, response(200)));
        let local = crate::common::running(read_response(&client, &server, local, 200));
        send(
            &mut local.session.datagram_sender().clone(),
            Bytes::from_static(b"second"),
        )
        .unwrap();
        settle(&client, &server);
        let mut receiver = remote.session.datagram_receiver().clone();
        let mut other = receiver.clone();
        let mut sender = remote.session.datagram_sender().clone();
        match mode {
            EndSession::Finish => pin!(remote).writer.finish().unwrap(),
            EndSession::Abort => pin!(remote)
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED)
                .unwrap(),
            EndSession::Close => {
                let close = CloseSession::new(0, ApplicationErrorMessage::default());
                let mut running = remote;
                common::complete(
                    &[&client, &server],
                    common::drive(&mut running.driver, running.writer.close(&close)),
                )
                .unwrap();
                pin!(local).writer.finish().unwrap();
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
                send(&mut sender, Bytes::new()),
                Err(SendHttpDatagramError::ConnectionEnded { .. })
            ));
        } else {
            assert_eq!(
                send(&mut sender, Bytes::new()),
                Err(SendHttpDatagramError::SendSideClosed)
            );
            // The peer may not have learned about termination yet.
            client
                .layer
                .send_datagram(Bytes::from_static(b"\x00late"))
                .unwrap();
            settle(&client, &server);
        }
        for (rx, expected) in [(&mut receiver, b"client"), (&mut other, b"second")] {
            let Poll::Ready(Ok(Some(datagram))) = poll(pin!(receive(rx))) else {
                panic!("the established session lost a queued datagram")
            };
            assert_eq!(bytes(datagram), expected);
        }
        assert!(matches!(
            poll(pin!(receive(&mut receiver))),
            Poll::Ready(Ok(None))
        ));
        assert!(matches!(
            poll(pin!(receive(&mut other))),
            Poll::Ready(Ok(None))
        ));
    }
}

#[test]
fn connection_end_cannot_establish_a_declared_session_or_expose_its_queue() {
    let pair = Declared::with_early_datagrams();
    let mut receiver = pair.remote.datagram_receiver().clone();
    let mut incoming = pin!(receive(&mut receiver));
    let signal = wait_for_transition(incoming.as_mut());
    pair.server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&pair.client, &pair.server);
    assert!(pair.server.handle.end().is_some());
    assert!(signal.0.load(Ordering::Relaxed));
    assert!(matches!(poll(incoming.as_mut()), Poll::Ready(Ok(None))));
}

#[test]
fn dropping_a_declared_session_disposes_of_the_early_queue() {
    let pair = Declared::with_early_datagrams();
    let mut receiver = pair.remote.datagram_receiver().clone();
    let mut sender = pair.remote.datagram_sender().clone();
    let mut other = receiver.clone();
    let mut incoming = pin!(receive(&mut other));
    let signal = wait_for_transition(incoming.as_mut());
    drop(pair.remote);
    assert!(signal.0.load(Ordering::Relaxed));
    assert!(matches!(poll(incoming.as_mut()), Poll::Ready(Ok(None))));
    assert!(matches!(
        poll(pin!(receive(&mut receiver))),
        Poll::Ready(Ok(None))
    ));
    assert_eq!(
        send(&mut sender, Bytes::new()),
        Err(SendHttpDatagramError::SendSideClosed)
    );
}

#[test]
fn a_received_close_freezes_the_queue_before_fin_and_releases_the_session_slot() {
    use common::{close_capsule, complete, establish, stays_pending};
    use hatate_connection_web_transport::SessionEvent;

    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut request = request_streams(&client, &server, connect("/old"));
    // Keep the client's HTTP writer so the capsule and FIN can arrive separately.
    let mut peer = request
        .client
        .send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let session = Session::declare(request.server).unwrap();
    let mut sender = session.datagram_sender().clone();
    let mut receiver = session.datagram_receiver().clone();

    send(&mut peer, Bytes::from_static(b"early")).unwrap();
    settle(&client, &server);
    let session = crate::common::running(write_response(&ends, session, response(200)));
    send(&mut peer, Bytes::from_static(b"open")).unwrap();
    settle(&client, &server);

    let mut running = session;
    let close = close_capsule(7, b"bye");
    complete(
        &ends,
        Data(nitori_call::DirectAccess(&close[..]))
            .encode_into(request.client.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    {
        let mut event = pin!(common::drive(
            &mut running.driver,
            running.reader.next_event()
        ));
        stays_pending(&ends, event.as_mut());
        assert_eq!(
            send(&mut sender, Bytes::new()),
            Err(SendHttpDatagramError::SendSideClosed)
        );
        send(&mut peer, Bytes::from_static(b"late")).unwrap();
        settle(&client, &server);
        for expected in [b"early".as_slice(), b"open"] {
            let Poll::Ready(Ok(Some(payload))) = poll(pin!(receive(&mut receiver))) else {
                panic!("lost a datagram queued before the close")
            };
            assert_eq!(bytes(payload), expected);
        }
        match poll(pin!(receive(&mut receiver))) {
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
    request
        .client
        .send
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
    let Ok(SessionEvent::Closed(received)) = complete(
        &ends,
        common::drive(&mut running.driver, running.reader.next_event()),
    ) else {
        panic!("expected the saved close after FIN")
    };
    assert_eq!(received.application_error_code(), 7);
    assert_eq!(received.application_error_message(), "bye");
    send(
        &mut next_client.session.datagram_sender().clone(),
        Bytes::from_static(b"new"),
    )
    .unwrap();
    let payload = complete(
        &ends,
        receive(&mut next_server.session.datagram_receiver().clone()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(bytes(payload), b"new");
}

#[test]
fn early_receivers_can_stop_and_discard_before_the_handshake_ends() {
    for status in [200, 403] {
        let Declared {
            client,
            server,
            local,
            remote,
        } = Declared::with_early_datagrams();
        let mut server_rx = remote.datagram_receiver().clone();
        let mut client_rx = local.datagram_receiver().clone();
        let mut at_server = pin!(receive(&mut server_rx));
        let mut at_client = pin!(receive(&mut client_rx));
        let client_signal = wait_for_transition(at_client.as_mut());
        remote.datagram_receiver().stop_receiving().unwrap();
        assert!(poll(at_server.as_mut()).is_pending());
        local.datagram_receiver().drain().unwrap();
        assert!(client_signal.0.load(Ordering::Relaxed));
        assert_eq!(poll(at_client), Poll::Ready(Ok(None)));
        for sender in [remote.datagram_sender(), local.datagram_sender()] {
            send(&mut sender.clone(), Bytes::from_static(b"after")).unwrap();
        }
        settle(&client, &server);
        assert!(poll(at_server.as_mut()).is_pending());
        let next = wait_for_transition(at_server.as_mut());
        let copies = [
            local.datagram_receiver().clone(),
            remote.datagram_receiver().clone(),
        ];
        let _remote = write_response(&[&client, &server], remote, response(status));
        assert!(next.0.load(Ordering::Relaxed));
        if status == 200 {
            let Poll::Ready(Ok(Some(first))) = poll(at_server) else {
                panic!("expected the early datagram")
            };
            assert_eq!(bytes(first), b"client");
        } else {
            assert_eq!(poll(at_server), Poll::Ready(Ok(None)));
        }
        let _local = read_response(&client, &server, local, status);
        for receiver in &copies {
            assert_eq!(
                poll(pin!(receive(&mut receiver.clone()))),
                Poll::Ready(Ok(None))
            );
        }
    }
}

/// The declared `session` neither keeps nor waits for datagrams, and sends none.
fn assert_without_datagrams(
    session: &hatate_connection_web_transport::SharedSession<common::Shared<Wt>>,
) {
    let received = poll(pin!(receive(&mut session.datagram_receiver().clone())));
    assert!(matches!(received, Poll::Ready(Ok(None))), "{received:?}");
    let sent = send(&mut session.datagram_sender().clone(), Bytes::new());
    assert!(matches!(sent, Err(SendHttpDatagramError::SendSideClosed)));
}

#[test]
fn a_fin_before_declaration_ends_the_session_and_discards_early_arrivals() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut request = request_streams(&client, &server, connect("/early"));
    let early = client.layer.open_bidirectional();
    early.send.write(&[0x40, 0x41, 0, b'x']);
    client
        .layer
        .send_datagram(Bytes::from_static(b"\x00early"))
        .unwrap();
    // It waits at the server before the side closes.
    settle(&client, &server);
    request
        .client
        .send
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
    let ended = complete(
        &ends,
        request
            .server
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    )
    .unwrap();
    assert!(ended.is_none());
    settle(&client, &server);
    let remote = Session::declare(request.server).unwrap();
    let shared = remote.share();
    assert_without_datagrams(&shared);
    assert_eq!(early.send.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(early.receive.reset_code(), Some(WT_SESSION_GONE));
    assert!(matches!(
        poll(pin!(shared.open_unidirectional())),
        Poll::Ready(Err(OpenError::Access {
            source: StreamAccessError::Ended { .. }
        }))
    ));
    assert!(matches!(
        poll(pin!(shared.open_bidirectional())),
        Poll::Ready(Err(OpenError::Access {
            source: StreamAccessError::Ended { .. }
        }))
    ));
    assert!(matches!(
        poll(pin!(shared.accept_unidirectional())),
        Poll::Ready(Err(StreamsEndedError))
    ));
    assert!(matches!(
        poll(pin!(shared.accept_bidirectional())),
        Poll::Ready(Err(StreamsEndedError))
    ));
    let next = request_streams(&client, &server, connect("/next"));
    let next = Session::declare(next.server).unwrap();
    assert!(matches!(
        complete(&ends, remote.write_response(response(200))),
        Err(ResponseError::Terminated {
            source: WriteResponseError::Inactive {
                source: TerminatedSessionError {
                    end: SessionEnd::ConnectClosed
                }
            }
        })
    ));
    let _running = crate::common::running(write_response(&ends, next, response(200)));
}

#[test]
fn a_response_that_failed_before_the_declaration_ends_the_datagrams() {
    for status in [103, 200] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let mut request = request_streams(&client, &server, connect("/early"));
        let early = client.layer.open_unidirectional();
        early.write(&[0x40, 0x54, 0, b'u']);
        client
            .layer
            .send_datagram(Bytes::from_static(b"\x00early"))
            .unwrap();
        settle(&client, &server);
        request
            .client
            .receive
            .take::<hatate_connection::Http>()
            .value
            .stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
        let head = HeadersFrame(response(status));
        let written = complete(
            &ends,
            head.encode_into(request.server.send.part_mut::<hatate_connection::Http>()),
        );
        assert!(matches!(
            written,
            Err(WriteRequestStreamError::Stream { .. })
        ));
        match Session::declare(request.server) {
            Ok(session) => {
                assert_eq!(status, 103);
                assert_without_datagrams(&session.share());
                assert_eq!(early.stopped(), Some(WT_SESSION_GONE));
                let streams = session.share();
                assert!(matches!(
                    poll(pin!(streams.accept_unidirectional())),
                    Poll::Ready(Err(StreamsEndedError))
                ));
            }
            Err(error) => {
                assert_eq!(status, 200);
                assert!(matches!(
                    error,
                    DeclareSessionError::FinalResponseReached { .. }
                ));
            }
        }
    }
}
