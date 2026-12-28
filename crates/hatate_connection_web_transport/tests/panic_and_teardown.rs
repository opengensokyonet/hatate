//! Operations on declared, established and rejected sessions report the
//! connection end without cascading panics.
mod common;

use std::pin::{Pin, pin};
use std::task::Poll;

use bytes::Bytes;
use common::{
    End, EstablishedPair, Wt, connect, default_pair, poll, read_response, receive, request_streams,
    response, send, settle, write_response,
};
use hatate_connection::{
    FinishRequestStreamError, ReadRequestStreamError, RequestStreamRole, SharedConnectionDriver,
    WriteRequestStreamError,
    driver_declarations::LocalSide,
    error::{ConnectionEnd, ConnectionEndedError},
    quic::QuicLayer as _,
    test_support::{closed_by_peer, closed_here},
};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_web_transport::{
    CloseSessionError, DeclareSessionError, FinishSessionError, NextEventError, RequestDrainError,
    Session, SessionEnd,
};
use hatate_wire::error_code::ErrorCode;
use iku_web_transport::{ApplicationErrorMessage, CloseSession};
use nitori_driver::need::Ref;

#[derive(Clone, Copy)]
enum EndKind {
    Closed,
    LayerEnded,
    DriverDropped,
    Panicked,
}

impl EndKind {
    fn trigger(self, pair: &EstablishedPair) -> ConnectionEnd {
        self.trigger_on(&pair.client, &pair.server)
    }

    fn trigger_on(self, target: &End<Wt>, other: &End<Wt>) -> ConnectionEnd {
        match self {
            Self::Closed => {
                target.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
                settle(target, other);
                ConnectionEnd::Closed {
                    code: ErrorCode::H3_NO_ERROR,
                }
            }
            Self::LayerEnded => {
                target.layer.close(ErrorCode::H3_NO_ERROR);
                settle(target, other);
                ConnectionEnd::LayerEnded {
                    end: closed_here(ErrorCode::H3_NO_ERROR),
                }
            }
            Self::DriverDropped => {
                let drv = SharedConnectionDriver::new(target.shared.clone());
                drop(drv);
                ConnectionEnd::DriverDropped
            }
            Self::Panicked => {
                let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    target.handle.lend_connection::<Ref<LocalSide>, (), _>(|_| {
                        panic!("boom on established webtransport connection");
                    });
                }));
                assert!(panicked.is_err());
                ConnectionEnd::Panicked
            }
        }
    }
}

#[test]
fn declare_and_session_methods_after_panic_never_cascade() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, connect("/wt"));
    let session = Session::declare(streams.client).unwrap();

    // Also keep a second extended CONNECT request to test Session::declare after panic.
    let second = request_streams(&client, &server, connect("/wt2"));

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.handle.lend_connection::<Ref<LocalSide>, (), _>(|_| {
            panic!("boom on webtransport connection");
        });
    }));
    assert!(panicked.is_err());
    assert_eq!(client.handle.end(), Some(ConnectionEnd::Panicked));

    // Session::declare on an ended/panicked connection returns ConnectionEnded(Panicked).
    match Session::declare(second.client) {
        Err(DeclareSessionError::ConnectionEnded { source, .. }) => {
            assert_eq!(
                source,
                ConnectionEndedError {
                    end: ConnectionEnd::Panicked
                }
            );
        }
        Ok(_) => panic!("expected ConnectionEnded(Panicked), got Ok(session)"),
        Err(other) => panic!("expected ConnectionEnded(Panicked), got {other:?}"),
    }

    // A driver panic ends datagrams even during the handshake.
    let mut session = pin!(session);
    assert_eq!(
        send(
            &mut session.datagram_sender().clone(),
            Bytes::from_static(b"hi")
        ),
        Err(SendHttpDatagramError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        })
    );
    assert!(matches!(
        poll(pin!(receive(&mut session.datagram_receiver().clone()))),
        Poll::Ready(Ok(None))
    ));
    session
        .as_mut()
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
}

/// Each operation gets a fresh session. A failed read or write ends it,
/// so a second operation would only observe its termination reason.
fn check_established<R: RequestStreamRole, P: RequestStreamRole>(
    after_end: impl Fn() -> (common::Running<R>, ConnectionEnd, common::Running<P>),
) {
    // Keep the peer alive while testing each failure. Letting its stream
    // ends drop would introduce a second reason for the operation to fail.
    let (session, expected_end, _peer) = after_end();
    let mut running = session;
    assert_eq!(
        poll(Pin::new(&mut running.driver)),
        Poll::Ready(SessionEnd::ReadFailed)
    );
    match poll(pin!(running.reader.next_event())) {
        Poll::Ready(Err(NextEventError::Read {
            source: ReadRequestStreamError::ConnectionEnded { source },
        })) => assert_eq!(source.end, expected_end),
        other => panic!("expected Read(ConnectionEnded({expected_end:?})), got {other:?}"),
    }

    // For a write, let the application take its turn before the driver
    // sees the connection end on the read side.
    let (session, expected_end, _peer) = after_end();
    let mut running = session;
    let close = CloseSession::new(0, ApplicationErrorMessage::default());
    match poll(pin!(running.writer.close(&close))) {
        Poll::Ready(Err(CloseSessionError::Write {
            source: WriteRequestStreamError::ConnectionEnded { source },
        })) => assert_eq!(source.end, expected_end),
        other => panic!("expected Write(ConnectionEnded({expected_end:?})), got {other:?}"),
    }
    assert_eq!(
        poll(Pin::new(&mut running.driver)),
        Poll::Ready(SessionEnd::WriteFailed)
    );

    let (session, expected_end, _peer) = after_end();
    let mut running = session;
    match poll(pin!(running.writer.request_drain())) {
        Poll::Ready(Err(RequestDrainError::Write {
            source: WriteRequestStreamError::ConnectionEnded { source },
        })) => assert_eq!(source.end, expected_end),
        other => panic!("expected Write(ConnectionEnded({expected_end:?})), got {other:?}"),
    }
    assert_eq!(
        poll(Pin::new(&mut running.driver)),
        Poll::Ready(SessionEnd::WriteFailed)
    );

    let (session, expected_end, _peer) = after_end();
    let mut running = session;
    check_finish(running.writer.finish(), expected_end);
    assert_eq!(
        poll(Pin::new(&mut running.driver)),
        Poll::Ready(SessionEnd::WriteFailed)
    );
}

fn check_finish(
    result: Result<(), FinishSessionError<hatate_connection::test_support::MemoryWriteError>>,
    expected_end: ConnectionEnd,
) {
    match result {
        Err(FinishSessionError::Finish {
            source:
                FinishRequestStreamError::ConnectionEnded {
                    source: ConnectionEndedError { end },
                },
        }) => assert_eq!(end, expected_end),
        other => panic!("expected Finish(ConnectionEnded({expected_end:?})), got {other:?}"),
    }
}

#[test]
fn established_session_preserves_state_and_reports_connection_end_across_all_end_modes() {
    for kind in [
        EndKind::Closed,
        EndKind::LayerEnded,
        EndKind::DriverDropped,
        EndKind::Panicked,
    ] {
        check_established(|| {
            let pair = EstablishedPair::new();
            let expected_end = kind.trigger(&pair);
            assert_eq!(pair.client.handle.end(), Some(expected_end.clone()));
            (pair.client_session, expected_end, pair.server_session)
        });
    }
}

#[test]
fn server_established_session_after_panic_preserves_state_via_writer_status() {
    check_established(|| {
        let pair = EstablishedPair::new();
        let expected_end = EndKind::Panicked.trigger_on(&pair.server, &pair.client);
        assert_eq!(pair.server.handle.end(), Some(expected_end.clone()));
        (pair.server_session, expected_end, pair.client_session)
    });
}

#[test]
fn rejected_session_after_closed_and_panicked_preserves_state_and_reports_outcomes() {
    for kind in [EndKind::Closed, EndKind::Panicked] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, connect("/wt"));
        let server_session = Session::declare(streams.server).unwrap();
        let client_session = Session::declare(streams.client).unwrap();
        let server_session = crate::common::rejected(
            write_response(&[&client, &server], server_session, response(404)),
            404,
        );
        let client_session =
            crate::common::rejected(read_response(&client, &server, client_session, 404), 404);

        let expected_client_end = kind.trigger_on(&client, &server);
        let expected_server_end = match kind {
            EndKind::Closed => ConnectionEnd::LayerEnded {
                end: closed_by_peer(ErrorCode::H3_NO_ERROR),
            },
            EndKind::Panicked => kind.trigger_on(&server, &client),
            EndKind::LayerEnded | EndKind::DriverDropped => unreachable!(),
        };

        check_rejected(client_session, kind, expected_client_end);
        check_rejected(server_session, kind, expected_server_end);
    }
}

fn check_rejected(
    mut session: hatate_connection_web_transport::RejectedSession<
        common::Shared<common::Wt>,
        impl RequestStreamRole,
    >,
    kind: EndKind,
    expected_end: ConnectionEnd,
) {
    if matches!(kind, EndKind::Panicked) {
        assert!(session.connect_stream().is_none());
    } else {
        assert!(session.connect_stream().is_some());
    }
    check_finish(session.finish(), expected_end);
}
