//! Session termination reaches queued, held and blocked streams even if the
//! application has not taken the final event yet.
mod common;

use std::{
    num::NonZeroUsize,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use common::{
    capsule, close_capsule, complete, data_frame, default_pair, poll, response, send, settle,
    wire_connect, write_response,
};
use hatate_connection::{
    RequestStreamFrame, SharedConnectionDriver, test_support::MemoryBidirectionalStream,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{NextEventError, Session, SessionEnd, SessionEvent};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_web_transport::{ApplicationErrorMessage, CloseSession};
use nitori_io::ReadChunkHostExt as _;
use sakuya_var_int::VarInt;

#[derive(Default)]
struct Notified(AtomicBool);

impl Wake for Notified {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Notified {
    fn register<F: Future>(future: std::pin::Pin<&mut F>) -> Arc<Self> {
        let signal = Arc::new(Self::default());
        let waker = Waker::from(signal.clone());
        assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
        assert!(!signal.0.load(Ordering::Relaxed));
        signal
    }
}

fn assert_gone(stream: &MemoryBidirectionalStream) {
    assert_eq!(stream.send.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(stream.receive.reset_code(), Some(WT_SESSION_GONE));
    assert_eq!(stream.receive.reliable_size(), Some(VarInt::ZERO));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Close,
    Malformed,
    ReadFailure,
    DriverDropped,
    AbandonRead,
    AbandonWrite,
    LocalClose,
    Teardown,
}

fn exercise(end: End) {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    settle(&client, &server);
    let connect = client.layer.open_bidirectional();
    connect.send.write(&wire_connect());
    let mut request = complete(&ends, server.handle.accept_request())
        .ok()
        .unwrap();
    assert!(matches!(
        complete(
            &ends,
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    let session = Session::declare(request).unwrap();
    let session = crate::common::running(write_response(&ends, session, response(200)));
    let streams = session.session.clone();
    let mut datagrams = session.session.datagram_sender().clone();
    let mut running = session;
    let mut driver = Some(running.driver);
    let _response = connect.receive.read_available();

    let held = client.layer.open_bidirectional();
    held.send.write(&[0x40, 0x41, 0]);
    let mut app = complete(&ends, streams.accept_bidirectional())
        .ok()
        .unwrap();
    let queued = client.layer.open_bidirectional();
    queued.send.write(&[0x40, 0x41, 0, b'q']);
    settle(&client, &server);
    assert_eq!(held.send.stopped(), None);
    assert_eq!(queued.send.stopped(), None);
    assert_eq!(queued.receive.reset_code(), None);

    server.layer.limit_bidirectional_streams(0);
    let mut opening = pin!(streams.open_bidirectional());
    let mut accepting = pin!(streams.accept_unidirectional());
    let mut reading = pin!(app.receive.read_chunk_unpin(NonZeroUsize::MIN));
    let opened = Notified::register(opening.as_mut());
    let accepted = Notified::register(accepting.as_mut());
    let read = Notified::register(reading.as_mut());

    match end {
        End::Close => {
            connect.send.write(&data_frame(&close_capsule(42, b"gone")));
            // Keep FIN back. The response FIN witnesses that the server read
            // the whole capsule, even though the event is not deliverable yet.
            // No reader task is advancing the session.
            assert!(poll(pin!(driver.as_mut().unwrap())).is_pending());
            assert!(poll(pin!(running.reader.next_event())).is_pending());
            assert!(connect.receive.finished());
            assert_eq!(connect.send.stopped(), None);
        }
        End::Malformed => {
            connect.send.write(&data_frame(&capsule(0x2843, &[0, 0])));
            assert_eq!(
                complete(&ends, driver.as_mut().unwrap()),
                SessionEnd::ReadFailed
            );
            assert!(matches!(
                complete(&ends, running.reader.next_event()),
                Err(NextEventError::CloseSessionTooShort)
            ));
            assert_eq!(
                connect.receive.reset_code(),
                Some(ErrorCode::H3_MESSAGE_ERROR)
            );
        }
        End::ReadFailure => {
            connect.send.fail_transport(ErrorCode::H3_INTERNAL_ERROR);
            assert_eq!(
                complete(&ends, driver.as_mut().unwrap()),
                SessionEnd::ReadFailed
            );
            assert!(matches!(
                complete(&ends, running.reader.next_event()),
                Err(NextEventError::Read { .. })
            ));
        }
        End::DriverDropped => {
            drop(driver.take());
            assert_eq!(
                running
                    .writer
                    .abort(ErrorCode::H3_REQUEST_CANCELLED)
                    .unwrap_err()
                    .end,
                SessionEnd::DriverDropped
            );
            assert_eq!(connect.receive.reset_code(), Some(WT_SESSION_GONE));
        }
        End::AbandonRead => {
            connect.send.write(&data_frame(&capsule(0x37, b"ok")));
            let Ok(SessionEvent::UninterpretedCapsuleReceived(capsule)) = complete(
                &ends,
                common::drive(driver.as_mut().unwrap(), running.reader.next_event()),
            ) else {
                panic!("the reader must take over the current capsule")
            };
            drop(capsule);
            assert_eq!(
                complete(&ends, driver.as_mut().unwrap()),
                SessionEnd::ReadCancelled
            );
            assert_eq!(connect.receive.reset_code(), Some(WT_SESSION_GONE));
        }
        End::AbandonWrite | End::LocalClose => {
            // A write is in progress. The closing capsule has only reached
            // the DATA header, but a further WT stream must already fail.
            connect.receive.limit_new_response(1);
            assert!(poll(pin!(driver.as_mut().unwrap())).is_pending());
            let close =
                CloseSession::new(6, ApplicationErrorMessage::new("end".to_owned()).unwrap());
            {
                let mut closing = pin!(running.writer.close(&close));
                assert!(poll(closing.as_mut()).is_pending());
                assert_eq!(connect.receive.read_available(), [0]);
                assert_gone(&held);
                assert_gone(&queued);
                assert!(matches!(
                    poll(pin!(streams.open_unidirectional())),
                    Poll::Ready(Err(_))
                ));
                assert!(send(&mut datagrams, bytes::Bytes::from_static(b"after")).is_err());
                if end == End::LocalClose {
                    connect.receive.grant_write(256);
                    complete(&ends, closing).unwrap();
                }
            }
            let expected = if end == End::LocalClose {
                SessionEnd::LocallyClosed
            } else {
                SessionEnd::WriteCancelled
            };
            if end == End::LocalClose {
                connect.send.end();
            }
            assert_eq!(complete(&ends, driver.as_mut().unwrap()), expected);
            assert_eq!(connect.receive.finished(), end == End::LocalClose);
            assert_eq!(
                connect.receive.reset_code(),
                (end == End::AbandonWrite).then_some(WT_SESSION_GONE)
            );
        }
        End::Teardown => drop(SharedConnectionDriver::new(server.shared.clone())),
    }

    assert!(opened.0.load(Ordering::Relaxed), "opening: {end:?}");
    assert!(accepted.0.load(Ordering::Relaxed), "accept: {end:?}");
    assert!(read.0.load(Ordering::Relaxed), "read: {end:?}");
    assert!(matches!(poll(opening.as_mut()), Poll::Ready(Err(_))));
    assert!(matches!(poll(accepting.as_mut()), Poll::Ready(Err(_))));
    assert!(matches!(poll(reading.as_mut()), Poll::Ready(Err(_))));
    if end != End::Teardown {
        // Once the entire layer has closed, QUIC may already refuse resets.
        assert_gone(&held);
        assert_gone(&queued);
    }
    server.layer.limit_bidirectional_streams(1);
    assert!(matches!(
        poll(pin!(streams.open_bidirectional())),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        poll(pin!(streams.open_unidirectional())),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        poll(pin!(streams.accept_unidirectional())),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        poll(pin!(streams.accept_bidirectional())),
        Poll::Ready(Err(_))
    ));
    assert!(client.layer.accept_bidirectional().is_none());

    if end == End::Close {
        connect.send.end();
        assert_eq!(
            complete(&ends, driver.as_mut().unwrap()),
            SessionEnd::PeerClosed
        );
        let Ok(SessionEvent::Closed(close)) = complete(&ends, running.reader.next_event()) else {
            panic!("expected the retained close after FIN")
        };
        assert_eq!(close.application_error_code(), 42);
        assert_eq!(close.application_error_message(), "gone");
    }
}

#[test]
fn a_complete_close_ends_streams_before_fin() {
    exercise(End::Close);
}

#[test]
fn a_malformed_close_ends_streams() {
    exercise(End::Malformed);
}

#[test]
fn connect_read_failure_ends_streams() {
    exercise(End::ReadFailure);
}

#[test]
fn teardown_wakes_every_pending_stream_operation() {
    exercise(End::Teardown);
}

#[test]
fn cancelling_a_held_read_write_or_the_session_driver_releases_all_streams() {
    for end in [End::AbandonRead, End::AbandonWrite, End::DriverDropped] {
        exercise(end);
    }
}

#[test]
fn a_partially_written_close_already_prevents_stream_activity() {
    exercise(End::LocalClose)
}
