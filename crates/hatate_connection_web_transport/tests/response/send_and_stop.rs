//! A sender racing the end of the session cannot hand new bytes
//! to QUIC after that end. Stop between connection operations.
use crate::common::{
    self, Shared, Wt, complete, default_pair, poll, response, send, settle, wire_connect,
};
use crate::{Rig, SUCCESS, grant};
use bytes::Bytes;
use hatate_connection::{
    ConnectionCore, ConnectionHandle, RequestStreamFrame, Server, quic::DatagramLayer as _,
    test_support::MemoryLayer,
};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{Session, SessionEnd};
use hatate_wire::error_code::ErrorCode;

use std::{
    cell::{Cell, RefCell},
    pin::pin,
    rc::{Rc, Weak},
    task::Poll,
};
#[derive(Clone)]
struct InOrder {
    shared: Shared<Wt>,
    observer: Weak<Observer>,
}
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
type ServerSession = hatate_connection_web_transport::RunningSession<
    InOrder,
    Server,
    hatate_connection_web_transport::LocalSession<InOrder, Server>,
>;
#[derive(Default)]
struct PayloadState {
    borrowed: AtomicBool,
    released: AtomicUsize,
}

struct Input(Arc<PayloadState>);
impl AsRef<[u8]> for Input {
    fn as_ref(&self) -> &[u8] {
        b"earlier"
    }
}
impl Drop for Input {
    fn drop(&mut self) {
        assert!(!self.0.borrowed.load(Ordering::Relaxed));
        self.0.released.fetch_add(1, Ordering::Relaxed);
    }
}
struct Observer {
    state: Arc<PayloadState>,
    running: RefCell<Option<ServerSession>>,
    submitted: Cell<bool>,
    peer: MemoryLayer,
}
impl nitori_sync::MutState for InOrder {
    type State = ConnectionCore<Wt>;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl nitori_sync::SharedState for InOrder {
    fn with<T>(&self, op: impl FnOnce(&mut ConnectionCore<Wt>) -> T) -> T {
        let observed = self.observer.upgrade();
        if let Some(watch) = &observed {
            assert!(!watch.state.borrowed.swap(true, Ordering::Relaxed));
        }
        let result = nitori_sync::SharedState::with(&self.shared, op);
        if let Some(observer) = observed {
            observer.state.borrowed.store(false, Ordering::Relaxed);
            let pending = observer.running.take();
            if let Some(session) = pending {
                // The connection is not borrowed. The peer can see a
                // datagram as soon as our sender hands one to this layer.
                if let Poll::Ready(Ok(d)) = poll(pin!(observer.peer.receive_datagram())) {
                    assert_eq!(&d.value[..], b"\0earlier");
                    observer.submitted.set(true);
                }
                pin!(session)
                    .as_mut()
                    .writer
                    .abort(ErrorCode::H3_REQUEST_CANCELLED)
                    .unwrap();
            }
        }
        result
    }
}

#[test]
fn ending_the_session_after_the_senders_loan_leaves_no_submission_outstanding() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    settle(&client, &server);
    let stream = client.layer.open_bidirectional();
    stream.send.write(&wire_connect());
    let observer = Rc::new(Observer {
        state: Arc::default(),
        running: RefCell::default(),
        submitted: Cell::new(false),
        peer: client.layer.clone(),
    });
    let handle = ConnectionHandle::new(InOrder {
        shared: server.shared.clone(),
        observer: Rc::downgrade(&observer),
    })
    .unwrap();
    let mut request = complete(&ends, handle.accept_request()).unwrap();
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
    let session =
        crate::common::running(complete(&ends, session.write_response(response(200))).unwrap());
    let mut sender = session.session.datagram_sender().clone();
    observer.running.replace(Some(session));
    send(
        &mut sender,
        Bytes::from_owner(Input(observer.state.clone())),
    )
    .unwrap();
    assert_eq!(observer.state.released.load(Ordering::Relaxed), 1);
    assert!(observer.running.borrow().is_none());
    assert!(
        observer.submitted.get(),
        "the sender returned success but QUIC had not received the datagram when the session ended"
    );
    assert_eq!(
        send(
            &mut sender,
            Bytes::from_owner(Input(observer.state.clone()))
        ),
        Err(SendHttpDatagramError::SendSideClosed)
    );
    assert_eq!(observer.state.released.load(Ordering::Relaxed), 2);
    assert!(poll(pin!(client.layer.receive_datagram())).is_pending());
}

#[test]
fn closing_disables_old_senders_once_the_first_byte_is_written() {
    use hatate_wire_web_transport::WT_SESSION_GONE;
    use iku_web_transport::{ApplicationErrorMessage, CloseSession};

    #[derive(Clone, Copy)]
    enum Outcome {
        CancelBeforeFirstByte,
        CancelInsideCapsule,
        Complete,
    }

    let close = CloseSession::new(7, ApplicationErrorMessage::new("bye".to_owned()).unwrap());
    let expected = common::data_frame(&common::close_capsule(7, b"bye"));
    for outcome in [
        Outcome::CancelBeforeFirstByte,
        Outcome::CancelInsideCapsule,
        Outcome::Complete,
    ] {
        let rig = Rig::declared();
        let early = rig.session.datagram_sender().clone();
        let early_copy = early.clone();
        let rig = rig.establish();
        assert_eq!(rig.received.read_available(), SUCCESS);
        let sender = rig.session.session.datagram_sender().clone();
        let senders = [early, early_copy, sender.clone(), sender];
        for sender in &senders {
            send(&mut sender.clone(), Bytes::from_static(b"before")).unwrap();
            // The first client request has Quarter Stream ID zero.
            let Poll::Ready(Ok(before)) = poll(pin!(rig.peer.receive_datagram())) else {
                panic!("expected the datagram sent before close")
            };
            assert_eq!(&before.value[..], b"\x00before");
        }

        let assert_stopped = || {
            for sender in &senders {
                assert_eq!(
                    send(&mut sender.clone(), Bytes::from_static(b"late")),
                    Err(SendHttpDatagramError::SendSideClosed)
                );
            }
            assert!(poll(pin!(rig.peer.receive_datagram())).is_pending());
        };

        let mut running = rig.session;
        let mut driver = pin!(running.driver);
        assert!(poll(driver.as_mut()).is_pending());
        let mut written = Vec::new();
        {
            let mut closing = pin!(running.writer.close(&close));
            assert!(poll(closing.as_mut()).is_pending());
            assert!(rig.window.borrow().waiting.is_some());
            assert!(rig.received.read_available().is_empty());
            assert!(poll(driver.as_mut()).is_pending());

            if !matches!(outcome, Outcome::CancelBeforeFirstByte) {
                // The DATA header and part of the WT_CLOSE_SESSION capsule.
                grant(&rig.window, 4);
                assert!(poll(closing.as_mut()).is_pending());
                assert!(rig.window.borrow().waiting.is_some());
                written.extend(rig.received.read_available());
                assert_eq!(written, &expected[..4]);
                assert_stopped();
                assert!(poll(driver.as_mut()).is_pending());
            }
            if matches!(outcome, Outcome::Complete) {
                grant(&rig.window, expected.len() - written.len());
                assert!(matches!(poll(closing.as_mut()), Poll::Ready(Ok(()))));
            }
        }

        if matches!(outcome, Outcome::CancelBeforeFirstByte) {
            assert!(poll(driver.as_mut()).is_pending());
            assert_eq!(rig.received.reset_code(), None);
            continue;
        }
        let expected_end = match outcome {
            Outcome::Complete => SessionEnd::LocallyClosed,
            Outcome::CancelBeforeFirstByte | Outcome::CancelInsideCapsule => {
                SessionEnd::WriteCancelled
            }
        };
        if matches!(outcome, Outcome::Complete) {
            assert!(poll(driver.as_mut()).is_pending());
            assert_stopped();
            rig.request.end();
        }
        assert_eq!(poll(driver.as_mut()), Poll::Ready(expected_end));
        assert_stopped();
        // After a close, the driver waits for the peer instead.
        let stopped = !matches!(outcome, Outcome::Complete);
        assert_eq!(rig.request.stopped(), stopped.then_some(WT_SESSION_GONE));
        match outcome {
            Outcome::Complete => {
                written.extend(rig.received.read_available());
                assert_eq!(written, expected);
                assert!(rig.received.finished());
                assert_eq!(rig.received.reset_code(), None);
            }
            Outcome::CancelBeforeFirstByte | Outcome::CancelInsideCapsule => {
                assert!(rig.received.read_available().is_empty());
                assert!(!rig.received.finished());
                assert_eq!(rig.received.reset_code(), Some(WT_SESSION_GONE));
            }
        }
    }
}
