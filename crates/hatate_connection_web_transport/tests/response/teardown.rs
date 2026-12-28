//! End the driver at the first shared connection boundary where the whole
//! response is visible to the peer.
use std::{
    cell::Cell,
    pin::{Pin, pin},
    rc::Rc,
    task::Poll,
};

use bytes::Bytes;
use hatate_connection::{
    ConnectionDriver, ConnectionHandle, LayerChoices, RequestStreamFrame, SharedConnection,
    SharedConnectionDriver,
    error::ConnectionEnd,
    quic::DatagramLayer as _,
    test_support::{MemoryLayer, MemoryReceiveStream},
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{Session, SessionState};
use hatate_wire::error_code::ErrorCode;

use crate::common::{
    Shared, Wt, complete, default_pair, poll, receive, response, send, settle, wire_connect,
};
use crate::{Rig, SUCCESS, grant};

struct Response {
    peer: MemoryReceiveStream,
    seen: Cell<usize>,
}

#[derive(Clone)]
struct EndAfterResponse {
    shared: Shared<Wt>,
    response: Rc<Response>,
}

impl EndAfterResponse {
    fn observe(&self) {
        let start = self.response.seen.get();
        if start == SUCCESS.len() {
            return;
        }
        let bytes = self.response.peer.read_available();
        assert!(SUCCESS[start..].starts_with(&bytes));
        let end = start + bytes.len();
        self.response.seen.set(end);
        if end == SUCCESS.len() {
            // Borrow the underlying connection only while no operation holds it.
            drop(SharedConnectionDriver::new(self.shared.clone()));
        }
    }
}

impl SharedConnection for EndAfterResponse {
    type Choices = LayerChoices<MemoryLayer>;
    type Composition = Wt;

    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<Wt>) -> R) -> R {
        self.observe();
        let result = self.shared.with(op);
        self.observe();
        result
    }
}

#[test]
fn an_early_datagram_survives_driver_drop_as_soon_as_the_response_is_visible() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    settle(&client, &server);
    let stream = client.layer.open_bidirectional();
    stream.send.write(&wire_connect());
    let observed = Rc::new(Response {
        peer: stream.receive,
        seen: Cell::new(0),
    });
    let handle = ConnectionHandle::new(EndAfterResponse {
        shared: server.shared.clone(),
        response: observed.clone(),
    });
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
    let mut session = Session::declare(request).unwrap();
    let mut receiver = session.datagram_receiver().clone();
    client
        .layer
        .send_datagram(Bytes::from_static(b"\x00early"))
        .unwrap();
    settle(&client, &server);
    let mut early = receiver.clone();
    let mut incoming = pin!(receive(&mut early));
    assert!(poll(incoming.as_mut()).is_pending());

    assert!(matches!(
        poll(pin!(session.write_response(response(200)))),
        Poll::Ready(Ok(()))
    ));
    // Check the observation before any query through the wrapped connection.
    assert_eq!(observed.seen.get(), SUCCESS.len());
    assert_eq!(server.handle.end(), Some(ConnectionEnd::DriverDropped));
    assert_eq!(session.state(), SessionState::Established);
    assert_eq!(
        poll(incoming.as_mut()),
        Poll::Ready(Ok(Some(Bytes::from_static(b"early"))))
    );
    assert_eq!(poll(pin!(receive(&mut receiver))), Poll::Ready(Ok(None)));
}

#[test]
fn an_incomplete_success_is_not_establishment_when_the_driver_loses_its_state() {
    use hatate_connection::driver_declarations::LocalSide;
    use nitori_driver::need::Ref;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut rig = Rig::declared();
    rig.window.borrow_mut().remaining = SUCCESS.len() - 1;
    {
        let mut write = pin!(rig.session.write_response(response(200)));
        assert!(poll(write.as_mut()).is_pending());
        assert_eq!(rig.received.read_available(), &SUCCESS[..SUCCESS.len() - 1]);
    }
    let handle = ConnectionHandle::new(rig.driver.clone());
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        handle.lend_connection::<Ref<LocalSide>, (), _>(|_| panic!("lost the live driver"));
    }));
    assert!(unwound.is_err());
    assert_eq!(handle.end(), Some(ConnectionEnd::Panicked));
    assert_eq!(rig.session.state(), SessionState::Declared);
    let mut session = pin!(rig.session);
    session
        .as_mut()
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_eq!(session.state(), SessionState::Declared);
}

#[test]
fn normal_connection_end_preserves_only_the_queue_of_a_completed_success() {
    use hatate_connection_datagram::SendHttpDatagramError;

    for complete_response in [false, true] {
        let mut rig = Rig::declared();
        let handle = ConnectionHandle::new(rig.driver.clone());
        let mut sender = rig.session.datagram_sender().clone();
        let mut receiver = rig.session.datagram_receiver().clone();
        let mut early = receiver.clone();
        let mut incoming = pin!(receive(&mut early));
        rig.peer
            .send_datagram(Bytes::from_static(b"\x00early"))
            .unwrap();
        assert!(poll(Pin::new(&mut *rig.driver.borrow_mut())).is_pending());

        {
            let mut write = pin!(rig.session.write_response(response(200)));
            assert!(poll(write.as_mut()).is_pending());
            let last = SUCCESS.len() - 1;
            grant(&rig.window, last);
            assert!(poll(write.as_mut()).is_pending());
            assert_eq!(rig.received.read_available(), &SUCCESS[..last]);

            rig.peer
                .send_datagram(Bytes::from_static(b"\x00prefix"))
                .unwrap();
            assert!(poll(Pin::new(&mut *rig.driver.borrow_mut())).is_pending());
            assert!(poll(incoming.as_mut()).is_pending());
            send(&mut sender, Bytes::from_static(b"still open")).unwrap();

            if complete_response {
                grant(&rig.window, 1);
                assert!(matches!(poll(write.as_mut()), Poll::Ready(Ok(()))));
                assert_eq!(rig.received.read_available(), &SUCCESS[last..]);
            }

            // End the driver before dropping the suspended write or polling
            // the receiver again, so only the retained queue can supply it.
            handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            assert_eq!(
                poll(Pin::new(&mut *rig.driver.borrow_mut())),
                Poll::Ready(ConnectionEnd::Closed {
                    code: ErrorCode::H3_NO_ERROR
                })
            );
        }

        assert!(matches!(
            send(&mut sender, Bytes::new()),
            Err(SendHttpDatagramError::ConnectionEnded { .. })
        ));
        if complete_response {
            assert_eq!(rig.session.state(), SessionState::Established);
            assert_eq!(
                poll(incoming.as_mut()),
                Poll::Ready(Ok(Some(Bytes::from_static(b"early"))))
            );
            assert_eq!(
                poll(pin!(receive(&mut receiver))),
                Poll::Ready(Ok(Some(Bytes::from_static(b"prefix"))))
            );
        } else {
            assert_eq!(rig.session.state(), SessionState::Declared);
            assert_eq!(poll(incoming.as_mut()), Poll::Ready(Ok(None)));
        }
        assert_eq!(poll(pin!(receive(&mut receiver))), Poll::Ready(Ok(None)));
    }
}
