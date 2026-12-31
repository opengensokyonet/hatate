//! Run the connection driver just after it accepted the final response,
//! before the handshake future can return the session to its caller.
use super::*;
use crate::{FlowControlError, ResponseError, SessionState, connection::lend_sessions};
use hatate_connection::{ConnectionLoan, HeadersFrame, quic::StreamId};
use nitori_codec::EncodeInto as _;

#[derive(Clone)]
struct AtHandoff {
    shared: Connection,
    driver: Rc<RefCell<ConnectionDriver<Connection>>>,
    peer: MemoryLayer,
    armed: Rc<Cell<bool>>,
}

impl nitori_sync::MutState for AtHandoff {
    type State = ConnectionCore<Host>;
    fn with_mut<T>(&mut self, op: impl FnOnce(&mut Self::State) -> T) -> T {
        self.with(op)
    }
}

impl SharedState for AtHandoff {
    fn with<T>(&self, op: impl FnOnce(&mut Self::State) -> T) -> T {
        let out = self.shared.with(op);
        if self.armed.get() {
            let handle = ConnectionHandle::new(self.shared.clone()).unwrap();
            let established = lend_sessions(
                &handle,
                |loan| matches!(loan,ConnectionLoan::Live(s) if s.state(StreamId::new(VarInt::ZERO))==SessionState::Established),
            );
            if established {
                self.armed.set(false);
                // No unidirectional streams are permitted.
                let stream = self.peer.open_unidirectional();
                stream.write(&[0x40, 0x54, 0]);
                self.drive();
                assert_eq!(stream.stopped(), Some(WT_SESSION_GONE));
            }
        }
        out
    }
}

impl AtHandoff {
    fn drive(&self) {
        assert!(
            Pin::new(&mut *self.driver.borrow_mut())
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    fn complete<F: Future>(&self, future: F) -> F::Output {
        let mut future = pin!(future);
        for _ in 0..20 {
            if let Poll::Ready(result) = future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            {
                return result;
            }
            self.drive();
        }
        panic!("handshake stalled")
    }
}

#[test]
fn violation_after_establishment_before_driver_handoff() {
    use crate::{ReadResponseError, ResponseHeaders, WriteResponseError};
    for role in [Role::Client, Role::Server] {
        let (client, server) = memory_layers();
        let (local, peer) = if role == Role::Client {
            (client, server)
        } else {
            (server, client)
        };
        let mut config = crate::Config::enabled();
        config.settings.initial_max_data = Some(hatate_wire_web_transport::WtInitialMaxData::new(
            VarInt::from_u32(10),
        ));
        let shared = Rc::new(RefCell::new(
            ConnectionCore::<Host>::with_settings(
                local,
                role,
                ConnectionConfig::default(),
                hatate_connection::protocol::PartLocals(list![
                    (),
                    hatate_connection_extended_connect::Settings::enabled(),
                    hatate_connection_datagram::Config::enabled(),
                    config
                ]),
            )
            .unwrap(),
        ));
        let driver = Rc::new(RefCell::new(ConnectionDriver::new(shared.clone()).unwrap()));
        let state = AtHandoff {
            shared,
            driver,
            peer: peer.clone(),
            armed: Rc::default(),
        };
        let handle = ConnectionHandle::new(state.clone()).unwrap();
        let control = peer.open_unidirectional();
        control.write(&[
            0, 4, 12, 8, 1, 0x33, 1, 0xa0, 0xb8, 0x93, 0x3b, 1, 0x6b, 0x61, 10,
        ]);
        state.complete(handle.peer_settings(|_| ())).unwrap();
        let (stream, error) = if role == Role::Client {
            let mut request = state.complete(handle.open_request()).unwrap();
            state
                .complete(
                    HeadersFrame(crate::session::tests::connect())
                        .encode_into(request.send.part_mut::<Http>()),
                )
                .unwrap();
            let session = Session::declare(request).unwrap();
            let stream = peer.accept_bidirectional().unwrap();
            stream.send.write(&headers_frame(&[(":status", "200")]));
            state.armed.set(true);
            let Err(ResponseError::Terminated {
                source: ReadResponseError::Inactive { source },
            }) = state.complete(session.read_response::<ResponseHeaders>())
            else {
                panic!("expected a terminated read")
            };
            (stream, source)
        } else {
            let stream = peer.open_bidirectional();
            stream.send.write(&headers_frame(&[
                (":method", "CONNECT"),
                (":protocol", "webtransport-h3"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", "example.com"),
            ]));
            let mut request = state.complete(handle.accept_request()).unwrap();
            let head = state
                .complete(request.receive.part_mut::<Http>().next_frame::<Headers>())
                .unwrap();
            assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
            drop(head);
            let session = Session::declare(request).unwrap();
            let response = Headers {
                pseudo: PseudoHeaders::Response(WithIndexing {
                    value: StatusCode::new(200).unwrap(),
                    indexing: FieldIndexing::Allow,
                }),
                fields: FieldSection::new(),
            };
            state.armed.set(true);
            let Err(ResponseError::Terminated {
                source: WriteResponseError::Inactive { source },
            }) = state.complete(session.write_response(response))
            else {
                panic!("expected a terminated write")
            };
            (stream, source)
        };
        assert!(!state.armed.get());
        assert_eq!(
            error.end,
            SessionEnd::FlowControl {
                source: FlowControlError::StreamLimitExceeded
            }
        );
        assert_eq!(
            stream.receive.reset_code(),
            Some(WT_FLOW_CONTROL_ERROR),
            "{role:?}"
        );
        assert_eq!(
            stream.send.stopped(),
            Some(WT_FLOW_CONTROL_ERROR),
            "{role:?}"
        );
    }
}
