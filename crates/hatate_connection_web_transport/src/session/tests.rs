//! A session closes one direction of its CONNECT stream before the other. What
//! the application can use of a declared session is settled by the first.
extern crate std;

use alloc::{boxed::Box, rc::Rc, sync::Arc, task::Wake};
use core::{
    cell::RefCell,
    pin::{Pin, pin},
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    Client, ConnectionConfig, ConnectionCore, ConnectionDriver, ConnectionHandle, HeadersFrame,
    Http, LayerChoices, PseudoHeaders, RequestStreamFrame, Server,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_extended_connect::Headers;
use hatate_wire::Role;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    token::Token,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_codec::EncodeInto as _;
use nitori_driver::nitori_hetero::{list::list, sum::Sum2};
use nitori_io::{calls::SendError, prelude::*};

use super::*;

struct Host;
hatate_connection::composition!(
    impl for Host: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        crate::Part,
    ]
);

type Connection = Rc<RefCell<ConnectionCore<Host>>>;

struct End {
    driver: RefCell<ConnectionDriver<Connection>>,
    handle: ConnectionHandle<Connection>,
}

impl End {
    fn new(layer: MemoryLayer, role: Role) -> Self {
        let shared = Rc::new(RefCell::new(
            ConnectionCore::<Host>::with_settings(
                layer,
                role,
                ConnectionConfig::default(),
                hatate_connection::protocol::PartLocals(list![
                    (),
                    hatate_connection_extended_connect::Settings::enabled(),
                    hatate_connection_datagram::Config::enabled(),
                    crate::Config::enabled(),
                ]),
            )
            .unwrap(),
        ));
        Self {
            driver: RefCell::new(ConnectionDriver::new(shared.clone()).unwrap()),
            handle: ConnectionHandle::new(shared).unwrap(),
        }
    }

    fn poll_driver(&self) {
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut *self.driver.borrow_mut())
                .poll(cx)
                .is_pending()
        );
    }
}

/// Polls `future` until it completes, with both connections in between.
fn complete<F: Future>(ends: &[End; 2], future: F) -> F::Output {
    let mut future = pin!(future);
    for _ in 0..50 {
        let cx = &mut Context::from_waker(Waker::noop());
        if let Poll::Ready(output) = future.as_mut().poll(cx) {
            return output;
        }
        ends.iter().for_each(End::poll_driver);
    }
    panic!("the operation did not complete");
}

pub(super) fn connect() -> Headers {
    fn allow<T>(value: T) -> WithIndexing<T> {
        WithIndexing {
            value,
            indexing: FieldIndexing::Allow,
        }
    }
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Token::from_static("webtransport-h3").unwrap()),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::from_static("/").unwrap()),
        })),
        fields: FieldSection::new(),
    }
}

/// A request for a session, at the client and at the server, which read it.
fn request(ends: &[End; 2]) -> (Request<Connection, Client>, Request<Connection, Server>) {
    let [client, server] = ends;
    complete(ends, client.handle.peer_settings(|_| ())).unwrap();
    let mut opened = complete(ends, client.handle.open_request()).unwrap();
    complete(
        ends,
        HeadersFrame(connect()).encode_into(opened.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    let mut accepted = complete(ends, server.handle.accept_request()).unwrap();
    let head = complete(
        ends,
        accepted
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
    (opened, accepted)
}

#[derive(Default)]
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn closing_either_direction_ends_pending_operations_but_keeps_the_cleanup_slot() {
    type Close = fn(Pin<&mut Session<Connection, Server>>, ErrorCode);
    let code = ErrorCode::H3_REQUEST_CANCELLED;
    let closes: [Close; 2] = [
        |session, code| session.project().writer.reset(code),
        |session, code| session.project().reader.stop(code),
    ];
    for close in closes {
        let (client, server) = memory_layers();
        let ends = [
            End::new(client, Role::Client),
            End::new(server, Role::Server),
        ];
        let (opened, accepted) = request(&ends);
        let local = Session::declare(opened).unwrap();
        let mut session = Box::pin(Session::declare(accepted).unwrap());
        local
            .datagram_sender()
            .clone()
            .sync_send_unpin(Bytes::from_static(b"early"), ())
            .unwrap();
        for _ in 0..5 {
            ends.iter().for_each(End::poll_driver);
        }
        let mut receiver = session.datagram_receiver().clone();
        let mut sender = session.datagram_sender().clone();
        let mut waiting = pin!(receiver.receive_item_unpin());
        let woken = Arc::<Woken>::default();
        let waker = Waker::from(woken.clone());
        let cx = &mut Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(cx).is_pending());
        let shared = session.share();
        let mut uni = pin!(shared.accept_unidirectional());
        let mut bi = pin!(shared.accept_bidirectional());
        let uni_woken = Arc::<Woken>::default();
        let bi_woken = Arc::<Woken>::default();
        let uni_waker = Waker::from(uni_woken.clone());
        let bi_waker = Waker::from(bi_woken.clone());
        assert!(
            uni.as_mut()
                .poll(&mut Context::from_waker(&uni_waker))
                .is_pending()
        );
        assert!(
            bi.as_mut()
                .poll(&mut Context::from_waker(&bi_waker))
                .is_pending()
        );
        woken.0.store(false, Ordering::Relaxed);

        close(session.as_mut(), code);
        assert!(woken.0.load(Ordering::Relaxed), "the receiver still waits");
        assert!(matches!(waiting.poll(cx), Poll::Ready(Ok(None))));
        assert!(uni_woken.0.load(Ordering::Relaxed));
        assert!(bi_woken.0.load(Ordering::Relaxed));
        assert!(matches!(
            uni.poll(cx),
            Poll::Ready(Err(crate::StreamsEndedError))
        ));
        assert!(matches!(
            bi.poll(cx),
            Poll::Ready(Err(crate::StreamsEndedError))
        ));
        assert!(matches!(
            sender.sync_send_unpin(Bytes::from_static(b"late"), ()),
            Err(SendError::Receiver {
                source: SendHttpDatagramError::SendSideClosed
            })
        ));

        // The session holds the other direction, and its place.
        assert_eq!(session.phase, SessionState::Declared);
        let (_opened, accepted) = request(&ends);
        assert!(matches!(
            Session::declare(accepted),
            Err(DeclareSessionError::ExcessiveSession)
        ));
        drop(session);
        let (_opened, accepted) = request(&ends);
        assert!(Session::declare(accepted).is_ok());
    }
}

#[test]
fn success_cannot_establish_a_session_after_connect_closed() {
    for server_read_fin in [true, false] {
        let (client, server) = memory_layers();
        let ends = [
            End::new(client, Role::Client),
            End::new(server, Role::Server),
        ];
        let (opened, accepted) = request(&ends);
        let mut local = Session::declare(opened).unwrap();
        let mut remote = Session::declare(accepted).unwrap();
        local.writer.finish().unwrap();
        let accepts = Headers {
            pseudo: PseudoHeaders::Response(WithIndexing {
                value: iku_semantics::status::StatusCode::new(200).unwrap(),
                indexing: FieldIndexing::Allow,
            }),
            fields: FieldSection::new(),
        };
        if server_read_fin {
            let reader = remote.reader.reader.as_mut().unwrap();
            assert!(
                complete(&ends, reader.next_frame::<Headers>())
                    .unwrap()
                    .is_none()
            );
            assert!(matches!(
                complete(&ends, remote.write_response(accepts)),
                Err(ResponseError::Terminated {
                    source: WriteResponseError::Inactive {
                        source: TerminatedSessionError {
                            end: SessionEnd::ConnectClosed
                        }
                    }
                })
            ));
            drop(local);
        } else {
            // Only the client knows about FIN. The server can still accept,
            // but reading its 200 must not establish the local session.
            let Handshake::Established(_remote) =
                complete(&ends, remote.write_response(accepts)).unwrap()
            else {
                panic!("expected server acceptance")
            };
            assert!(matches!(
                complete(&ends, local.read_response::<ResponseHeaders>()),
                Err(ResponseError::Terminated {
                    source: ReadResponseError::Inactive {
                        source: TerminatedSessionError {
                            end: SessionEnd::ConnectClosed
                        }
                    }
                })
            ));
        }
        let (opened, accepted) = request(&ends);
        let _client = Session::declare(opened).unwrap();
        let _server = Session::declare(accepted).unwrap();
    }
}
