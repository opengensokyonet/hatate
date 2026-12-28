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
    Client, ConnectionConfig, ConnectionDriver, ConnectionHandle, HeadersFrame, Http, LayerChoices,
    PseudoHeaders, RequestStreamFrame, Server, SharedConnectionDriver,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_extended_connect::Headers;
use hatate_wire::Role;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    protocol::Protocol,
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

type Connection = Rc<RefCell<ConnectionDriver<Host>>>;

struct End {
    driver: RefCell<SharedConnectionDriver<Connection>>,
    handle: ConnectionHandle<Connection>,
}

impl End {
    fn new(layer: MemoryLayer, role: Role) -> Self {
        let shared = Rc::new(RefCell::new(ConnectionDriver::<Host>::with_settings(
            layer,
            role,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                hatate_connection_extended_connect::Settings::default(),
                hatate_connection_datagram::Config::default(),
                crate::Config::default(),
            ]),
        )));
        Self {
            driver: RefCell::new(SharedConnectionDriver::new(shared.clone())),
            handle: ConnectionHandle::new(shared),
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

fn connect() -> Headers {
    fn allow<T>(value: T) -> WithIndexing<T> {
        WithIndexing {
            value,
            indexing: FieldIndexing::Allow,
        }
    }
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Protocol::from_static("webtransport-h3").unwrap()),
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
fn a_direction_that_closes_ends_the_datagrams_of_a_declared_session_but_not_the_session() {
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
        woken.0.store(false, Ordering::Relaxed);

        close(session.as_mut(), code);
        assert!(woken.0.load(Ordering::Relaxed), "the receiver still waits");
        assert!(matches!(waiting.poll(cx), Poll::Ready(Ok(None))));
        assert!(matches!(
            sender.sync_send_unpin(Bytes::from_static(b"late"), ()),
            Err(SendError::Receiver {
                source: SendHttpDatagramError::SendSideClosed
            })
        ));

        // The session holds the other direction, and its place.
        assert_eq!(session.state(), SessionState::Declared);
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
