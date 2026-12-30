//! Tests for HTTP Datagrams outside retention (`StreamDatagramsRemains`),
//! `DriverDropped` draining, and panic teardown without cascading panics.

use std::{
    cell::RefCell,
    future::Future,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::{Buf, Bytes};
use hatate_connection::{
    Client, ConnectionConfig, ConnectionDriver, ConnectionHandle, HeadersFrame, Http, LayerChoices,
    PseudoHeaders, ReceiveEnd, Removed, SendEnd, Server, SharedConnectionDriver,
    driver_declarations::LocalSide,
    error::{ConnectionEnd, ConnectionEndedError},
    quic::BidirectionalStream,
    test_support::{MemoryLayer, MemoryLayerError, memory_layers},
};
use hatate_connection_datagram::{
    Config, DatagramLimitsAccess as _, DatagramLimitsError, DatagramReceiver, DatagramSender,
    HttpDatagramControl as _, NoDatagramSemanticsError, Part, SendHttpDatagramError,
    StreamDatagramsRemains,
};
use hatate_connection_extended_connect::Headers;
use hatate_wire::{Role, error_code::ErrorCode};
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    status::StatusCode,
    token::Token,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_codec::EncodeInto as _;
use nitori_driver::{
    need::Ref,
    nitori_hetero::{List, list::list, sum::Sum2},
};
use nitori_io::{calls::SendError, prelude::*};

struct Datagrams;
hatate_connection::composition!(
    impl for Datagrams: LayerChoices<MemoryLayer>,
    [Http, hatate_connection_extended_connect::Part, Part]
);

type Shared = Rc<RefCell<ConnectionDriver<Datagrams>>>;

struct CountingWaker(AtomicUsize);

impl CountingWaker {
    fn woken(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Arc<CountingWaker>, Waker) {
    let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
    (counter.clone(), Waker::from(counter))
}

fn marked<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// An extended CONNECT for a protocol that no configuration lists: whether it
/// has datagram semantics is open until the application uses or forbids its
/// datagrams.
fn connect_request() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: marked(Token::from_static("unlisted").unwrap()),
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(Authority::new(b"example.com").unwrap())),
            path: marked(PathAndQuery::from_static("/").unwrap()),
        })),
        fields: FieldSection::new(),
    }
}

type Receive<R> = ReceiveEnd<Shared, R>;
type Send<R> = SendEnd<Shared, R>;

fn poll<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// The client opens a request stream and sends [`connect_request`].
fn open(client: &ConnectionHandle<Shared>) -> (Receive<Client>, Send<Client>) {
    let Poll::Ready(Ok(BidirectionalStream { receive, mut send })) = poll(client.open_request())
    else {
        panic!("client opens request");
    };
    assert!(matches!(
        poll(
            HeadersFrame(connect_request()).encode_into(send.part_mut::<hatate_connection::Http>())
        ),
        Poll::Ready(Ok(()))
    ));
    (receive, send)
}

fn accept(server: &ConnectionHandle<Shared>) -> (Receive<Server>, Send<Server>) {
    let Poll::Ready(Ok(BidirectionalStream { receive, send })) = poll(server.accept_request())
    else {
        panic!("server accepts request");
    };
    (receive, send)
}

fn send(
    sender: &mut DatagramSender<Shared>,
    payload: &'static [u8],
) -> Result<(), SendHttpDatagramError<MemoryLayerError>> {
    match sender.sync_send_unpin(Bytes::from_static(payload), ()) {
        Ok(()) => Ok(()),
        Err(SendError::Receiver { source }) => Err(source),
        Err(other) => panic!("a sender does not wait: {other:?}"),
    }
}

async fn receive(
    receiver: &mut DatagramReceiver<Shared>,
) -> Result<Option<Bytes>, NoDatagramSemanticsError> {
    let received = receiver.receive_item_unpin().await?;
    Ok(received.map(|datagram| datagram.value))
}

fn payload_bytes(mut received: Bytes) -> Vec<u8> {
    let mut out = vec![0; received.remaining()];
    received.copy_to_slice(&mut out);
    out
}

fn setup_pair() -> (
    Shared,
    ConnectionHandle<Shared>,
    Shared,
    ConnectionHandle<Shared>,
) {
    let (client_layer, server_layer) = memory_layers();
    let client_shared = Rc::new(RefCell::new(
        ConnectionDriver::<Datagrams>::with_settings(
            client_layer,
            Role::Client,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                hatate_connection_extended_connect::Settings::enabled(),
                Config::enabled()
            ]),
        )
        .unwrap(),
    ));
    let server_shared = Rc::new(RefCell::new(
        ConnectionDriver::<Datagrams>::with_settings(
            server_layer,
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                hatate_connection_extended_connect::Settings::enabled(),
                Config::enabled()
            ]),
        )
        .unwrap(),
    ));
    let client = ConnectionHandle::new(client_shared.clone());
    let server = ConnectionHandle::new(server_shared.clone());
    settle(&client_shared, &server_shared);
    (client_shared, client, server_shared, server)
}

fn settle(client: &Shared, server: &Shared) {
    let (mut c_done, mut s_done) = (false, false);
    for _ in 0..20 {
        if !c_done
            && Pin::new(&mut *client.borrow_mut())
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        {
            c_done = true;
        }
        if !s_done
            && Pin::new(&mut *server.borrow_mut())
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        {
            s_done = true;
        }
        if c_done && s_done {
            break;
        }
    }
}

#[test]
fn queued_datagrams_drain_after_clean_close_and_driver_dropped() {
    for driver_dropped in [false, true] {
        let (client_shared, client, server_shared, server) = setup_pair();

        let (mut client_receive, _client_send) = open(&client);
        settle(&client_shared, &server_shared);
        let (_server_receive, mut server_send) = accept(&server);

        let mut receiver = client_receive
            .part_mut::<hatate_connection_datagram::Part>()
            .share_receiver();
        let mut sender = server_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender();
        send(&mut sender, b"first").unwrap();
        send(&mut sender, b"second").unwrap();
        settle(&client_shared, &server_shared);

        if driver_dropped {
            let drv = SharedConnectionDriver::new(client_shared.clone());
            drop(drv);
            assert_eq!(client.end(), Some(ConnectionEnd::DriverDropped));
        } else {
            client.close(ErrorCode::H3_NO_ERROR).unwrap();
            settle(&client_shared, &server_shared);
            assert_eq!(
                client.end(),
                Some(ConnectionEnd::Closed {
                    code: ErrorCode::H3_NO_ERROR
                })
            );
        }

        // Retained outside the tree: both queued datagrams drain in order, then None.
        let mut cloned = receiver.clone();
        let Poll::Ready(Ok(Some(one))) = poll(receive(&mut receiver)) else {
            panic!("first datagram retained");
        };
        assert_eq!(payload_bytes(one), b"first");
        let Poll::Ready(Ok(Some(two))) = poll(receive(&mut cloned)) else {
            panic!("second datagram retained");
        };
        assert_eq!(payload_bytes(two), b"second");
        assert!(matches!(
            poll(receive(&mut receiver)),
            Poll::Ready(Ok(None))
        ));
        drop(cloned);
        drop(receiver);
    }
}

#[test]
fn panic_teardown_wakes_receiver_and_returns_structured_errors_without_cascading() {
    let (client_shared, client, server_shared, server) = setup_pair();

    let (mut client_receive, mut client_send) = open(&client);
    settle(&client_shared, &server_shared);

    let mut sender = client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut receiver = client_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let (rx_woken, rx_waker) = counting_waker();
    let mut rx_fut = pin!(receive(&mut receiver));
    assert!(
        rx_fut
            .as_mut()
            .poll(&mut Context::from_waker(&rx_waker))
            .is_pending()
    );

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.lend_connection::<Ref<LocalSide>, (), _>(|_| {
            panic!("panic during datagram connection");
        });
    }));
    assert!(panicked.is_err());

    // Trigger teardown via handle.end(); StreamDatagrams::drop wakes waiting receiver!
    assert_eq!(client.end(), Some(ConnectionEnd::Panicked));
    assert!(rx_woken.woken() >= 1);
    assert!(matches!(
        rx_fut.as_mut().poll(&mut Context::from_waker(&rx_waker)),
        Poll::Ready(Ok(None))
    ));

    assert_eq!(
        send(&mut sender, b"after-panic"),
        Err(SendHttpDatagramError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        })
    );

    // Taking new sender/receiver after panic teardown does not panic either.
    let mut late_sender = client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut late_receiver = client_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    assert_eq!(
        late_sender.limits(),
        Err(DatagramLimitsError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        })
    );
    assert_eq!(
        send(&mut late_sender, b"late"),
        Err(SendHttpDatagramError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        })
    );
    assert!(matches!(
        poll(receive(&mut late_receiver)),
        Poll::Ready(Ok(None))
    ));
    let _ = server;
}

#[test]
fn receiving_end_held_without_a_receiver_retains_queued_datagrams_after_clean_teardown() {
    for driver_dropped in [false, true] {
        let (client_shared, client, server_shared, server) = setup_pair();

        let (mut client_receive, client_send) = open(&client);
        settle(&client_shared, &server_shared);
        let (_server_receive, mut server_send) = accept(&server);

        // The server sends datagrams before the client has a receiver, so at
        // teardown the complete end has the only component that receives them.
        client_send
            .part::<hatate_connection_datagram::Part>()
            .move_to_stream_queue()
            .unwrap();
        let mut sender = server_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender();
        send(&mut sender, b"queued-1").unwrap();
        send(&mut sender, b"queued-2").unwrap();
        settle(&client_shared, &server_shared);

        if driver_dropped {
            let drv = SharedConnectionDriver::new(client_shared.clone());
            drop(drv);
            assert_eq!(client.end(), Some(ConnectionEnd::DriverDropped));
        } else {
            client.close(ErrorCode::H3_NO_ERROR).unwrap();
            settle(&client_shared, &server_shared);
            assert_eq!(
                client.end(),
                Some(ConnectionEnd::Closed {
                    code: ErrorCode::H3_NO_ERROR
                })
            );
        }

        // A receiver made after teardown still drains the retained queue.
        let mut receiver = client_receive
            .part_mut::<hatate_connection_datagram::Part>()
            .share_receiver();
        let Poll::Ready(Ok(Some(one))) = poll(receive(&mut receiver)) else {
            panic!("expected first retained datagram");
        };
        assert_eq!(payload_bytes(one), b"queued-1");
        let Poll::Ready(Ok(Some(two))) = poll(receive(&mut receiver)) else {
            panic!("expected second retained datagram");
        };
        assert_eq!(payload_bytes(two), b"queued-2");
        assert!(matches!(
            poll(receive(&mut receiver)),
            Poll::Ready(Ok(None))
        ));
    }
}

#[test]
fn record_of_no_semantics_is_reclaimed_after_the_end_once_the_ends_and_components_are_released() {
    let (client_shared, client, server_shared, server) = setup_pair();

    let (_client_receive, _client_send) = open(&client);
    settle(&client_shared, &server_shared);

    let (mut server_receive, mut server_send) = accept(&server);

    // The final response leaves the decision to the application.
    let response = Headers {
        pseudo: PseudoHeaders::Response(marked(StatusCode::new(200).unwrap())),
        fields: FieldSection::new(),
    };
    let mut writer = server_send.part_mut::<hatate_connection::Http>();
    assert!(matches!(
        poll(HeadersFrame(response).encode_into(&mut writer)),
        Poll::Ready(Ok(()))
    ));

    server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    server.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client_shared, &server_shared);
    assert_eq!(
        server.end(),
        Some(ConnectionEnd::Closed {
            code: ErrorCode::H3_NO_ERROR
        })
    );

    // While the ends are held, the request still has no datagram semantics.
    assert!(matches!(
        poll(
            server_receive
                .part_mut::<hatate_connection_datagram::Part>()
                .receive_item_unpin()
        ),
        Poll::Ready(Err(NoDatagramSemanticsError))
    ));
    assert!(!nothing_is_kept(&server));

    // The record outlasts the stream for as long as a component is held.
    let Removed {
        value: receiving,
        rest: reading,
    } = server_receive.take::<hatate_connection_datagram::Part>();
    let Removed {
        value: sending,
        rest: writing,
    } = server_send.take::<hatate_connection_datagram::Part>();
    drop((reading, writing));
    assert!(!nothing_is_kept(&server));
    drop(receiving);
    assert!(!nothing_is_kept(&server));
    drop(sending);
    assert!(nothing_is_kept(&server));
}

/// Whether the connection, which ended, keeps nothing of the datagrams of its
/// requests.
fn nothing_is_kept(connection: &ConnectionHandle<Shared>) -> bool {
    connection.lend_connection::<List![], StreamDatagramsRemains<MemoryLayer>, _>(|loan| match loan
    {
        hatate_connection::ConnectionLoan::Ended(ended) => ended.kept.is_empty(),
        hatate_connection::ConnectionLoan::Live(_) => panic!("expected ended connection"),
    })
}
