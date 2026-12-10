//! The two ends of a request stream a handle gives, between a client and a
//! server on in-memory layers.
use alloc::{boxed::Box, rc::Rc, vec, vec::Vec};
use core::{
    cell::RefCell,
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use iku_semantics::{field::FieldSection, method::Method, status::StatusCode};
use iku_uri::{Authority, PathAndQuery, Scheme};
use sakuya_var_int::VarInt;

use crate::{
    AcceptRequestError, ConnectionDriver, ConnectionHandle, Headers, LayerChoices,
    OpenRequestError, PseudoHeaders, RequestPseudoHeaders, RequestStreamFrame,
    ResponsePseudoHeaders, SharedConnectionDriver,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, FrameOrderError},
    test_support::{MemoryLayer, memory_layers},
};

type Shared = Rc<RefCell<ConnectionDriver<LayerChoices<MemoryLayer>>>>;
type Handle = ConnectionHandle<Shared>;

/// One endpoint: its handle, and the future that drives it.
struct Side {
    handle: Handle,
    driver: SharedConnectionDriver<Shared>,
}

impl Side {
    fn new(layer: MemoryLayer, role: Role) -> Self {
        let shared = Rc::new(RefCell::new(ConnectionDriver::new(layer, role)));
        Self {
            handle: ConnectionHandle::new(shared.clone()),
            driver: SharedConnectionDriver::new(shared),
        }
    }

    fn poll(&mut self) {
        let _ = Pin::new(&mut self.driver).poll(&mut Context::from_waker(Waker::noop()));
    }
}

struct Pair {
    client: Side,
    server: Side,
    /// The layers, to play a peer by hand.
    layers: (MemoryLayer, MemoryLayer),
}

fn pair() -> Pair {
    let (client, server) = memory_layers();
    Pair {
        client: Side::new(client.clone(), Role::Client),
        server: Side::new(server.clone(), Role::Server),
        layers: (client, server),
    }
}

type Task<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

impl Pair {
    /// Polls the connections and the tasks in turn until the tasks are done.
    fn run(&mut self, mut tasks: Vec<Task<'_>>) {
        for _ in 0..300 {
            self.client.poll();
            self.server.poll();
            tasks.retain_mut(|task| {
                task.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            });
            if tasks.is_empty() {
                return;
            }
        }
        panic!("{} tasks are stuck", tasks.len());
    }
}

fn request(method: Method, content_length: Option<&'static str>) -> Headers {
    let mut fields = FieldSection::new();
    if let Some(length) = content_length {
        fields.append(iku_semantics::field::FieldLine::with_default_indexing(
            iku_semantics::field::FieldName::from_static("content-length").unwrap(),
            iku_semantics::field::FieldValue::from_static(length).unwrap(),
        ));
    }
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method,
            scheme: Scheme::HTTPS,
            authority: Some(Authority::new(&b"example.com"[..]).unwrap()),
            path: PathAndQuery::from_static("/index").unwrap(),
        }),
        fields,
    }
}

fn response(status: u16, content_length: Option<&'static str>) -> Headers {
    let mut fields = FieldSection::new();
    if let Some(length) = content_length {
        fields.append(iku_semantics::field::FieldLine::with_default_indexing(
            iku_semantics::field::FieldName::from_static("content-length").unwrap(),
            iku_semantics::field::FieldValue::from_static(length).unwrap(),
        ));
    }
    Headers {
        pseudo: PseudoHeaders::Response(ResponsePseudoHeaders {
            status: StatusCode::new(status).unwrap(),
        }),
        fields,
    }
}

#[test]
fn a_request_a_client_opens_is_accepted_by_the_server_and_answered() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle.clone(), pair.server.handle.clone());
    let mut served = None;
    let mut answered = None;
    pair.run(vec![
        Box::pin(async {
            let stream = server.accept_request().await.unwrap();
            let (mut reader, mut writer) = (stream.receive, stream.send);
            let Some(RequestStreamFrame::Headers(head)) = reader.next_frame().await.unwrap() else {
                panic!("the head of the request");
            };
            assert!(reader.next_frame().await.unwrap().is_none());
            served = Some((reader.id(), head));
            writer
                .write_headers(&response(200, Some("0")))
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let stream = client.open_request().await.unwrap();
            let (mut reader, mut writer) = (stream.receive, stream.send);
            writer
                .write_headers(&request(Method::GET, None))
                .await
                .unwrap();
            writer.finish().unwrap();
            let Some(RequestStreamFrame::Headers(head)) = reader.next_frame().await.unwrap() else {
                panic!("the head of the response");
            };
            assert!(reader.next_frame().await.unwrap().is_none());
            answered = Some((reader.id(), head));
        }),
    ]);
    let (id, head) = served.unwrap();
    assert_eq!(head, request(Method::GET, None));
    let (client_id, head) = answered.unwrap();
    assert_eq!(client_id, id);
    assert_eq!(head, response(200, Some("0")));
}

#[test]
fn the_two_ends_of_a_stream_share_the_method_of_the_request() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle.clone(), pair.server.handle.clone());
    pair.run(vec![
        Box::pin(async {
            let stream = server.accept_request().await.unwrap();
            let (mut reader, mut writer) = (stream.receive, stream.send);
            reader.next_frame().await.unwrap();
            // The response to a HEAD request announces a length and has no
            // content.
            writer
                .write_headers(&response(200, Some("5")))
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let stream = client.open_request().await.unwrap();
            let (mut reader, mut writer) = (stream.receive, stream.send);
            writer
                .write_headers(&request(Method::HEAD, None))
                .await
                .unwrap();
            writer.finish().unwrap();
            assert!(matches!(
                reader.next_frame().await.unwrap(),
                Some(RequestStreamFrame::Headers(_))
            ));
            assert!(reader.next_frame().await.unwrap().is_none());
        }),
    ]);
}

#[test]
fn only_a_server_accepts_requests_and_only_a_client_opens_them() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle.clone(), pair.server.handle.clone());
    pair.run(vec![Box::pin(async {
        assert_eq!(
            client.accept_request().await.err(),
            Some(AcceptRequestError::NotServer)
        );
        assert_eq!(
            server.open_request().await.err(),
            Some(OpenRequestError::NotClient)
        );
    })]);
}

#[test]
fn no_request_is_opened_once_the_server_said_goaway() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle.clone(), pair.server.handle.clone());
    let goaway = GoawayId::new(VarInt::from_u32(0));
    server.send_goaway(goaway).unwrap();
    pair.run(vec![Box::pin(async {
        // The frame is on its way to the client: wait for it.
        while client.peer_goaway().is_none() {
            assert!(client.end().is_none(), "the connection ended");
            YieldNow(false).await;
        }
        assert_eq!(
            client.open_request().await.err(),
            Some(OpenRequestError::Goaway { goaway })
        );
    })]);
}

/// Returns `Pending` once, so that the connections are polled between.
struct YieldNow(bool);

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            Poll::Pending
        }
    }
}

#[test]
fn a_request_stream_that_starts_with_data_fails_the_connection_and_is_not_accepted() {
    let mut pair = pair();
    let server = pair.server.handle.clone();
    // The client is played by hand: DATA, which no request starts with.
    let stream = pair.layers.0.open_bidirectional();
    stream.send.write(&[0x00, 0x01, b'a']);
    let mut accepted = None;
    pair.run(vec![Box::pin(async {
        accepted = Some(server.accept_request().await.map(|_| ()));
    })]);
    assert_eq!(
        accepted,
        Some(Err(AcceptRequestError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Failed {
                    error: ConnectionError::FrameOrder {
                        source: FrameOrderError::RequestWithoutHeaders
                    }
                }
            }
        }))
    );
    assert_eq!(
        pair.layers.1.closed(),
        Some((true, ErrorCode::H3_FRAME_UNEXPECTED))
    );
}
