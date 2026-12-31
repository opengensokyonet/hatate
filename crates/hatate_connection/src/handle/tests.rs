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
    AcceptRequestError, ConnectionCore, ConnectionDriver, ConnectionHandle, Headers, HeadersFrame,
    LayerChoices, OpenRequestError, PseudoHeaders, RequestPseudoHeaders, RequestStreamFrame,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, FrameOrderError},
    request_stream::tests::received::marked,
    test_support::{MemoryLayer, memory_layers},
};
use nitori_codec::EncodeInto as _;

type Shared = Rc<RefCell<ConnectionCore<LayerChoices<MemoryLayer>>>>;
type Handle = ConnectionHandle<Shared>;

/// One endpoint: its handle, and the future that drives it.
struct Side {
    handle: Handle,
    driver: ConnectionDriver<Shared>,
}

impl Side {
    fn new(layer: MemoryLayer, role: Role) -> Self {
        let shared = Rc::new(RefCell::new(ConnectionCore::new(layer, role)));
        Self {
            driver: ConnectionDriver::new(shared.clone()).unwrap(),
            handle: ConnectionHandle::new(shared.clone()).unwrap(),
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
            method: marked(method),
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(Authority::new(&b"example.com"[..]).unwrap())),
            path: marked(PathAndQuery::from_static("/index").unwrap()),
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
        pseudo: PseudoHeaders::Response(marked(StatusCode::new(status).unwrap())),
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
            let (mut reader, mut writer) = (stream.receive.into_only(), stream.send.into_only());
            let Some(RequestStreamFrame::Headers(Ok(head))) =
                reader.next_frame::<Headers>().await.unwrap()
            else {
                panic!("the head of the request");
            };
            assert!(reader.next_frame::<Headers>().await.unwrap().is_none());
            served = Some((reader.id(), head));
            HeadersFrame(response(200, Some("0")))
                .encode_into(&mut writer)
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let stream = client.open_request().await.unwrap();
            let (mut reader, mut writer) = (stream.receive.into_only(), stream.send.into_only());
            HeadersFrame(request(Method::GET, None))
                .encode_into(&mut writer)
                .await
                .unwrap();
            writer.finish().unwrap();
            let Some(RequestStreamFrame::Headers(Ok(head))) =
                reader.next_frame::<Headers>().await.unwrap()
            else {
                panic!("the head of the response");
            };
            assert!(reader.next_frame::<Headers>().await.unwrap().is_none());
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
fn the_ends_of_a_request_are_a_pair_and_those_of_two_are_none() {
    let mut pair = pair();
    let client = pair.client.handle.clone();
    pair.run(vec![Box::pin(async {
        let first = client.open_request().await.unwrap();
        let second = client.open_request().await.unwrap();
        let (first_receive, first_send) = (first.receive, first.send);
        let (second_receive, second_send) = (second.receive, second.send);
        assert!(first_send.is_paired_with(&first_receive));
        assert!(second_send.is_paired_with(&second_receive));
        assert!(!first_send.is_paired_with(&second_receive));
        assert!(!second_send.is_paired_with(&first_receive));
    })]);
}

#[test]
fn the_two_ends_of_a_stream_share_the_method_of_the_request() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle.clone(), pair.server.handle.clone());
    pair.run(vec![
        Box::pin(async {
            let stream = server.accept_request().await.unwrap();
            let (mut reader, mut writer) = (stream.receive.into_only(), stream.send.into_only());
            reader.next_frame::<Headers>().await.unwrap();
            // The response to a HEAD request announces a length and has no
            // content.
            HeadersFrame(response(200, Some("5")))
                .encode_into(&mut writer)
                .await
                .unwrap();
            writer.finish().unwrap();
        }),
        Box::pin(async {
            let stream = client.open_request().await.unwrap();
            let (mut reader, mut writer) = (stream.receive.into_only(), stream.send.into_only());
            HeadersFrame(request(Method::HEAD, None))
                .encode_into(&mut writer)
                .await
                .unwrap();
            writer.finish().unwrap();
            assert!(matches!(
                reader.next_frame::<Headers>().await.unwrap(),
                Some(RequestStreamFrame::Headers(_))
            ));
            assert!(reader.next_frame::<Headers>().await.unwrap().is_none());
        }),
    ]);
}

#[test]
fn a_connection_keeps_little_room_once_its_requests_are_accepted() {
    const REQUESTS: usize = 100;
    let mut pair = pair();
    let layer = pair.layers.0.clone();
    let streams: Vec<_> = (0..REQUESTS)
        .map(|_| {
            let stream = layer.open_bidirectional();
            // The start of a HEADERS frame.
            stream.send.write(&[1, 16]);
            stream
        })
        .collect();
    let room = |side: &Side| {
        side.handle
            .shared
            .borrow_mut()
            .direct(|op| op.request_room())
            .unwrap()
    };
    pair.server.poll();
    assert!(room(&pair.server) >= REQUESTS);
    let server = pair.server.handle.clone();
    pair.run(vec![Box::pin(async {
        for _ in 0..REQUESTS {
            server.accept_request().await.unwrap();
        }
    })]);
    assert!(room(&pair.server) <= 16);
    drop(streams);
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

/// A waker that counts its wakes.
struct CountedWake(core::sync::atomic::AtomicUsize);

impl alloc::task::Wake for CountedWake {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
        self.0.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
}

fn counted() -> (alloc::sync::Arc<CountedWake>, Waker) {
    let counter = alloc::sync::Arc::new(CountedWake(core::sync::atomic::AtomicUsize::new(0)));
    (counter.clone(), Waker::from(counter))
}

fn wakes(counter: &CountedWake) -> usize {
    counter.0.load(core::sync::atomic::Ordering::SeqCst)
}

/// Polls both connections until the SETTINGS frames have arrived.
fn exchange_settings(pair: &mut Pair) {
    for _ in 0..20 {
        pair.client.poll();
        pair.server.poll();
    }
    assert!(pair.client.handle.peer_settings_received());
    assert!(pair.server.handle.peer_settings_received());
}

#[test]
fn waiting_for_the_peer_settings_ends_when_the_frame_arrives() {
    let mut pair = pair();
    let handle = pair.server.handle.clone();
    let read = core::cell::Cell::new(0);
    let mut wait = core::pin::pin!(handle.peer_settings(|_| {
        read.set(read.get() + 1);
        7
    }));
    let (counter, waker) = counted();
    let mut cx = Context::from_waker(&waker);
    // The client has not run: no SETTINGS frame has arrived.
    pair.server.poll();
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    assert_eq!((wakes(&counter), read.get()), (0, 0));
    exchange_settings(&mut pair);
    assert_eq!(wakes(&counter), 1);
    assert_eq!(wait.as_mut().poll(&mut cx), Poll::Ready(Ok(7)));
    assert_eq!(read.get(), 1);
}

#[test]
fn the_peer_settings_are_given_at_once_when_the_frame_arrived() {
    let mut pair = pair();
    exchange_settings(&mut pair);
    let mut wait = core::pin::pin!(pair.server.handle.peer_settings(|_| "read"));
    assert_eq!(
        wait.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok("read"))
    );
}

#[test]
fn the_wait_for_the_peer_settings_fails_when_the_connection_ends_first() {
    let mut pair = pair();
    let handle = pair.server.handle.clone();
    let mut wait = core::pin::pin!(handle.peer_settings(|_| unreachable!("no settings arrived")));
    let (counter, waker) = counted();
    let mut cx = Context::from_waker(&waker);
    pair.server.poll();
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    pair.server.poll();
    assert_eq!(wakes(&counter), 1);
    let ended = ConnectionEndedError {
        end: ConnectionEnd::Closed {
            code: ErrorCode::H3_NO_ERROR,
        },
    };
    assert_eq!(wait.as_mut().poll(&mut cx), Poll::Ready(Err(ended.clone())));
    // A wait begun after the end fails as well.
    let mut late = core::pin::pin!(handle.peer_settings(|_| unreachable!("no settings arrived")));
    assert_eq!(late.as_mut().poll(&mut cx), Poll::Ready(Err(ended)));
}

#[test]
fn the_peer_settings_are_given_after_the_connection_ended_if_they_arrived() {
    let mut pair = pair();
    exchange_settings(&mut pair);
    let handle = pair.server.handle.clone();
    handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    pair.server.poll();
    assert!(handle.end().is_some());
    let mut wait = core::pin::pin!(handle.peer_settings(|_| 3));
    assert_eq!(
        wait.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(3))
    );
}

#[test]
fn every_task_waiting_for_the_peer_settings_is_woken() {
    let mut pair = pair();
    let handle = pair.server.handle.clone();
    let mut first = core::pin::pin!(handle.peer_settings(|_| 1));
    let mut second = core::pin::pin!(handle.peer_settings(|_| 2));
    let (first_counter, first_waker) = counted();
    let (second_counter, second_waker) = counted();
    pair.server.poll();
    // The same task polling twice leaves one waker.
    for _ in 0..2 {
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&first_waker))
                .is_pending()
        );
    }
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(&second_waker))
            .is_pending()
    );
    exchange_settings(&mut pair);
    assert_eq!((wakes(&first_counter), wakes(&second_counter)), (1, 1));
    assert_eq!(
        first.as_mut().poll(&mut Context::from_waker(&first_waker)),
        Poll::Ready(Ok(1))
    );
    assert_eq!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(&second_waker)),
        Poll::Ready(Ok(2))
    );
}

#[test]
fn a_dropped_wait_for_the_peer_settings_leaves_nothing_to_clean_up() {
    let mut pair = pair();
    let handle = pair.server.handle.clone();
    let (counter, waker) = counted();
    {
        let mut dropped = core::pin::pin!(handle.peer_settings(|_| unreachable!("dropped")));
        pair.server.poll();
        assert!(
            dropped
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    exchange_settings(&mut pair);
    assert_eq!(wakes(&counter), 0);
    let mut wait = core::pin::pin!(handle.peer_settings(|_| 5));
    assert_eq!(
        wait.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(5))
    );
}

#[test]
fn an_immediate_open_never_registers_a_shutdown_waker() {
    let pair = pair();
    let client = &pair.client.handle;
    let (counter, waker) = counted();
    // Even an immediately withdrawn registration would retain its waker
    // until the hold ends. QUIC releases its own copy on a ready poll.
    let held = crate::shared::HeldWakes::new(client);
    let mut opening = core::pin::pin!(client.open_request());
    let Poll::Ready(Ok(_stream)) = opening.as_mut().poll(&mut Context::from_waker(&waker)) else {
        panic!("the first stream has credit");
    };
    assert_eq!(alloc::sync::Arc::strong_count(&counter), 2);
    drop(held);
    assert_eq!(wakes(&counter), 0);
}

#[test]
fn goaway_wakes_a_request_blocked_on_stream_credit() {
    let mut pair = pair();
    exchange_settings(&mut pair);
    pair.layers.0.limit_bidirectional_streams(0);
    let client = pair.client.handle.clone();
    let mut opening = core::pin::pin!(client.open_request());
    let (previous, previous_waker) = counted();
    assert!(
        opening
            .as_mut()
            .poll(&mut Context::from_waker(&previous_waker))
            .is_pending()
    );
    let (counter, waker) = counted();
    let mut cx = Context::from_waker(&waker);
    assert!(opening.as_mut().poll(&mut cx).is_pending());
    assert_eq!(alloc::sync::Arc::strong_count(&previous), 2);
    assert_eq!(alloc::sync::Arc::strong_count(&counter), 4);
    assert_eq!(wakes(&counter), 0);

    let goaway = GoawayId::new(VarInt::from_u32(4));
    pair.server.handle.send_goaway(goaway).unwrap();
    pair.server.poll();
    pair.client.poll();
    assert_eq!(client.peer_goaway(), Some(goaway));
    assert_eq!(wakes(&previous), 0);
    assert_eq!(wakes(&counter), 1);
    assert_eq!(
        opening.as_mut().poll(&mut cx).map(Result::err),
        Poll::Ready(Some(OpenRequestError::Goaway { goaway }))
    );
    assert_eq!(alloc::sync::Arc::strong_count(&counter), 2);
    pair.layers.0.limit_bidirectional_streams(1);
    assert_eq!(wakes(&counter), 1);
}

#[test]
fn peer_close_completes_a_request_blocked_on_stream_credit() {
    let mut pair = pair();
    exchange_settings(&mut pair);
    pair.layers.0.limit_bidirectional_streams(0);
    let client = pair.client.handle.clone();
    let mut opening = core::pin::pin!(client.open_request());
    let (counter, waker) = counted();
    let mut cx = Context::from_waker(&waker);
    assert!(opening.as_mut().poll(&mut cx).is_pending());
    assert_eq!(alloc::sync::Arc::strong_count(&counter), 4);
    assert_eq!(wakes(&counter), 0);

    let code = ErrorCode::H3_NO_ERROR;
    pair.server.handle.close(code).unwrap();
    pair.server.poll();
    assert_eq!(wakes(&counter), 1);
    // Do not poll the open between the transport wake and HTTP/3 teardown.
    // The second wake must come from the already registered shutdown wait.
    pair.client.poll();
    assert_eq!(wakes(&counter), 2);
    let end = ConnectionEnd::LayerEnded {
        end: crate::test_support::closed_by_peer(code),
    };
    assert_eq!(
        opening.as_mut().poll(&mut cx).map(Result::err),
        Poll::Ready(Some(OpenRequestError::ConnectionEnded {
            source: ConnectionEndedError { end },
        }))
    );
    assert_eq!(alloc::sync::Arc::strong_count(&counter), 2);
}

#[test]
fn cancelling_a_blocked_request_withdraws_both_wakers() {
    let mut pair = pair();
    exchange_settings(&mut pair);
    pair.layers.0.limit_bidirectional_streams(0);
    let client = pair.client.handle.clone();
    let (counter, waker) = counted();
    let mut cx = Context::from_waker(&waker);
    let mut second = core::pin::pin!(client.open_request());
    {
        let mut first = core::pin::pin!(client.open_request());
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(second.as_mut().poll(&mut cx).is_pending());
        assert_eq!(alloc::sync::Arc::strong_count(&counter), 6);
    }
    // Only the second operation's transport and connection slots remain.
    assert_eq!(alloc::sync::Arc::strong_count(&counter), 4);
    pair.layers.0.limit_bidirectional_streams(1);
    assert_eq!(wakes(&counter), 1);
    assert!(matches!(second.as_mut().poll(&mut cx), Poll::Ready(Ok(_))));
    assert_eq!(alloc::sync::Arc::strong_count(&counter), 2);
    pair.server
        .handle
        .send_goaway(GoawayId::new(VarInt::ZERO))
        .unwrap();
    pair.server.poll();
    pair.client.poll();
    assert_eq!(wakes(&counter), 1);
}

#[test]
fn cancelling_the_notified_accept_passes_the_request_to_the_next_waiter() {
    let mut pair = pair();
    let server = pair.server.handle.clone();
    let mut first = Box::pin(server.accept_request());
    let mut next = core::pin::pin!(server.accept_request());
    let (a, w1) = counted();
    let (b, w2) = counted();
    let mut cx = Context::from_waker(&w2);
    assert!(
        first
            .as_mut()
            .poll(&mut Context::from_waker(&w1))
            .is_pending()
    );
    assert!(next.as_mut().poll(&mut cx).is_pending());
    let stream = pair.layers.0.open_bidirectional();
    stream.send.write(&[1, 16]);
    pair.server.poll();
    assert_eq!((wakes(&a), wakes(&b)), (1, 0));
    drop(first);
    assert_eq!(wakes(&b), 1);
    assert!(matches!(next.as_mut().poll(&mut cx), Poll::Ready(Ok(_))));
}
