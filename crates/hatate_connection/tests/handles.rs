//! Accepting and opening request streams through a handle: who may, what
//! waits and is woken, GOAWAY, the end of the connection, and what an error
//! code means (RFC 9114 §4.1, §5.2, §8).
mod common;

use nitori_codec::EncodeInto as _;
use std::{
    cell::{Cell, RefCell},
    error::Error as _,
    future::Future,
    pin::pin,
    task::{Context, Poll},
};

use common::{
    Task, accept, counting, open, pair, played, poll_once, read_frame, read_head, request_headers,
    run, woken, yield_now,
};
use hatate_connection::{
    AcceptRequestError, CloseError, Data, Headers, HeadersFrame, OpenRequestError,
    ReadRequestStreamError, WriteRequestStreamError,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, SendGoawayError},
    frame,
    quic::{LayerEnd, StreamIdentity},
    test_support::closed_by_peer,
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use iku_semantics::method::Method;
use sakuya_var_int::VarInt;

fn ended(end: ConnectionEnd) -> ConnectionEndedError {
    ConnectionEndedError { end }
}

fn goaway_id(value: u32) -> GoawayId {
    GoawayId::new(VarInt::from_u32(value))
}

#[test]
fn the_error_of_an_ended_connection_says_how_it_ended() {
    let code = ErrorCode::H3_EXCESSIVE_LOAD;
    for (end, said) in [
        (
            ConnectionEnd::LayerEnded {
                end: closed_by_peer(code),
            },
            "the peer closed the connection with application error 0x0107",
        ),
        (
            ConnectionEnd::LayerEnded {
                end: LayerEnd::ZeroRttRejected,
            },
            "the server rejected the 0-RTT data",
        ),
        (
            ConnectionEnd::Closed { code },
            "the application of this endpoint closed it with 0x0107",
        ),
        (ConnectionEnd::DriverDropped, "its driver was dropped"),
        (
            ConnectionEnd::Panicked,
            "its driver, or an operation on a handle, panicked",
        ),
    ] {
        let error = ended(end);
        assert_eq!(error.to_string(), format!("the connection ended: {said}"));
        assert!(error.source().is_none(), "{error}");
    }

    // the failure is told once, as the source
    let failure = ConnectionError::ServerBidirectionalStream;
    let error = ended(ConnectionEnd::Failed {
        error: failure.clone(),
    });
    assert_eq!(
        error.to_string(),
        "the connection ended: it failed at this endpoint"
    );
    let source = error.source().and_then(|source| source.downcast_ref());
    assert_eq!(source, Some(&failure));
}

/// A HEADERS frame with ":method GET, :scheme https, :authority x, :path /".
fn get_request_bytes() -> Vec<u8> {
    // :method GET (17), :scheme https (23), :path / (1), :authority literal
    // with the name index 0 and the value "x".
    let payload = [0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'x'];
    let mut frame = vec![0x01, u8::try_from(payload.len()).unwrap()];
    frame.extend(payload);
    frame
}

#[test]
fn a_client_does_not_open_a_request_after_a_goaway_frame() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    pair.settle();
    assert_eq!(client.peer_goaway(), None);
    server.send_goaway(goaway_id(4)).unwrap();
    pair.settle();
    assert_eq!(client.peer_goaway(), Some(goaway_id(4)));
    let mut outcome = None;
    pair.run(vec![Box::pin(async {
        outcome = Some(client.open_request().await.map(|_| ()));
    })]);
    assert_eq!(
        outcome,
        Some(Err(OpenRequestError::Goaway {
            goaway: goaway_id(4)
        }))
    );
}

/// A head that counts how often it was taken apart.
struct Counted<'a>(Headers, &'a Cell<u32>);

impl frame::IntoHeaders for Counted<'_> {
    type Fields = <Headers as frame::IntoHeaders>::Fields;

    fn into_headers(self) -> Headers<Self::Fields> {
        self.1.set(self.1.get() + 1);
        self.0.into_headers()
    }
}

#[test]
fn a_server_answers_after_a_goaway_frame_of_the_client() {
    let mut played = played(Role::Server);
    // The identifier is a Push ID: no request stream is measured by it.
    let control = played.peer_stream(&common::CONTROL_WITH_SETTINGS);
    control.write(&[0x07, 0x01, 0x00]);
    let raw = played.peer.open_bidirectional();
    raw.send.write(&get_request_bytes());
    let handle = played.driver.handle();
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let (_reader, mut writer) = accept(&handle).await;
            assert_eq!(handle.peer_goaway(), Some(goaway_id(0)));
            HeadersFrame(&common::response_headers(200, &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            writer.finish().unwrap();
        })],
    );
    assert_eq!(raw.receive.read_available(), [0x01, 0x03, 0x00, 0x00, 0xd9]);
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_head_is_not_written_on_a_stream_that_a_goaway_frame_turns_away() {
    let mut played = played(Role::Client);
    let control = played.peer_stream(&common::CONTROL_WITH_SETTINGS);
    played.settle();
    // Three streams are open; only the request on the second was sent.
    let handle = played.driver.handle();
    let mut opened = Vec::new();
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            for _ in 0..3 {
                opened.push(open(&handle).await);
            }
            let (_, writer) = &mut opened[1];
            HeadersFrame(&request_headers(Method::GET, "/", &[]))
                .encode_into(&mut *writer)
                .await
                .unwrap();
        })],
    );
    control.write(&[0x07, 0x01, 0x04]);
    played.settle();
    assert_eq!(handle.peer_goaway(), Some(goaway_id(4)));
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            let head = request_headers(Method::GET, "/", &[]);
            // The server may still process the one below, and what was
            // begun is finished.
            let (_, below) = &mut opened[0];
            HeadersFrame(&head).encode_into(&mut *below).await.unwrap();
            let (_response, mut begun) = opened.remove(1);
            common::write_data(&mut begun, b"x").await;
            HeadersFrame(&common::trailers(&[]))
                .encode_into(&mut begun)
                .await
                .unwrap();
            begun.finish().unwrap();
            // It would turn this one away: the writer stays as it was.
            // The head is not taken apart for that.
            let (_, above) = &mut opened[1];
            let taken = Cell::new(0);
            for _ in 0..2 {
                let source = Counted(head.clone(), &taken);
                let error = HeadersFrame(source)
                    .encode_into(&mut *above)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(
                        error,
                        WriteRequestStreamError::Goaway { goaway } if goaway == goaway_id(4)
                    ),
                    "{error:?}"
                );
            }
            assert_eq!(taken.get(), 0);
        })],
    );
    let mut peers = Vec::new();
    while let Some(stream) = played.peer.accept_bidirectional() {
        peers.push(stream);
    }
    let [below, begun, above] = &peers[..] else {
        panic!("three streams, not {}", peers.len());
    };
    assert!(!below.receive.read_available().is_empty());
    assert!(begun.receive.finished());
    assert_eq!(above.receive.read_available(), Vec::<u8>::new());
    assert_eq!(above.receive.reset_code(), None);
    // Letting go of it gives it up as any request that was not sent.
    drop(opened);
    played.settle();
    assert_eq!(
        above.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    assert_eq!(played.closed_with(), None);
}

#[test]
fn a_request_after_the_goaway_frame_of_a_server_is_turned_away() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    // The server will take no request on the first stream or above.
    server.send_goaway(goaway_id(0)).unwrap();
    pair.settle();
    // The client sent the request before it knew, as it would on a stream
    // opened at once: the stream is the first of the client.
    let raw = pair.client_layer.open_bidirectional();
    raw.send.write(&[0x01, 0x03, 0x00, 0x00, 0xd1]);
    pair.settle();
    assert_eq!(
        raw.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_REJECTED)
    );
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
    // Nothing for the application to accept.
    let mut outcome = None;
    let mut pending = Box::pin(async {
        outcome = Some(server.accept_request().await.map(|_| ()));
    });
    let _ = poll_once(&mut pending);
    drop(pending);
    assert!(outcome.is_none());
    let _ = client;
}

#[test]
fn a_request_stream_skips_unknown_first_frames_and_rejects_incomplete_ones() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let get_headers = {
        let mut payload = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x0b];
        payload.extend(b"example.com");
        let mut frame = vec![0x01, u8::try_from(payload.len()).unwrap()];
        frame.extend(payload);
        frame
    };

    // Unknown frame (0x2a) and 0x41 (without WebTransport) before HEADERS are
    // both skipped and delivered as requests (RFC 9114 §4.1, §9).
    let with_unknown = played.peer.open_bidirectional();
    with_unknown.send.write(&[0x2a, 0x01, b'a']);
    with_unknown.send.write(&get_headers);
    let with_wt_signal = played.peer.open_bidirectional();
    with_wt_signal.send.write(&[0x40, 0x41, 0x02, b'w', b't']);
    with_wt_signal.send.write(&get_headers);
    // Only an unknown frame before FIN is an incomplete request.
    let incomplete = played.peer.open_bidirectional();
    incomplete.send.write(&[0x2a, 0x01, b'a']);
    incomplete.send.end();
    played.settle();

    assert_eq!(
        incomplete.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_INCOMPLETE)
    );
    assert_eq!(played.closed_with(), None);

    for expected_id in [
        with_unknown.send.stream_id(),
        with_wt_signal.send.stream_id(),
    ] {
        let mut accepted = None;
        let mut pending = Box::pin(async {
            accepted = Some(handle.accept_request().await.unwrap());
        });
        assert!(poll_once(&mut pending).is_ready());
        drop(pending);
        let mut pair = accepted.unwrap();
        assert_eq!(pair.receive.http().id(), expected_id);
    }

    // The incomplete stream is not given.
    let mut outcome = None;
    let mut pending = Box::pin(async {
        outcome = Some(handle.accept_request().await.map(|_| ()));
    });
    let _ = poll_once(&mut pending);
    drop(pending);
    assert!(outcome.is_none());
}

#[test]
fn a_client_accepts_no_request_and_a_server_opens_none() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut accepted = None;
    let mut opened = None;
    pair.run(vec![Box::pin(async {
        accepted = client.accept_request().await.map(|_| ()).err();
        opened = server.open_request().await.map(|_| ()).err();
    })]);
    assert_eq!(accepted, Some(AcceptRequestError::NotServer));
    assert_eq!(opened, Some(OpenRequestError::NotClient));
}

#[test]
fn what_waits_fails_once_the_connection_ended_and_says_how() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut opened = None;
    pair.run(vec![Box::pin(async {
        let (reader, mut writer) = open(&client).await;
        HeadersFrame(&request_headers(Method::POST, "/", &[]))
            .encode_into(&mut writer)
            .await
            .unwrap();
        opened = Some((reader, writer));
    })]);
    let (mut reader, mut writer) = opened.unwrap();
    let mut accepted = None;
    let mut response = None;
    pair.run(vec![
        Box::pin(async {
            // The request of the client is there; the next waits for ever.
            let _request = accept(&server).await;
            accepted = Some(server.accept_request().await.map(|_| ()));
        }),
        Box::pin(async {
            // Waits for a response that does not come.
            response = Some(read_frame(&mut reader).await);
        }),
        Box::pin(async {
            yield_now().await;
            yield_now().await;
            client.close(ErrorCode::H3_NO_ERROR).unwrap();
        }),
    ]);
    let closed = ConnectionEnd::Closed {
        code: ErrorCode::H3_NO_ERROR,
    };
    let layer_ended = ConnectionEnd::LayerEnded {
        end: closed_by_peer(ErrorCode::H3_NO_ERROR),
    };
    assert_eq!(client.end(), Some(closed.clone()));
    assert_eq!(server.end(), Some(layer_ended.clone()));
    assert_eq!(accepted, Some(Err(ended(layer_ended).into())));
    assert!(matches!(
        response,
        Some(Err(ReadRequestStreamError::ConnectionEnded { source })) if source.end == closed
    ));
    let mut written = None;
    let mut sending = None;
    pair.run(vec![Box::pin(async {
        written = Some(
            Data(nitori_call::DirectAccess(bytes::Bytes::from_static(
                b"late",
            )))
            .encode_into(&mut writer)
            .await,
        );
        sending = Some(client.open_request().await.map(|_| ()));
    })]);
    assert!(
        matches!(
            written,
            Some(Err(WriteRequestStreamError::ConnectionEnded { ref source })) if source.end == closed
        ),
        "{written:?}"
    );
    assert_eq!(sending, Some(Err(ended(closed.clone()).into())));
    assert_eq!(
        client.close(ErrorCode::H3_NO_ERROR),
        Err(CloseError::from(ended(closed.clone())))
    );
    assert_eq!(client.send_goaway(goaway_id(0)), Err(ended(closed).into()));
}

#[test]
fn a_read_that_waits_for_the_peer_fails_with_the_end_of_the_connection() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut read = None;
    let mut kept = None;
    pair.run(vec![
        Box::pin(async {
            let (mut reader, _writer) = accept(&server).await;
            read_head(&mut reader).await;
            // The client writes no more: the read waits, and the server
            // closes the connection meanwhile.
            read = Some(read_frame(&mut reader).await);
        }),
        Box::pin(async {
            let (reader, mut writer) = open(&client).await;
            HeadersFrame(&request_headers(Method::POST, "/", &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            kept = Some((reader, writer));
            yield_now().await;
            yield_now().await;
            yield_now().await;
            server.close(ErrorCode::H3_NO_ERROR).unwrap();
        }),
    ]);
    assert!(matches!(
        read,
        Some(Err(ReadRequestStreamError::ConnectionEnded { source }))
            if matches!(source.end, ConnectionEnd::Closed { .. })
    ));
    drop(kept);
}

#[test]
fn several_tasks_accept_requests_and_each_request_goes_to_one() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let accepted = RefCell::new(Vec::new());
    let done = Cell::new(0);
    let mut tasks: Vec<Task<'_>> = Vec::new();
    for _ in 0..3 {
        tasks.push(Box::pin(async {
            let (mut reader, _writer) = accept(&server).await;
            accepted.borrow_mut().push(reader.http().id());
            // Kept until all are accepted.
            done.set(done.get() + 1);
            while done.get() < 3 {
                yield_now().await;
            }
        }));
    }
    tasks.push(Box::pin(async {
        let mut opened = Vec::new();
        for _ in 0..3 {
            let (reader, mut writer) = open(&client).await;
            // The server sees a stream once it has the first frame.
            HeadersFrame(&request_headers(Method::GET, "/", &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            opened.push((reader, writer));
        }
        while done.get() < 3 {
            yield_now().await;
        }
    }));
    pair.run(tasks);
    let mut ids: Vec<u64> = accepted.borrow().iter().map(|id| id.get().get()).collect();
    ids.sort_unstable();
    assert_eq!(ids, [0, 4, 8]);
}

#[test]
fn a_request_waits_for_the_server_to_allow_another_stream() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    // The server lets the client open one stream.
    pair.client_layer.limit_bidirectional_streams(1);
    let layer = pair.client_layer.clone();
    let opened = Cell::new(0);
    let mut tasks: Vec<Task<'_>> = Vec::new();
    for _ in 0..3 {
        tasks.push(Box::pin(async {
            let kept = open(&client).await;
            opened.set(opened.get() + 1);
            while opened.get() < 3 {
                yield_now().await;
            }
            drop(kept);
        }));
    }
    tasks.push(Box::pin(async {
        for _ in 0..5 {
            yield_now().await;
        }
        // One has the stream, and the others wait.
        assert_eq!(opened.get(), 1);
        layer.limit_bidirectional_streams(3);
        // The server is unused: it only holds the other end.
        let _ = &server;
    }));
    pair.run(tasks);
    assert_eq!(opened.get(), 3);
}

#[test]
fn a_task_that_waits_to_accept_is_woken_by_the_request_and_by_the_end() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    pair.settle();
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut accepting = pin!(server.accept_request());
    assert!(accepting.as_mut().poll(&mut cx).is_pending());
    assert_eq!(woken(&counter), 0);
    let mut kept = None;
    pair.run(vec![Box::pin(async {
        let (reader, mut writer) = open(&client).await;
        // The server accepts a stream once its first frame has begun.
        HeadersFrame(&request_headers(Method::GET, "/", &[]))
            .encode_into(&mut writer)
            .await
            .unwrap();
        kept = Some((reader, writer));
    })]);
    pair.settle();
    assert!(woken(&counter) > 0, "the request wakes the waiting task");
    let Poll::Ready(Ok(request)) = accepting.as_mut().poll(&mut cx) else {
        panic!("the request is there");
    };
    drop((request, kept));
    // And a task that waits when the connection ends.
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut accepting = pin!(server.accept_request());
    assert!(accepting.as_mut().poll(&mut cx).is_pending());
    client.close(ErrorCode::H3_NO_ERROR).unwrap();
    pair.settle();
    assert!(woken(&counter) > 0, "the end wakes the waiting task");
    assert!(matches!(
        accepting.as_mut().poll(&mut cx),
        Poll::Ready(Err(AcceptRequestError::ConnectionEnded { .. }))
    ));
}

#[test]
fn a_task_that_waits_to_open_a_stream_is_woken_when_the_peer_allows_one() {
    let mut pair = pair();
    let client = pair.client.handle();
    pair.client_layer.limit_bidirectional_streams(1);
    let mut first = None;
    pair.run(vec![Box::pin(async {
        first = Some(open(&client).await);
    })]);
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut second = pin!(client.open_request());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    pair.client_layer.limit_bidirectional_streams(2);
    assert!(woken(&counter) > 0, "the limit wakes the waiting task");
    assert!(second.as_mut().poll(&mut cx).is_ready());
    drop(first);
}

#[test]
fn every_task_that_waits_to_accept_is_woken_by_a_request() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    pair.settle();
    let (first_counter, first_waker) = counting();
    let (second_counter, second_waker) = counting();
    let mut first_cx = Context::from_waker(&first_waker);
    let mut second_cx = Context::from_waker(&second_waker);
    let mut first = pin!(server.accept_request());
    let mut second = pin!(server.accept_request());
    assert!(first.as_mut().poll(&mut first_cx).is_pending());
    assert!(second.as_mut().poll(&mut second_cx).is_pending());
    let mut kept = None;
    pair.run(vec![Box::pin(async {
        let (reader, mut writer) = open(&client).await;
        HeadersFrame(&request_headers(Method::GET, "/", &[]))
            .encode_into(&mut writer)
            .await
            .unwrap();
        kept = Some((reader, writer));
    })]);
    pair.settle();
    assert!(woken(&first_counter) > 0, "the first task is woken");
    assert!(woken(&second_counter) > 0, "the second task is woken");
    // The request goes to one of them, and the other goes on waiting.
    let taken = [
        first
            .as_mut()
            .poll(&mut first_cx)
            .map(|taken| taken.is_ok()),
        second
            .as_mut()
            .poll(&mut second_cx)
            .map(|taken| taken.is_ok()),
    ];
    assert_eq!(taken.iter().filter(|polled| polled.is_ready()).count(), 1);
    drop((taken, kept));
}

#[test]
fn cancelling_a_woken_accept_leaves_the_request_for_another_waiter() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let (first_count, first_waker) = counting();
    let (second_count, second_waker) = counting();
    let mut first = Box::pin(handle.accept_request());
    let mut second = pin!(handle.accept_request());
    let mut first_cx = Context::from_waker(&first_waker);
    let mut second_cx = Context::from_waker(&second_waker);
    assert!(first.as_mut().poll(&mut first_cx).is_pending());
    assert!(second.as_mut().poll(&mut second_cx).is_pending());
    assert_eq!(woken(&first_count), 0);
    assert_eq!(woken(&second_count), 0);

    let raw = played.peer.open_bidirectional();
    raw.send.write(&get_request_bytes());
    played.settle();
    assert!(woken(&first_count) > 0);
    assert!(woken(&second_count) > 0);
    drop(first);
    let Poll::Ready(Ok(mut request)) = second.as_mut().poll(&mut second_cx) else {
        panic!("the second waiter gets the pending request");
    };
    assert_eq!(request.receive.http().id(), raw.send.stream_id());
    assert_eq!(request.send.http().id(), raw.send.stream_id());
    assert!(poll_once(&mut pin!(handle.accept_request())).is_pending());
}

#[test]
fn every_task_that_waits_to_open_a_stream_is_woken_when_the_peer_allows_more() {
    let mut pair = pair();
    let client = pair.client.handle();
    pair.client_layer.limit_bidirectional_streams(1);
    let mut first = None;
    pair.run(vec![Box::pin(async {
        first = Some(open(&client).await);
    })]);
    // Two tasks wait for the limit, each with the layer's wake of its own.
    let (earlier_counter, earlier_waker) = counting();
    let (later_counter, later_waker) = counting();
    let mut earlier_cx = Context::from_waker(&earlier_waker);
    let mut later_cx = Context::from_waker(&later_waker);
    let mut earlier = pin!(client.open_request());
    let mut later = pin!(client.open_request());
    assert!(earlier.as_mut().poll(&mut earlier_cx).is_pending());
    assert!(later.as_mut().poll(&mut later_cx).is_pending());
    assert_eq!(woken(&earlier_counter), 0);
    assert_eq!(woken(&later_counter), 0);
    pair.client_layer.limit_bidirectional_streams(3);
    assert!(woken(&earlier_counter) > 0, "the earlier task is woken");
    assert!(woken(&later_counter) > 0, "the later task is woken");
    assert!(earlier.as_mut().poll(&mut earlier_cx).is_ready());
    assert!(later.as_mut().poll(&mut later_cx).is_ready());
    drop(first);
}

#[test]
fn a_task_that_gives_up_waiting_to_open_a_stream_leaves_the_stream_to_the_other() {
    let mut pair = pair();
    let client = pair.client.handle();
    pair.client_layer.limit_bidirectional_streams(1);
    let mut first = None;
    pair.run(vec![Box::pin(async {
        first = Some(open(&client).await);
    })]);
    let (earlier_counter, earlier_waker) = counting();
    let (_later_counter, later_waker) = counting();
    let mut earlier_cx = Context::from_waker(&earlier_waker);
    let mut later_cx = Context::from_waker(&later_waker);
    let mut earlier = pin!(client.open_request());
    let mut later = Box::pin(client.open_request());
    assert!(earlier.as_mut().poll(&mut earlier_cx).is_pending());
    assert!(later.as_mut().poll(&mut later_cx).is_pending());
    // The later task gives up waiting; the earlier is woken by the limit and
    // takes the stream.
    drop(later);
    pair.client_layer.limit_bidirectional_streams(2);
    assert!(woken(&earlier_counter) > 0, "the earlier task is woken");
    assert!(earlier.as_mut().poll(&mut earlier_cx).is_ready());
    drop(first);
}

#[test]
fn a_goaway_frame_may_not_name_a_request_that_waits_to_be_accepted() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    let first = played.peer.open_bidirectional();
    first.send.write(&get_request_bytes());
    let second = played.peer.open_bidirectional();
    second.send.write(&get_request_bytes());
    played.settle();
    // The first frames were read; none is taken. A GOAWAY frame that names the
    // second would say it is not processed.
    let four = goaway_id(4);
    assert_eq!(
        handle.send_goaway(four),
        Err(SendGoawayError::Accepted {
            id: four,
            accepted: StreamIdentity::stream_id(&second.send)
        })
    );
    played.settle();
    // Nothing was turned away.
    assert_eq!(second.receive.reset_code(), None);
    assert_eq!(second.send.stopped(), None);
    let mut accepted = Vec::new();
    run(
        &mut [&mut played.driver],
        vec![Box::pin(async {
            accepted.push(accept(&handle).await.0.http().id());
            accepted.push(accept(&handle).await.0.http().id());
        })],
    );
    assert_eq!(
        accepted,
        [
            StreamIdentity::stream_id(&first.send),
            StreamIdentity::stream_id(&second.send)
        ]
    );
}

#[test]
fn a_goaway_frame_may_not_name_a_request_the_application_took() {
    let mut pair = pair();
    let (client, server) = (pair.client.handle(), pair.server.handle());
    let mut opened = None;
    let mut taken = None;
    pair.run(vec![
        Box::pin(async {
            taken = Some(accept(&server).await);
        }),
        Box::pin(async {
            let (reader, mut writer) = open(&client).await;
            HeadersFrame(&request_headers(Method::GET, "/", &[]))
                .encode_into(&mut writer)
                .await
                .unwrap();
            opened = Some((reader, writer));
        }),
    ]);
    let id = taken.as_mut().unwrap().0.http().id();
    let zero = goaway_id(0);
    assert_eq!(
        server.send_goaway(zero),
        Err(SendGoawayError::Accepted {
            id: zero,
            accepted: id
        })
    );
    assert_eq!(server.send_goaway(goaway_id(4)), Ok(()));
    drop((opened, taken));
}

#[test]
fn the_driver_dropped_before_the_connection_ended_ends_it_and_wakes_what_waits() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    played.settle();
    let (counter, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let mut accepting = pin!(handle.accept_request());
    assert!(accepting.as_mut().poll(&mut cx).is_pending());
    drop(played.driver);
    assert!(woken(&counter) > 0, "what waits is woken");
    assert!(matches!(
        accepting.as_mut().poll(&mut cx),
        Poll::Ready(Err(AcceptRequestError::ConnectionEnded { source }))
            if source.end == ConnectionEnd::DriverDropped
    ));
    assert_eq!(handle.end(), Some(ConnectionEnd::DriverDropped));
    assert_eq!(
        played.observer.closed(),
        Some((true, ErrorCode::H3_INTERNAL_ERROR))
    );
}

#[test]
fn the_driver_dropped_after_the_connection_ended_changes_nothing() {
    let mut played = played(Role::Server);
    let handle = played.driver.handle();
    played
        .driver
        .handle()
        .close(ErrorCode::H3_NO_ERROR)
        .unwrap();
    assert!(played.settle());
    drop(played.driver);
    assert!(matches!(handle.end(), Some(ConnectionEnd::Closed { .. })));
    assert_eq!(
        played.observer.closed(),
        Some((true, ErrorCode::H3_NO_ERROR))
    );
}

#[test]
fn the_codes_that_no_part_defines_mean_no_error() {
    let played = played(Role::Client);
    let handle = played.driver.handle();
    let code = |value| ErrorCode::new(VarInt::from_u32(value));
    // The unknown ones include H3_DATAGRAM_ERROR (0x33), whose part is absent,
    // and the reserved 0x21.
    for value in [0x00, 0x21, 0x33, 0xff, 0x100, 0x111, 0x1ff, 0x203] {
        assert!(handle.means_no_error(code(value)), "{value:#x}");
    }
    for value in [0x101, 0x10c, 0x110, 0x200, 0x202] {
        assert!(!handle.means_no_error(code(value)), "{value:#x}");
    }
}
