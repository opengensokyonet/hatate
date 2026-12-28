//! Creation credit, session lifetime and a short WebTransport header write.
mod common;
use common::{
    EstablishedPair, complete, connect, default_pair, establish, poll, read_response,
    request_streams, response, write_response,
};
use hatate_connection::{
    quic::{QuicLayer, StreamIdentity},
    test_support::MemoryLayerError,
};
use hatate_connection_web_transport::{
    Session, StreamAccessError,
    StreamDirection::{Bidirectional as Bi, Unidirectional as Uni},
};
use hatate_wire::error_code::ErrorCode;
use std::{
    error::Error,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

#[derive(Default)]
struct Task(AtomicUsize);
impl Task {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
    fn waker(self: &Arc<Self>) -> Waker {
        Waker::from(self.clone())
    }
}
impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn queries_and_waits_leave_all_stream_numbers_and_header_bytes_to_the_opener() {
    let pair = EstablishedPair::new();
    let (local, remote) = (&pair.client.layer, &pair.server.layer);
    local.limit_unidirectional_streams(4);
    local.limit_bidirectional_streams(2);
    let streams = pair.client_session.session.clone();
    for _ in 0..8 {
        for d in [Uni, Bi] {
            assert!(streams.can_open(d).unwrap());
            assert!(matches!(
                poll(pin!(streams.wait_for_credit(d))),
                Poll::Ready(Ok(()))
            ));
        }
    }
    assert!(remote.accept_unidirectional().is_none());
    assert!(remote.accept_bidirectional().is_none());
    let write = complete(&[&pair.client], streams.open_unidirectional()).unwrap();
    let first = remote.accept_unidirectional().unwrap();
    assert_eq!(write.id(), first.stream_id());
    assert_eq!(first.stream_id().get().get(), 14);
    assert_eq!(first.read_available(), [0x40, 0x54, 0]);
    assert!(!streams.can_open(Uni).unwrap());
    assert!(streams.can_open(Bi).unwrap());
    let bi = complete(&[&pair.client], streams.open_bidirectional()).unwrap();
    let second = remote.accept_bidirectional().unwrap();
    assert_eq!(bi.send.id(), second.receive.stream_id());
    assert_eq!(second.receive.stream_id().get().get(), 4);
    assert_eq!(second.receive.read_available(), [0x40, 0x41, 0]);
    assert!(!streams.can_open(Bi).unwrap());
}

#[test]
fn a_woken_clone_rechecks_the_limit_if_a_different_clone_got_there_first() {
    let pair = EstablishedPair::new();
    let layer = &pair.client.layer;
    layer.limit_bidirectional_streams(1);
    let first = pair.client_session.session.clone();
    let second = first.clone();
    let task = Arc::new(Task::default());
    let waker = task.waker();
    let mut cx = Context::from_waker(&waker);
    let mut wait = pin!(first.wait_for_credit(Bi));
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    assert_eq!(task.count(), 0);
    layer.limit_bidirectional_streams(2);
    assert!(task.count() > 0);
    let _in_use = complete(&[&pair.client], second.open_bidirectional()).unwrap();
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    let before = task.count();
    layer.limit_bidirectional_streams(3);
    assert!(task.count() > before);
    assert!(matches!(wait.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    assert!(second.can_open(Bi).unwrap());
    let _stream = complete(&[&pair.client], first.open_bidirectional()).unwrap();
    assert!(!second.can_open(Bi).unwrap());
    for expected in [4, 8] {
        let raw = pair.server.layer.accept_bidirectional().unwrap();
        assert_eq!(raw.receive.stream_id().get().get(), expected);
    }
    assert!(pair.server.layer.accept_bidirectional().is_none());
}

#[test]
fn a_head_waiting_to_be_written_has_already_used_one_stream_number() {
    let pair = EstablishedPair::new();
    let layer = &pair.client.layer;
    layer.limit_unidirectional_streams(5);
    layer.limit_next_write(1);
    let streams = pair.client_session.session.clone();
    let Poll::Ready(Ok(first)) = poll(pin!(streams.open_unidirectional())) else {
        panic!("byte credit must not block the open")
    };
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    assert_eq!(first.id(), raw.stream_id());
    assert_eq!(raw.read_available(), [0x40]);
    assert!(streams.can_open(Uni).unwrap());
    assert!(matches!(
        poll(pin!(streams.wait_for_credit(Uni))),
        Poll::Ready(Ok(()))
    ));
    let _write = complete(&[&pair.client], streams.open_unidirectional()).unwrap();
    assert!(!streams.can_open(Uni).unwrap());
    raw.grant_write(2);
    pair.client.poll_driver();
    assert_eq!(raw.read_available(), [0x54, 0]);
    assert!(!streams.can_open(Uni).unwrap());
}

#[test]
fn a_cancelled_wait_and_an_old_registration_never_get_woken_by_session_end() {
    let pair = EstablishedPair::new();
    let layer = &pair.client.layer;
    layer.limit_unidirectional_streams(3);
    layer.limit_bidirectional_streams(1);
    let streams = pair.client_session.session.clone();
    let clone = streams.clone();
    let cancelled = Arc::new(Task::default());
    let old = Arc::new(Task::default());
    let live = Arc::new(Task::default());
    let waiting = Arc::new(Task::default());
    {
        let mut op = pin!(clone.wait_for_credit(Bi));
        assert!(
            op.as_mut()
                .poll(&mut Context::from_waker(&cancelled.waker()))
                .is_pending()
        );
    }
    let mut observe = pin!(streams.wait_for_credit(Uni));
    let mut open = pin!(clone.open_bidirectional());
    assert!(
        observe
            .as_mut()
            .poll(&mut Context::from_waker(&old.waker()))
            .is_pending()
    );
    assert!(
        observe
            .as_mut()
            .poll(&mut Context::from_waker(&live.waker()))
            .is_pending()
    );
    assert!(
        open.as_mut()
            .poll(&mut Context::from_waker(&waiting.waker()))
            .is_pending()
    );
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert!(live.count() > 0 && waiting.count() > 0);
    assert_eq!((cancelled.count(), old.count()), (0, 0));
    assert!(matches!(
        poll(observe.as_mut()),
        Poll::Ready(Err(StreamAccessError::Ended { .. }))
    ));
    assert!(matches!(poll(open.as_mut()), Poll::Ready(Err(_))));
    let counts = (live.count(), waiting.count());
    layer.limit_unidirectional_streams(4);
    layer.limit_bidirectional_streams(2);
    assert_eq!((live.count(), waiting.count()), counts);
    assert_eq!((cancelled.count(), old.count()), (0, 0));
    assert!(matches!(
        streams.can_open(Bi),
        Err(StreamAccessError::Ended { .. })
    ));
    assert!(matches!(
        poll(pin!(streams.wait_for_credit(Uni))),
        Poll::Ready(Err(StreamAccessError::Ended { .. }))
    ));
    assert!(pair.server.layer.accept_unidirectional().is_none());
    assert!(pair.server.layer.accept_bidirectional().is_none());
}

#[test]
fn a_declared_session_can_wait_and_rejection_does_not_move_the_wait_into_the_next_session() {
    let (c, s) = default_pair();
    let request = request_streams(&c, &s, connect("/early"));
    let client = Session::declare(request.client).unwrap();
    let server = Session::declare(request.server).unwrap();
    c.layer.limit_unidirectional_streams(3);
    let streams = client.share();
    assert!(!streams.can_open(Uni).unwrap());
    let mut op = pin!(streams.wait_for_credit(Uni));
    let wake = Arc::new(Task::default());
    assert!(
        op.as_mut()
            .poll(&mut Context::from_waker(&wake.waker()))
            .is_pending()
    );
    let _server = crate::common::rejected(write_response(&[&c, &s], server, response(403)), 403);
    let _client = crate::common::rejected(read_response(&c, &s, client, 403), 403);
    assert!(wake.count() > 0);
    let pair = establish(&c, &s, "/second");
    let next = pair.client_session;
    c.layer.limit_unidirectional_streams(4);
    assert!(next.session.clone().can_open(Uni).unwrap());
    assert!(matches!(
        poll(op.as_mut()),
        Poll::Ready(Err(StreamAccessError::Ended { .. }))
    ));
    assert!(matches!(
        streams.can_open(Uni),
        Err(StreamAccessError::Ended { .. })
    ));
}

#[test]
fn an_ended_layer_is_observable_before_the_driver_tears_down_the_session() {
    let pair = EstablishedPair::new();
    let streams = pair.client_session.session.clone();
    pair.client.layer.limit_bidirectional_streams(1);
    let mut op = pin!(streams.wait_for_credit(Bi));
    assert!(poll(op.as_mut()).is_pending());
    pair.client.layer.close(ErrorCode::H3_NO_ERROR);
    let err = streams.can_open(Uni).unwrap_err();
    assert!(matches!(err, StreamAccessError::Layer { .. }));
    assert!(
        err.source()
            .unwrap()
            .downcast_ref::<MemoryLayerError>()
            .is_some()
    );
    assert!(matches!(
        poll(op.as_mut()),
        Poll::Ready(Err(StreamAccessError::Layer { .. }))
    ));
    pair.client.poll_driver();
    assert!(matches!(
        streams.can_open(Uni),
        Err(StreamAccessError::Ended { .. })
    ));
}
