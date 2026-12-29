//! What the application does with a stream between the last byte of its header
//! and the end that it asked for before: the driver ends the streams when
//! nothing borrows the connection, one after the other, and the end of one may
//! wake a task that uses the next.
use std::{
    any::Any,
    cell::RefCell,
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use hatate_connection::{Client, SharedConnectionDriver, test_support::MemoryReceiveStream};
use hatate_connection_web_transport::Commitment;
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_var_int::VarInt;

use super::{
    BORROW, DROPPED, WOKEN,
    common::{EstablishedPair, Shared, Wt, poll},
    opening::{Does, WHAT},
    quic::Panicking,
    reset, wait,
};

type Sending = hatate_connection_web_transport::Send<Shared<Wt>>;
type ClientSession = crate::common::Running<Client>;

/// A stream after `then` came between its header and its end.
struct Overtaken {
    /// What `then` gave.
    result: String,
    /// Unless `then` dropped it.
    send: Option<Sending>,
    peer: MemoryReceiveStream,
    /// The connections and the driver.
    _alive: Box<dyn Any>,
}

/// Has the application `end` a stream while its header is not whole, and do
/// `then` once it is, before the driver ends the stream: the driver ends the
/// streams one after the other, and the end of another one wakes the task that
/// does it. `then` has the stream, the session and the peer's end.
fn before_its_end(
    end: impl FnOnce(&mut Sending),
    then: impl FnOnce(
        &mut Option<Sending>,
        &mut Pin<Box<ClientSession>>,
        &mut MemoryReceiveStream,
    ) -> String
    + 'static,
) -> Overtaken {
    let pair = EstablishedPair::new();
    let (mut first, first_peer) = open(&pair, 1);
    let (mut second, second_peer) = open(&pair, 1);
    first
        .reset_at(StreamErrorCode::new(1), VarInt::ZERO)
        .unwrap();
    end(&mut second);

    let EstablishedPair {
        client,
        client_session,
        server,
        server_session,
    } = pair;
    let second = Rc::new(RefCell::new(Some(second)));
    let session = Rc::new(RefCell::new(Box::pin(client_session)));
    let result = Rc::new(RefCell::new(None));
    let mut reading = first_peer.clone();
    let mut reading = Box::pin(async move {
        while let Ok(Some(_)) = reading.read_chunk_unpin(NonZeroUsize::MIN).await {}
    });
    let then = {
        let (second, result, mut peer) = (second.clone(), result.clone(), second_peer.clone());
        let session = session.clone();
        move || {
            assert_eq!(peer.read_available(), [0x40, 0x54, 0]);
            assert!(!peer.finished() && peer.reset_code().is_none());
            *result.borrow_mut() = Some(then(
                &mut second.borrow_mut(),
                &mut session.borrow_mut(),
                &mut peer,
            ));
        }
    };
    let waker = Waker::from(Arc::new(Does));
    let cx = &mut Context::from_waker(&waker);
    assert!(reading.as_mut().poll(cx).is_pending());
    // The rest of the header wakes the reader as well, while the driver has
    // the connection. It reads on, and does `then` at the reset.
    let again = waker.clone();
    WHAT.set(Some(Box::new(move || {
        let cx = &mut Context::from_waker(&again);
        assert!(reading.as_mut().poll(cx).is_pending());
        // Keep the read registered until the reset wakes it.
        WHAT.set(Some(Box::new(move || {
            drop(reading);
            then();
        })));
    })));
    let mut driver = Box::pin(SharedConnectionDriver::new(client.shared.clone()));
    first_peer.grant_write(100);
    second_peer.grant_write(100);
    assert!(poll(driver.as_mut()).is_pending());
    Overtaken {
        result: result.take().expect("the first stream was reset"),
        send: second.take(),
        peer: second_peer,
        _alive: Box::new((driver, client, session, server, server_session)),
    }
}

/// Opens a stream whose transport takes `taken` bytes of the header.
fn open(pair: &EstablishedPair, taken: usize) -> (Sending, MemoryReceiveStream) {
    pair.client.layer.limit_next_write(taken);
    let streams = pair.client_session.session.clone();
    let Poll::Ready(Ok(send)) = poll(pin!(streams.open_unidirectional())) else {
        panic!("the peer allows the stream");
    };
    (send, pair.server.layer.accept_unidirectional().unwrap())
}

fn finish(send: &mut Sending) {
    send.finish().unwrap();
}

fn reset_with_two(send: &mut Sending) {
    send.reset_at(StreamErrorCode::new(2), VarInt::ZERO)
        .unwrap();
}

/// What `then` gives on a stream that was ended with its header whole.
fn after_the_end(end: fn(&mut Sending), then: fn(&mut Sending) -> String) -> String {
    let pair = EstablishedPair::new();
    let (mut send, _peer) = open(&pair, 3);
    end(&mut send);
    then(&mut send)
}

#[test]
fn a_write_after_the_end_of_a_stream_does_not_go_before_that_end() {
    let write =
        |send: &mut Sending| format!("{:?}", poll(pin!(send.write_all_unpin(&b"late"[..], ()))));
    for (end, code) in [
        (finish as fn(&mut Sending), None),
        (reset_with_two, Some(StreamErrorCode::new(2).http_code())),
    ] {
        let refused = after_the_end(end, write);
        assert!(refused.starts_with("Ready(Err("), "{refused}");
        let overtaken = before_its_end(end, move |send, _, _| write(send.as_mut().unwrap()));
        assert_eq!(overtaken.result, refused);
        assert!(overtaken.peer.read_available().is_empty());
        assert_eq!(overtaken.peer.finished(), code.is_none());
        assert_eq!(overtaken.peer.reset_code(), code);
    }
}

#[test]
fn a_finish_after_the_reset_of_a_stream_does_not_go_before_that_reset() {
    let finish = |send: &mut Sending| format!("{:?}", send.finish());
    let refused = after_the_end(reset_with_two, finish);
    assert!(refused.starts_with("Err("), "{refused}");
    let mut overtaken = before_its_end(reset_with_two, move |send, _, _| {
        finish(send.as_mut().unwrap())
    });
    assert_eq!(overtaken.result, refused);
    let code = StreamErrorCode::new(2);
    assert_eq!(overtaken.peer.reset_code(), Some(code.http_code()));
    assert!(overtaken.peer.acknowledge_reset(VarInt::from_u32(3)));
    assert!(matches!(
        poll(pin!(overtaken.send.as_mut().unwrap().all_data_committed())),
        Poll::Ready(Ok(Commitment::Reset { code: seen, .. })) if seen == code
    ));
}

#[test]
fn a_reset_after_the_end_of_a_stream_does_not_go_before_that_end() {
    let again = |send: &mut Sending| {
        let reset = send.reset_at(StreamErrorCode::new(9), VarInt::ZERO);
        format!("{reset:?}")
    };
    // A reset takes the place of a FIN, but not of another reset.
    for (end, code) in [(finish as fn(&mut Sending), 9), (reset_with_two, 2)] {
        let result = after_the_end(end, again);
        assert_eq!(result.starts_with("Err("), code == 2, "{result}");
        let overtaken = before_its_end(end, move |send, _, _| again(send.as_mut().unwrap()));
        assert_eq!(overtaken.result, result);
        assert_eq!(
            overtaken.peer.reset_code(),
            Some(StreamErrorCode::new(code).http_code())
        );
    }
}

#[test]
fn the_end_of_the_session_takes_the_place_of_a_fin_but_not_of_a_reset() {
    for (end, code) in [
        (finish as fn(&mut Sending), WT_SESSION_GONE),
        (reset_with_two, StreamErrorCode::new(2).http_code()),
    ] {
        let overtaken = before_its_end(end, |_, session, _| {
            let ended = session
                .as_mut()
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED);
            format!("{ended:?}")
        });
        assert_eq!(overtaken.result, "Ok(())");
        assert_eq!(overtaken.peer.reset_code(), Some(code));
    }
}

#[test]
fn a_task_that_panics_at_the_end_that_a_finish_goes_after_leaves_that_end() {
    let overtaken = before_its_end(reset_with_two, |send, _, peer| {
        let waker = Waker::from(Arc::new(Panicking::default()));
        let read = pin!(peer.read_chunk_unpin(NonZeroUsize::MIN));
        assert!(read.poll(&mut Context::from_waker(&waker)).is_pending());
        let mut send = send.take().unwrap();
        let finished = catch_unwind(AssertUnwindSafe(|| drop(send.finish())));
        assert!(finished.is_err(), "the panic goes on to the caller");
        String::new()
    });
    assert_eq!(
        overtaken.peer.reset_code(),
        Some(StreamErrorCode::new(2).http_code())
    );
}

#[test]
fn a_dropped_writer_leaves_no_waker_to_the_end_of_its_stream() {
    BORROW.set(None);
    for (end, code) in [
        (finish as fn(&mut Sending), None),
        (reset_with_two, Some(StreamErrorCode::new(2).http_code())),
    ] {
        reset();
        let overtaken = before_its_end(end, |send, _, _| {
            let mut send = send.take().unwrap();
            wait(0, pin!(send.all_data_committed()));
            drop(send);
            assert_eq!(DROPPED.get(), 1);
            String::new()
        });
        assert!(overtaken.send.is_none());
        assert_eq!(WOKEN.get(), [0; 3]);
        assert_eq!(overtaken.peer.finished(), code.is_none());
        assert_eq!(overtaken.peer.reset_code(), code);
    }
}
