//! The same response releases both stream queues and the early datagram.
use super::super::{Rig, SUCCESS, grant};
use crate::common::{Signal, poll, receive, response};
use bytes::Bytes;
use hatate_connection::quic::{DatagramLayer as _, StreamIdentity as _};
use hatate_connection_web_transport::StreamsEndedError;
use hatate_wire_web_transport::WT_SESSION_GONE;
use nitori_io::prelude::*;
use std::{
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
};

enum Response {
    Accept,
    Reject,
    Cancel,
}

fn exercise(outcome: Response) {
    let rig = Rig::declared();
    let streams = rig.session.share();
    let mut receiver = rig.session.datagram_receiver().clone();
    let uni = rig.peer.open_unidirectional();
    let bi = rig.peer.open_bidirectional();
    uni.write(&[0x40, 0x54, 0, b'u']);
    bi.send.write(&[0x40, 0x41, 0, b'b']);
    rig.peer
        .send_datagram(Bytes::from_static(b"\x00early"))
        .unwrap();
    // Admit the three arrivals before borrowing the CONNECT stream.
    assert!(poll(Pin::new(&mut *rig.driver.borrow_mut())).is_pending());

    let mut one = pin!(streams.accept_unidirectional());
    let mut two = pin!(streams.accept_bidirectional());
    let mut datagram = pin!(receive(&mut receiver));
    let one_ready = Arc::new(Signal::default());
    let two_ready = Arc::new(Signal::default());
    let datagram_ready = Arc::new(Signal::default());
    let mut waiting = || {
        assert!(!one_ready.take());
        assert!(!two_ready.take());
        assert!(!datagram_ready.take());
        assert!(one_ready.poll(one.as_mut()).is_pending());
        assert!(two_ready.poll(two.as_mut()).is_pending());
        assert!(datagram_ready.poll(datagram.as_mut()).is_pending());
        assert_eq!(uni.stopped(), None);
        assert_eq!(bi.send.stopped(), None);
        assert_eq!(bi.receive.reset_code(), None);
    };
    waiting();

    let assert_released = || {
        assert!(one_ready.take());
        assert!(two_ready.take());
        assert!(datagram_ready.take());
    };
    let assert_stopped = || {
        assert_eq!(uni.stopped(), Some(WT_SESSION_GONE));
        assert_eq!(bi.send.stopped(), Some(WT_SESSION_GONE));
        assert_eq!(bi.receive.reset_code(), Some(WT_SESSION_GONE));
        assert_eq!(bi.receive.reliable_size().unwrap().get(), 0);
        assert_eq!(bi.receive.final_size().unwrap().get(), 0);
    };
    let _running;
    match outcome {
        Response::Reject => {
            let mut write = pin!(rig.session.write_response(response(404)));
            assert!(poll(write.as_mut()).is_pending());
            assert!(rig.window.borrow().waiting.is_some());
            assert!(rig.received.read_available().is_empty());
            // Check the wakeups before the blocked write is dropped.
            assert_released();
            assert_stopped();
        }
        Response::Accept | Response::Cancel => {
            let prefix = SUCCESS.len() - 1;
            rig.window.borrow_mut().remaining = prefix;
            {
                let mut write = pin!(rig.session.write_response(response(200)));
                assert!(poll(write.as_mut()).is_pending());
                assert_eq!(rig.received.read_available(), &SUCCESS[..prefix]);
                waiting();
                if matches!(outcome, Response::Accept) {
                    grant(&rig.window, 1);
                    let Poll::Ready(Ok(done)) = poll(write.as_mut()) else {
                        panic!("expected a complete response")
                    };
                    _running = crate::common::running(done);
                    assert_eq!(rig.received.read_available(), &SUCCESS[prefix..]);
                }
            }
            if matches!(outcome, Response::Cancel) {
                // The rest of the head cannot be written any more.

                assert_stopped();
            }
            assert_released();
        }
    }

    // No connection progress between the decision and the three observers.
    if matches!(outcome, Response::Accept) {
        let Poll::Ready(Ok(mut read)) = poll(one.as_mut()) else {
            panic!("expected the queued unidirectional stream")
        };
        let Poll::Ready(Ok(mut pair)) = poll(two.as_mut()) else {
            panic!("expected the queued bidirectional stream")
        };
        assert_eq!(read.id(), uni.stream_id());
        assert_eq!(pair.receive.id(), bi.send.stream_id());
        assert_eq!(pair.send.id(), bi.send.stream_id());
        let Poll::Ready(Ok(Some(payload))) = poll(datagram.as_mut()) else {
            panic!("expected the early datagram")
        };
        assert_eq!(payload, Bytes::from_static(b"early"));
        for (stream, expected) in [(&mut read, b'u'), (&mut pair.receive, b'b')] {
            let mut byte = [0];
            assert!(matches!(
                poll(pin!(stream.read_exact_unpin(&mut byte.as_mut_slice(), 1))),
                Poll::Ready(Ok(_))
            ));
            assert_eq!(byte, [expected]);
        }
    } else {
        assert!(matches!(
            poll(one.as_mut()),
            Poll::Ready(Err(StreamsEndedError))
        ));
        assert!(matches!(
            poll(two.as_mut()),
            Poll::Ready(Err(StreamsEndedError))
        ));
        assert!(matches!(poll(datagram.as_mut()), Poll::Ready(Ok(None))));
    }
    assert_eq!(rig.peer.closed(), None);
}

#[test]
fn the_last_response_byte_releases_all_three_waiters() {
    exercise(Response::Accept);
}

#[test]
fn rejection_wakes_all_three_waiters_without_write_credit() {
    exercise(Response::Reject);
}

#[test]
fn cancelling_a_success_prefix_releases_all_three_waiters_before_the_session_ends() {
    exercise(Response::Cancel);
}
