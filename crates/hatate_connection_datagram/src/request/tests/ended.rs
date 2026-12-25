//! What the components still do once the connection ended.
use hatate_connection::{
    ConnectionLoan,
    error::{ConnectionEnd, ConnectionEndedError},
};

use super::*;
use crate::request::{
    connection::lend_datagrams,
    ends::{HttpDatagramReceiveComponent as _, HttpDatagramSendComponent as _},
};

const CODE: ErrorCode = ErrorCode::H3_NO_ERROR;

fn end(pair: &Pair) {
    pair.server.handle.close(CODE).unwrap();
    pair.settle();
    assert!(pair.server.driver.borrow().is_none());
}

fn ended() -> DatagramControlError {
    ConnectionEndedError {
        end: ConnectionEnd::Closed { code: CODE },
    }
    .into()
}

/// Whether the connection left nothing of the datagrams.
fn nothing_left(pair: &Pair) -> bool {
    lend_datagrams(&pair.server.handle, |loan| match loan {
        ConnectionLoan::Live(_) => false,
        ConnectionLoan::Ended(ended) => ended.kept.is_empty(),
    })
}

#[test]
fn what_waits_can_be_received_or_dropped_and_nothing_can_be_forbidden() {
    type Prepare = fn(&Ends<Server>);
    let states: [Prepare; 5] = [
        |_| (),
        |server| server.receive.move_to_stream_queue().unwrap(),
        |server| server.receive.disable_fallback().unwrap(),
        |server| {
            server.receive.disable_fallback().unwrap();
            server.receive.move_to_stream_queue().unwrap();
        },
        |server| server.receive.stop_receiving().unwrap(),
    ];
    for prepare in states {
        for discard in [false, true] {
            let pair = Pair::new();
            let (_client, mut server) = pair.request(extended("unlisted"));
            pair.datagram_to_server(0, b"one");
            pair.datagram_to_server(0, b"two");
            prepare(&server);
            end(&pair);
            assert_eq!(server.receive.forbid_datagrams(), Err(ended()));
            assert_eq!(server.send.forbid_datagrams(), Err(ended()));
            server.receive.move_to_stream_queue().unwrap();
            server.receive.disable_fallback().unwrap();
            assert_eq!(payload(receive_once!(server.receive)), item(b"one"));
            if discard {
                server.send.close_datagrams().unwrap();
            } else {
                assert_eq!(payload(receive_once!(server.receive)), item(b"two"));
            }
            assert_eq!(receive_once!(server.receive), Poll::Ready(Ok(None)));
        }
    }
}

#[test]
fn a_request_without_semantics_stays_so() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(extended("unlisted"));
    server.receive.forbid_datagrams().unwrap();
    end(&pair);
    server.receive.forbid_datagrams().unwrap();
    let refused = Err(DatagramControlError::WithoutSemantics {
        source: NoDatagramSemanticsError,
    });
    assert_eq!(server.receive.move_to_stream_queue(), refused);
    assert_eq!(server.receive.disable_fallback(), refused);
    assert_eq!(server.send.close_datagrams(), refused);
    assert_eq!(server.receive.drain(), Err(NoDatagramSemanticsError));
    assert_eq!(
        receive_once!(server.receive),
        Poll::Ready(Err(NoDatagramSemanticsError))
    );
}

#[test]
fn what_was_lost_before_is_still_told() {
    let pair = Pair::with(
        Config::default(),
        Config {
            unclaimed: QueueBounds {
                datagrams: NonZeroUsize::MIN,
                ..QueueBounds::default()
            },
            ..Config::default()
        },
    );
    let mut client = pair.open();
    pair.write(&mut client, extended("unlisted")).unwrap();
    pair.settle();
    pair.datagram_to_server(0, b"one");
    pair.datagram_to_server(0, b"two");
    let server = pair.accept();
    end(&pair);
    assert_eq!(server.receive.lost_before_accept(), 1);
}

#[test]
fn nothing_is_left_once_every_holder_is_gone() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(extended("unlisted"));
    let receiver = server.receive.share_receiver();
    let sender = server.send.share_sender();
    pair.datagram_to_server(0, b"one");
    end(&pair);
    assert!(!nothing_left(&pair));
    drop((server.receive, server.send));
    drop(sender);
    assert!(!nothing_left(&pair));
    // The last receiver drops what waits.
    drop(receiver);
    assert!(nothing_left(&pair));
}

#[test]
fn components_let_go_after_the_end_as_before_it() {
    let pair = Pair::new();
    let (_client, server) = pair.request(extended("unlisted"));
    pair.datagram_to_server(0, b"one");
    end(&pair);
    assert_eq!(pair.server.borrows(|| drop(server.send)), 1);
    assert_eq!(pair.server.borrows(|| drop(server.receive)), 1);
    assert!(nothing_left(&pair));
}

#[test]
fn a_request_that_nobody_was_given_leaves_nothing() {
    let pair = Pair::new();
    let mut client = pair.open();
    pair.write(&mut client, extended("unlisted")).unwrap();
    pair.settle();
    pair.datagram_to_server(0, b"one");
    end(&pair);
    assert!(nothing_left(&pair));
}
