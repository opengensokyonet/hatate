//! The application can end datagram reception independently of the HTTP
//! exchange, and what counts as a use of the datagrams.
use std::{pin::pin, task::Poll};

use bytes::Bytes;
use hatate_connection_datagram::{
    DatagramControlError, DatagramReceiver, DatagramSender, HttpDatagramControl as _,
    NoDatagramSemanticsError, StopReceivingDatagrams,
};
use hatate_wire::error_code::ErrorCode;

use super::{
    CountingWaker, Datagrams, End, Frame, Shared, Streams, default_pair, finish, poll, poll_with,
    read_frame, read_to_end, receive, request_streams, response, send, settle, write_head,
};

type Receiver = DatagramReceiver<Shared<Datagrams>>;

fn queued(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    streams: &mut Streams,
) -> (Receiver, DatagramSender<Shared<Datagrams>>) {
    let mut receiver = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    {
        let (signal, waker) = CountingWaker::new();
        let mut waiting = pin!(receive(&mut receiver));
        assert!(poll_with(waiting.as_mut(), &waker).is_pending());
        send(&mut sender, Bytes::from_static(b"first")).unwrap();
        settle(client, server);
        assert!(signal.woken() > 0);
        // Cancel after the arrival, before the waiting call takes its value.
    }
    send(&mut sender, Bytes::from_static(b"second")).unwrap();
    settle(client, server);
    (receiver, sender)
}

#[track_caller]
fn expect(receiver: &mut Receiver, payload: Option<&'static [u8]>) {
    assert_eq!(
        poll(pin!(receive(receiver))),
        Poll::Ready(Ok(payload.map(Bytes::from_static)))
    );
}

#[derive(Clone, Copy)]
enum Stop {
    Keep,
    Discard,
}

impl Stop {
    fn apply(self, receiver: &impl StopReceivingDatagrams<Error = NoDatagramSemanticsError>) {
        match self {
            Self::Keep => {
                receiver.stop_receiving().unwrap();
            }
            Self::Discard => {
                receiver.drain().unwrap();
            }
        }
    }
}

#[test]
fn stopping_reception_affects_all_copies_but_leaves_sending_and_http_open() {
    for stop in [Stop::Keep, Stop::Discard] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server);
        let (mut receiver, mut sender) = queued(&client, &server, &mut streams);
        let mut other = receiver.clone();
        let mut reply = streams
            .server_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender();
        let mut replies = streams
            .client_receive
            .part_mut::<hatate_connection_datagram::Part>()
            .share_receiver();
        stop.apply(&other);

        send(&mut sender, Bytes::from_static(b"late")).unwrap();
        send(&mut reply, Bytes::from_static(b"reply")).unwrap();
        settle(&client, &server);
        if matches!(stop, Stop::Keep) {
            expect(&mut receiver, Some(b"first"));
            expect(&mut other, Some(b"second"));
        }
        expect(&mut other, None);
        expect(&mut receiver, None);
        expect(&mut replies, Some(b"reply"));

        // Both HTTP directions still carry their heads and FIN.
        assert!(matches!(
            read_frame(&client, &server, &mut streams.server_receive),
            Ok(Some(Frame::Headers))
        ));
        write_head(&client, &server, &mut streams.server_send, response(200)).unwrap();
        assert!(matches!(
            read_frame(&client, &server, &mut streams.client_receive),
            Ok(Some(Frame::Headers))
        ));
        finish(streams.client_send);
        finish(streams.server_send);
        read_to_end(&client, &server, &mut streams.server_receive);
        read_to_end(&client, &server, &mut streams.client_receive);
    }
}

#[test]
fn stopping_reception_wakes_waiters_on_all_copies() {
    for stop in [Stop::Keep, Stop::Discard] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server);
        let mut receiver = streams
            .server_receive
            .part_mut::<hatate_connection_datagram::Part>()
            .share_receiver();
        let mut other = receiver.clone();
        let (one, first_waker) = CountingWaker::new();
        let (two, second_waker) = CountingWaker::new();
        let mut first = pin!(receive(&mut receiver));
        let mut second = pin!(receive(&mut other));
        assert!(poll_with(first.as_mut(), &first_waker).is_pending());
        assert!(poll_with(second.as_mut(), &second_waker).is_pending());
        assert_eq!((one.woken(), two.woken()), (0, 0));
        stop.apply(
            streams
                .server_receive
                .part::<hatate_connection_datagram::Part>(),
        );
        assert!(one.woken() > 0 && two.woken() > 0);
        assert_eq!(
            poll_with(first.as_mut(), &first_waker),
            Poll::Ready(Ok(None))
        );
        assert_eq!(
            poll_with(second.as_mut(), &second_waker),
            Poll::Ready(Ok(None))
        );
    }
}

#[test]
fn drain_discards_the_remaining_queue_after_a_stop_or_a_clean_connection_end() {
    for close in [false, true] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server);
        let (mut receiver, _sender) = queued(&client, &server, &mut streams);
        let mut other = receiver.clone();
        if close {
            server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            settle(&client, &server);
            assert!(server.ended.get());
        } else {
            receiver.stop_receiving().unwrap();
        }
        expect(&mut receiver, Some(b"first"));
        other.drain().unwrap();
        expect(&mut receiver, None);
        expect(&mut other, None);
    }
}

/// Datagrams came for a request that the server has not used any of.
fn unused_incoming(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    streams: &mut Streams,
) -> Receiver {
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let receiver = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    send(&mut sender, Bytes::from_static(b"A")).unwrap();
    send(&mut sender, Bytes::from_static(b"B")).unwrap();
    settle(client, server);
    receiver
}

#[test]
fn a_copy_alone_takes_the_early_datagrams() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let receiver = unused_incoming(&client, &server, &mut streams);
    let mut copy = receiver.clone();
    drop(receiver);
    drop(streams.server_receive);
    drop(streams.server_send);
    expect(&mut copy, Some(b"A"));
    expect(&mut copy.clone(), Some(b"B"));
    expect(&mut copy, None);
}

#[test]
fn the_first_use_can_come_after_the_end_of_the_connection() {
    for dropped in [false, true] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server);
        let mut receiver = unused_incoming(&client, &server, &mut streams);
        if dropped {
            drop(hatate_connection::SharedConnectionDriver::new(
                server.shared.clone(),
            ));
            assert!(server.handle.end().is_some());
        } else {
            server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            settle(&client, &server);
            assert!(server.ended.get());
        }
        let mut other = receiver.clone();
        expect(&mut other, Some(b"A"));
        other.drain().unwrap();
        expect(&mut receiver, None);
        expect(&mut other, None);
    }
}

#[test]
fn a_first_receive_after_losing_both_request_ends_finds_nothing() {
    for close in [true, false] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server);
        let mut receiver = streams
            .server_receive
            .part_mut::<hatate_connection_datagram::Part>()
            .share_receiver();
        if close {
            server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            settle(&client, &server);
            assert!(server.ended.get());
        }
        drop(streams.server_receive);
        drop(streams.server_send);
        expect(&mut receiver, None);
    }
}

#[test]
fn stopping_uses_the_datagrams() {
    for stop in [Stop::Keep, Stop::Discard] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server);
        let mut receiver = unused_incoming(&client, &server, &mut streams);
        stop.apply(&receiver);
        assert_eq!(
            streams
                .server_send
                .part::<hatate_connection_datagram::Part>()
                .forbid_datagrams(),
            Err(DatagramControlError::AlreadyOpen)
        );
        if matches!(stop, Stop::Keep) {
            expect(&mut receiver, Some(b"A"));
            expect(&mut receiver, Some(b"B"));
        }
        expect(&mut receiver, None);
    }
}

#[test]
fn receiving_uses_the_datagrams_when_first_polled() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut rx = unused_incoming(&client, &server, &mut streams);
    {
        let first = pin!(receive(&mut rx));
        assert_eq!(poll(first), Poll::Ready(Ok(Some(Bytes::from_static(b"A")))));
    }
    assert_eq!(
        streams
            .server_send
            .part::<hatate_connection_datagram::Part>()
            .forbid_datagrams(),
        Err(DatagramControlError::AlreadyOpen)
    );
    expect(&mut rx, Some(b"B"));

    let mut streams = request_streams(&client, &server);
    let mut rx = unused_incoming(&client, &server, &mut streams);
    drop(receive(&mut rx));
    streams
        .server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    assert_eq!(
        poll(pin!(receive(&mut rx))),
        Poll::Ready(Err(NoDatagramSemanticsError))
    );
}
