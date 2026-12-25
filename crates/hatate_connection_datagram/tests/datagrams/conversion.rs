//! A reader of the body does without the datagrams of its request, and what
//! receives them goes on beside it.
use std::{pin::pin, task::Poll};

use bytes::Bytes;
use hatate_connection::{DataStreamReader, ReadRequestStreamError, Removed, RequestStreamReader};
use hatate_connection_datagram::{
    DatagramReceiveTag, HttpDatagramControl as _, HttpDatagramReceiveComponent as _,
};
use hatate_connection_extended_connect::Headers;
use hatate_wire::error_code::ErrorCode;

use super::{
    complete, default_pair, poll, receive, receiver_of, request_streams, send, sender_of, settle,
};

#[test]
fn a_body_only_reader_cannot_displace_other_requests_early_datagrams() {
    use super::{Config, QueueBounds, configured_pair};
    use std::num::NonZeroUsize;
    let one = Config {
        unclaimed: QueueBounds {
            datagrams: NonZeroUsize::MIN,
            bytes: 1024,
        },
        ..Config::default()
    };
    let (client, server) = configured_pair(Config::default(), one);
    let mut first = request_streams(&client, &server);
    let mut second = request_streams(&client, &server);
    let mut rx = receiver_of(&mut first.server_receive);
    let Removed { value, rest } = second.server_receive.take::<DatagramReceiveTag, _>();
    drop(value);
    let body = DataStreamReader::new(RequestStreamReader::new(rest));
    let mut a = sender_of(&mut first.client_send);
    let mut b = sender_of(&mut second.client_send);
    send(&mut a, Bytes::from_static(b"A")).unwrap();
    settle(&client, &server);
    send(&mut b, Bytes::from_static(b"B")).unwrap();
    settle(&client, &server);
    assert_eq!(
        poll(pin!(receive(&mut rx))),
        Poll::Ready(Ok(Some(Bytes::from_static(b"A"))))
    );
    drop(body);
}

#[test]
fn a_reader_of_the_body_preserves_a_separate_receivers_backlog() {
    for copied in [false, true] {
        for ended in [false, true] {
            let (client, server) = default_pair();
            let mut streams = request_streams(&client, &server);
            let mut tx = sender_of(&mut streams.client_send);
            send(&mut tx, Bytes::from_static(b"before")).unwrap();
            settle(&client, &server);
            if ended {
                server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
                settle(&client, &server);
                assert!(server.ended.get());
            }
            let Removed {
                value: mut component,
                rest,
            } = streams.server_receive.take::<DatagramReceiveTag, _>();
            let body = DataStreamReader::new(RequestStreamReader::new(rest));
            let mut rx = component.share_receiver();
            // Without the component, the copy alone keeps the datagrams.
            let component = (!copied).then_some(component);
            assert_eq!(
                poll(pin!(receive(&mut rx))),
                Poll::Ready(Ok(Some(Bytes::from_static(b"before"))))
            );
            if !ended {
                send(&mut tx, Bytes::from_static(b"after")).unwrap();
                settle(&client, &server);
                assert_eq!(
                    poll(pin!(receive(&mut rx))),
                    Poll::Ready(Ok(Some(Bytes::from_static(b"after"))))
                );
            }
            drop(body);
            assert_eq!(poll(pin!(receive(&mut rx))), Poll::Ready(Ok(None)));
            drop(component);
        }
    }
}

#[test]
fn a_reader_of_the_body_still_aborts_for_a_datagram_without_semantics() {
    for early in [true, false] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server);
        let mut tx = sender_of(&mut streams.client_send);
        if early {
            send(&mut tx, Bytes::from_static(b"before")).unwrap();
            settle(&client, &server);
        }
        let reader = RequestStreamReader::new(streams.server_receive);
        let mut body = pin!(DataStreamReader::new(reader));
        streams.server_send.forbid_datagrams().unwrap();
        if !early {
            send(&mut tx, Bytes::from_static(b"after")).unwrap();
            settle(&client, &server);
        }
        let result = complete(&client, &server, body.as_mut().next_frame::<Headers>());
        assert!(matches!(
            result,
            Err(ReadRequestStreamError::DatagramWithoutSemantics)
        ));
    }
}
