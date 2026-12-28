//! A reader of the body does without the datagrams of its request, and what
//! receives them goes on beside it.
use std::{pin::pin, task::Poll};

use bytes::Bytes;
use hatate_connection::{ReadRequestStreamError, Removed};
use hatate_connection_datagram::HttpDatagramControl as _;

use hatate_wire::error_code::ErrorCode;

use super::{complete, default_pair, poll, receive, request_streams, send, settle};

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
    super::read_frame(&client, &server, &mut second.server_receive).unwrap();
    let mut rx = first
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let Removed { value, rest } = second
        .server_receive
        .take::<hatate_connection_datagram::Part>();
    drop(value);
    let body = rest.into_only().into_data_stream().unwrap();
    let mut a = first
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut b = second
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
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
            super::read_frame(&client, &server, &mut streams.server_receive).unwrap();
            let mut tx = streams
                .client_send
                .part_mut::<hatate_connection_datagram::Part>()
                .share_sender();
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
            } = streams
                .server_receive
                .take::<hatate_connection_datagram::Part>();
            let body = rest.into_only().into_data_stream().unwrap();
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
        super::read_frame(&client, &server, &mut streams.server_receive).unwrap();
        let mut tx = streams
            .client_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender();
        if early {
            send(&mut tx, Bytes::from_static(b"before")).unwrap();
            settle(&client, &server);
        }
        let reader = streams
            .server_receive
            .take::<hatate_connection::Http>()
            .value;
        let mut body = pin!(reader.into_data_stream().unwrap());
        streams
            .server_send
            .part::<hatate_connection_datagram::Part>()
            .forbid_datagrams()
            .unwrap();
        if !early {
            send(&mut tx, Bytes::from_static(b"after")).unwrap();
            settle(&client, &server);
        }
        let result = complete(
            &client,
            &server,
            nitori_io::AtEndHostExt::at_end(body.as_mut()),
        );
        assert!(matches!(
            result,
            Err(ReadRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            })
        ));
    }
}
