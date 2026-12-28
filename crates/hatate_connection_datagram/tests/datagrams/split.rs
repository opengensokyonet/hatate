//! The components of the datagrams, their copies and the ends they are in: each
//! tells whether it shares the datagrams of its direction, and what is taken
//! out of an end goes on without it.
use std::{pin::pin, task::Poll};

use bytes::Bytes;
use hatate_connection::{HeadersFrame, Removed, RequestStreamFrame};
use hatate_connection_datagram::{HttpDatagramControl as _, SendHttpDatagramError};
use hatate_connection_extended_connect::Headers;
use hatate_wire::error_code::ErrorCode;
use nitori_codec::EncodeInto as _;
use nitori_io::prelude::*;
use nitori_sync::IsExclusive;

use super::{
    bytes, complete, default_pair, finish, poll, read_to_end, receive, request_streams, response,
    send, settle, write_head,
};

#[test]
fn the_components_and_the_rest_of_their_ends_go_on_apart() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server);
    let Removed {
        value: mut sending,
        rest: writing,
    } = streams
        .client_send
        .take::<hatate_connection_datagram::Part>();
    let Removed {
        value: mut receiving,
        rest: reading,
    } = streams
        .server_receive
        .take::<hatate_connection_datagram::Part>();
    assert!(sending.is_exclusive());
    assert!(receiving.is_exclusive());
    let mut sender = sending.share_sender();
    let mut receiver = receiving.share_receiver();
    assert!(!sending.is_exclusive());
    assert!(!receiving.is_exclusive());

    send(&mut sender, Bytes::from_static(b"queued")).unwrap();
    send(&mut sending, Bytes::from_static(b"later")).unwrap();
    settle(&client, &server);
    let queued = complete(&client, &server, receive(&mut receiver)).unwrap();
    assert_eq!(bytes(queued.unwrap()), b"queued");
    drop(sender);
    drop(receiver);
    assert!(sending.is_exclusive());
    assert!(receiving.is_exclusive());
    let later = complete(&client, &server, receiving.receive_item_unpin()).unwrap();
    assert_eq!(bytes(later.unwrap().value), b"later");

    let mut reader = reading.into_only();
    let head = complete(&client, &server, reader.next_frame::<Headers>());
    assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
    writing.into_only().finish().unwrap();
    let end = complete(&client, &server, reader.next_frame::<Headers>());
    assert!(matches!(end, Ok(None)));
}

#[test]
fn a_copy_shares_its_direction_with_the_complete_end() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let sender = streams
        .server_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    assert!(!streams.server_send.is_exclusive());
    assert!(streams.server_receive.is_exclusive());
    let receiver = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    assert!(!streams.server_receive.is_exclusive());
    assert!(!sender.is_exclusive());
    assert!(!receiver.is_exclusive());

    let sending = streams
        .server_send
        .take::<hatate_connection_datagram::Part>();
    let receiving = streams
        .server_receive
        .take::<hatate_connection_datagram::Part>();
    assert!(!sending.value.is_exclusive());
    assert!(!receiving.value.is_exclusive());
    drop(sender);
    assert!(sending.value.is_exclusive());
    assert!(!receiving.value.is_exclusive());
    drop(receiver);
    assert!(receiving.value.is_exclusive());
    let mut writer = sending.rest.into_only();
    let head = HeadersFrame(response(200));
    complete(&client, &server, head.encode_into(&mut writer)).unwrap();
    writer.finish().unwrap();
}

#[test]
fn complete_ends_count_only_the_copies_of_their_own_direction_after_teardown() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let receiver = streams
        .client_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    assert!(!streams.client_receive.is_exclusive());
    assert!(!streams.client_send.is_exclusive());
    assert!(streams.server_receive.is_exclusive());
    assert!(streams.server_send.is_exclusive());

    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    assert!(client.ended.get());
    assert!(!streams.client_receive.is_exclusive());
    assert!(!streams.client_send.is_exclusive());
    drop(receiver);
    assert!(streams.client_receive.is_exclusive());
    assert!(!streams.client_send.is_exclusive());
    drop(sender);
    assert!(streams.client_send.is_exclusive());
}

#[test]
fn both_ends_stay_usable_without_datagram_semantics() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    // Asking for exclusivity is no use of the datagrams.
    assert!(streams.server_receive.is_exclusive());
    assert!(streams.server_send.is_exclusive());
    write_head(&client, &server, &mut streams.server_send, response(200)).unwrap();
    let receiver = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    streams
        .server_receive
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    drop(receiver);
    assert!(streams.server_receive.is_exclusive());
    assert!(streams.server_send.is_exclusive());
    finish(streams.client_send);
    read_to_end(&client, &server, &mut streams.server_receive);
    finish(streams.server_send);
    read_to_end(&client, &server, &mut streams.client_receive);
}

#[test]
fn the_last_copy_is_exclusive_when_the_original_end_is_released() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut receiver = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    send(&mut sender, Bytes::from_static(b"before fin")).unwrap();
    settle(&client, &server);
    finish(streams.client_send);
    assert!(sender.is_exclusive());
    read_to_end(&client, &server, &mut streams.server_receive);
    assert!(!receiver.is_exclusive());
    drop(streams.server_receive);
    assert!(receiver.is_exclusive());
    let queued = complete(&client, &server, receive(&mut receiver)).unwrap();
    assert_eq!(bytes(queued.unwrap()), b"before fin");
    let end = complete(&client, &server, receive(&mut receiver)).unwrap();
    assert!(end.is_none());
}

#[test]
fn a_component_keeps_its_queue_across_connection_end() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let Removed {
        value: mut receiving,
        rest: _reading,
    } = streams
        .client_receive
        .take::<hatate_connection_datagram::Part>();
    let mut receiver = receiving.share_receiver();
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    assert_eq!(poll(pin!(receive(&mut receiver))), Poll::Pending);
    send(
        &mut streams
            .server_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"retained"),
    )
    .unwrap();
    settle(&client, &server);
    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    assert!(client.ended.get());

    assert!(!receiving.is_exclusive());
    let mut late = receiving.share_receiver();
    drop(receiving);
    assert!(!late.is_exclusive());
    drop(receiver);
    assert!(late.is_exclusive());
    let payload = complete(&client, &server, receive(&mut late)).unwrap();
    assert_eq!(bytes(payload.unwrap()), b"retained");
    let end = complete(&client, &server, receive(&mut late)).unwrap();
    assert!(end.is_none());

    assert!(!streams.client_send.is_exclusive());
    let Removed {
        value: mut sending,
        rest: _writing,
    } = streams
        .client_send
        .take::<hatate_connection_datagram::Part>();
    assert!(!sending.is_exclusive());
    drop(sender);
    assert!(sending.is_exclusive());
    sender = sending.share_sender();
    assert!(!sending.is_exclusive());
    assert!(!sender.is_exclusive());
    assert!(matches!(
        send(&mut sender, Bytes::from_static(b"after end")),
        Err(SendHttpDatagramError::ConnectionEnded { .. })
    ));
    drop(sending);
    assert!(sender.is_exclusive());
}
