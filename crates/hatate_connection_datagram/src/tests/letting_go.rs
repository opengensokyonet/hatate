//! What happens as the components and their copies are dropped.
use hatate_connection::{LookupBy, protocol::stream_ends::StreamEndPart};
use nitori_sync::IsExclusive;

use super::*;
use crate::{HttpDatagramReceiveComponent as _, HttpDatagramSendComponent as _};

/// The payload of a datagram that tells when it is dropped, whose first byte is
/// the Quarter Stream ID 0.
struct Kept(#[expect(dead_code, reason = "its count tells whether it lives")] Arc<()>);

impl AsRef<[u8]> for Kept {
    fn as_ref(&self) -> &[u8] {
        b"\0kept"
    }
}

/// Sends the server a datagram for the first stream, and gives a count that is
/// 1 once nothing keeps the payload.
fn kept_by_server(pair: &Pair) -> Arc<()> {
    let count = Arc::new(());
    let payload = Bytes::from_owner(Kept(count.clone()));
    pair.client.layer.send_datagram(payload).unwrap();
    pair.settle();
    assert_eq!(Arc::strong_count(&count), 2);
    count
}

#[test]
fn only_the_last_holder_of_a_direction_tells_the_connection() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(extended("unlisted"));
    let copies = [
        server.receive.share_receiver(),
        server.receive.share_receiver(),
    ];
    let sender = server.send.share_sender();
    let count = kept_by_server(&pair);
    let connection = &pair.server;
    assert_eq!(connection.borrows(|| drop(server.receive)), 0);
    assert_eq!(connection.borrows(|| drop(server.send)), 0);
    let [first, last] = copies;
    assert_eq!(connection.borrows(|| drop(first)), 0);
    assert_eq!(Arc::strong_count(&count), 2);
    assert_eq!(connection.borrows(|| drop(last)), 1);
    assert_eq!(Arc::strong_count(&count), 1);
    assert_eq!(connection.borrows(|| drop(sender)), 1);
}

#[test]
fn a_component_without_copies_drops_what_waits() {
    for own_queue in [false, true] {
        let pair = Pair::new();
        let (_client, server) = pair.request(extended("unlisted"));
        if own_queue {
            server.receive.move_to_stream_queue().unwrap();
        }
        let count = kept_by_server(&pair);
        assert_eq!(pair.server.borrows(|| drop(server.receive)), 1);
        assert_eq!(Arc::strong_count(&count), 1);
        // No later one is kept either.
        let payload = Bytes::from_owner(Kept(count.clone()));
        pair.client.layer.send_datagram(payload).unwrap();
        pair.settle();
        assert_eq!(Arc::strong_count(&count), 1);
    }
}

#[test]
fn a_datagram_is_noted_without_a_receiver() {
    // It came before the receiver was gone, or after that.
    for before in [false, true] {
        let pair = Pair::new();
        let (_client, server) = pair.request(get());
        let Ends {
            id,
            mut reader,
            mut writer,
            receive,
            send,
        } = server;
        let datagram = || pair.datagram_to_server(0, b"unwanted");
        if before {
            datagram();
        }
        drop(receive);
        if !before {
            datagram();
        }
        pair.complete(reader.next_frame::<Headers>()).unwrap();
        assert!(
            matches!(
                pair.complete(HeadersFrame(response(200)).encode_into(&mut writer)),
                Err(WriteRequestStreamError::DatagramWithoutSemantics)
            ),
            "{id:?}"
        );
        drop(send);
    }
}

#[test]
fn a_component_is_exclusive_while_it_has_no_copies() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(extended("unlisted"));
    let exclusive = |server: &Ends<Server>| {
        let both = IsExclusive::is_exclusive(&server.receive);
        assert_eq!(StreamEndPart::is_exclusive(&server.receive), both);
        (both, IsExclusive::is_exclusive(&server.send))
    };
    assert_eq!(exclusive(&server), (true, true));
    let copy = server.receive.share_receiver();
    assert_eq!(exclusive(&server), (false, true));
    let sender = server.send.share_sender();
    assert_eq!(exclusive(&server), (false, false));
    drop((copy, sender));
    assert_eq!(exclusive(&server), (true, true));

    let copy = server.receive.share_receiver();
    assert!(!copy.is_exclusive());
    drop(server.receive);
    assert!(copy.is_exclusive());
}

#[test]
fn a_complete_end_lets_go_in_one_borrow() {
    let pair = Pair::new();
    let mut client = pair.open();
    pair.write(&mut client, extended("unlisted")).unwrap();
    let BidirectionalStream { receive, send } = pair.accept_stream();
    let mut receive = receive.into_end();
    let (waiting, waker) = task();
    assert!(receive_once!(receive, &waker).is_pending());
    drop(waker);
    assert_eq!(pair.server.borrows(|| drop(receive)), 1);
    pair.settle();
    assert_eq!(Arc::strong_count(&waiting), 1);
    assert_eq!(pair.server.borrows(|| drop(send)), 1);
    // The stream was stopped and reset.
    let read = pair.complete(client.reader.next_frame::<Headers>());
    assert!(matches!(read, Err(ReadRequestStreamError::Stream { .. })));
}

#[test]
fn a_complete_end_drops_what_waits_unless_a_copy_can_take_it() {
    for copied in [false, true] {
        let pair = Pair::new();
        let mut client = pair.open();
        pair.write(&mut client, extended("unlisted")).unwrap();
        let mut receive = pair.accept_stream().receive.into_end();
        let copy = copied
            .then(|| LookupBy::<DatagramReceiveTag, _>::get_by_mut(&mut receive).share_receiver());
        let count = kept_by_server(&pair);
        assert_eq!(pair.server.borrows(|| drop(receive)), 1);
        // The end closed the receiving side, but what came before stays.
        assert_eq!(Arc::strong_count(&count), if copied { 2 } else { 1 });
        drop(copy);
        assert_eq!(Arc::strong_count(&count), 1);
    }
}

#[test]
fn a_component_that_waits_withdraws_that_though_it_has_copies() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(extended("unlisted"));
    let mut copy = server.receive.share_receiver();
    let (waiting, waker) = task();
    assert!(receive_once!(server.receive, &waker).is_pending());
    drop(waker);
    assert_eq!(pair.server.borrows(|| drop(server.receive)), 1);
    pair.settle();
    assert_eq!(Arc::strong_count(&waiting), 1);
    pair.datagram_to_server(0, b"one");
    assert_eq!(payload(receive_once!(copy)), item(b"one"));
}
