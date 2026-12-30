//! What a receiver is given, what waits for it, and which tasks are woken.
use hatate_connection::{
    ReleasedReceiveStream, driver_declarations::Wakes, protocol::RequestAbortHandle,
};
use nitori_driver::need::Ref;
use sakuya_var_int::VarInt;

use super::{sending::Borrowing, *};
use crate::{DatagramDriverArgs, streams::StreamDatagrams};

/// An extended CONNECT whose head the server read.
fn undecided(pair: &Pair) -> (Ends<Client>, Ends<Server>) {
    let (client, mut server) = pair.request(extended());
    pair.read_head(&mut server);
    (client, server)
}

fn bounds(datagrams: usize) -> QueueBounds {
    QueueBounds {
        bytes: datagrams * crate::DATAGRAM_OVERHEAD + 12,
    }
}

/// How many streams of the server have a count of the datagrams they lost.
fn counted(pair: &Pair) -> usize {
    pair.server
        .shared
        .driver
        .borrow_mut()
        .lend::<Ref<StreamDatagrams<Numbering>>, _>(StreamDatagrams::counted)
        .expect("the driver can be entered")
}

#[test]
fn datagrams_keep_their_order_and_metadata_wherever_they_wait() {
    let pair = Pair::new();
    let mut client = pair.open();
    pair.datagram_to_server(0, b"unseen");
    pair.write(&mut client, extended()).unwrap();
    pair.settle();
    pair.datagram_to_server(0, b"unclaimed");
    let mut server = pair.accept();
    server.receive.move_to_stream_queue().unwrap();
    pair.datagram_to_server(0, b"queued");
    pair.server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    pair.settle();
    for (value, metadata) in [
        (item(b"unseen"), 1),
        (item(b"unclaimed"), 2),
        (item(b"queued"), 3),
    ] {
        assert_eq!(
            receive_once!(server.receive),
            Poll::Ready(Ok(Some(Value { value, metadata })))
        );
    }
    assert_eq!(receive_once!(server.receive), Poll::Ready(Ok(None)));
}

#[test]
fn only_a_poll_uses_the_datagrams() {
    let pair = Pair::new();
    let (_client, mut server) = undecided(&pair);
    let mut copy = server.receive.share_receiver();
    drop(copy.clone());
    drop(copy.receive_item_unpin());
    assert_eq!(server.receive.lost_before_accept(), 0);
    // The queue of the stream is not a use, nor is the end of the fallback.
    server.receive.move_to_stream_queue().unwrap();
    server.receive.disable_fallback().unwrap();
    assert_eq!(
        server.receive.forbid_datagrams(),
        Err(DatagramControlError::AlreadyAppManaged)
    );

    // A poll is, though its future is dropped.
    assert!(receive_once!(copy).is_pending());
    assert_eq!(
        server.receive.forbid_datagrams(),
        Err(DatagramControlError::AlreadyOpen)
    );
}

#[test]
fn a_direction_that_stopped_gives_what_waits_unless_it_is_drained() {
    type Stop = fn(&DatagramReceiver<Counted>) -> Result<(), NoDatagramSemanticsError>;
    let cases: [(Stop, Option<Bytes>); 2] = [
        (|copy| copy.stop_receiving(), Some(item(b"waits"))),
        (|copy| copy.drain(), None),
    ];
    for (stop, expected) in cases {
        let pair = Pair::new();
        let (_client, mut server) = undecided(&pair);
        pair.datagram_to_server(0, b"waits");
        stop(&server.receive.share_receiver()).unwrap();
        pair.datagram_to_server(0, b"late");
        if let Some(expected) = expected {
            assert_eq!(payload(receive_once!(server.receive)), expected);
        }
        assert_eq!(receive_once!(server.receive), Poll::Ready(Ok(None)));
        assert_eq!(
            server.receive.forbid_datagrams(),
            Err(DatagramControlError::AlreadyOpen)
        );
    }
}

#[test]
fn a_receiver_that_gave_up_does_not_take_the_wake_of_another() {
    let pair = Pair::new();
    let (_client, mut server) = undecided(&pair);
    let mut copy = server.receive.share_receiver();
    let (first, first_waker) = task();
    let (second, second_waker) = task();
    // The future of the first is dropped, and the receiver is not.
    assert!(receive_once!(server.receive, &first_waker).is_pending());
    assert!(receive_once!(copy, &second_waker).is_pending());
    pair.datagram_to_server(0, b"one");
    assert_eq!((first.woken(), second.woken()), (1, 1));
    assert_eq!(payload(receive_once!(copy)), item(b"one"));
}

#[test]
fn a_receiver_has_one_registration_until_it_is_polled_again_or_dropped() {
    let pair = Pair::new();
    let (_client, mut server) = undecided(&pair);
    let (first, first_waker) = task();
    let (second, second_waker) = task();
    assert!(receive_once!(server.receive, &first_waker).is_pending());
    drop(first_waker);
    // The dropped future left its task registered.
    assert_eq!(Arc::strong_count(&first), 2);
    assert!(receive_once!(server.receive, &second_waker).is_pending());
    drop(second_waker);
    pair.settle();
    assert_eq!(Arc::strong_count(&first), 1);
    assert_eq!(Arc::strong_count(&second), 2);

    // A copy starts without one, and withdraws only its own.
    let copy = server.receive.share_receiver();
    assert_eq!(pair.server.borrows(|| drop(copy.clone())), 0);
    drop(copy);
    assert_eq!(Arc::strong_count(&second), 2);

    drop(server.receive);
    pair.settle();
    assert_eq!(Arc::strong_count(&second), 1);
    assert_eq!((first.woken(), second.woken()), (0, 0));
}

#[test]
fn a_registration_ends_with_the_copy_that_made_it() {
    let pair = Pair::new();
    let (_client, mut server) = undecided(&pair);
    let mut copy = server.receive.share_receiver();
    let (waiting, waker) = task();
    assert!(receive_once!(copy, &waker).is_pending());
    drop(waker);
    // The component stays, so this withdraws the registration alone.
    assert_eq!(pair.server.borrows(|| drop(copy)), 1);
    pair.settle();
    assert_eq!(Arc::strong_count(&waiting), 1);
    pair.datagram_to_server(0, b"one");
    assert_eq!(waiting.woken(), 0);
    assert_eq!(payload(receive_once!(server.receive)), item(b"one"));
}

#[test]
fn a_waker_is_dropped_while_nothing_borrows_the_connection() {
    type Release = fn(&Pair, DatagramReceive<Counted>);
    let releases: [Release; 5] = [
        // Another task takes its place.
        |_, mut receive| assert!(receive_once!(receive).is_pending()),
        |_, receive| drop(receive),
        |pair, _receive| drop(pair.server.driver.take()),
        |pair, _receive| pair.datagram_to_server(0, b"one"),
        |pair, _receive| {
            pair.server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            pair.settle();
        },
    ];
    for release in releases {
        let pair = Pair::new();
        let (_client, server) = undecided(&pair);
        let mut receive = server.receive;
        let (dropped, borrowing) = Borrowing::new(&pair.server.shared);
        let waker = Waker::from(Arc::new(borrowing));
        assert!(receive_once!(receive, &waker).is_pending());
        drop(waker);
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        release(&pair, receive);
        pair.settle();
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
    }
}

/// What can end the datagrams that the server receives.
struct Ending {
    client_writer: Option<Writer<Client>>,
    reader: Option<Reader<Server>>,
    receive: DatagramReceive<Counted>,
    send: DatagramSend<Counted>,
}

#[test]
fn everything_that_ends_the_datagrams_wakes_every_receiver() {
    type Finish = fn(&Pair, &mut Ending);
    let finishes: [Finish; 7] = [
        |_, ending| ending.receive.stop_receiving().unwrap(),
        |_, ending| ending.send.close_datagrams().unwrap(),
        // The server reads the stream to its end.
        |pair, ending| {
            let writer = ending.client_writer.take().unwrap();
            writer.finish().unwrap();
            pair.settle();
            let reader = ending.reader.as_mut().unwrap();
            let end = pair.complete(reader.next_frame::<Headers>()).unwrap();
            assert!(end.is_none());
        },
        |_, ending| drop(ending.reader.take()),
        |pair, _| {
            pair.server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            pair.settle();
        },
        |pair, _| drop(pair.server.driver.take()),
        |pair, _| {
            pair.client.layer.close(ErrorCode::H3_NO_ERROR);
            pair.settle();
        },
    ];
    for (index, finish) in finishes.into_iter().enumerate() {
        let pair = Pair::new();
        let (client, server) = undecided(&pair);
        let Ends {
            reader: _client_reader,
            writer: client_writer,
            receive: _client_receive,
            send: _client_send,
            ..
        } = client;
        let Ends {
            reader,
            writer: _writer,
            receive,
            send,
            ..
        } = server;
        let mut ending = Ending {
            client_writer: Some(client_writer),
            reader: Some(reader),
            receive,
            send,
        };
        let mut copy = ending.receive.share_receiver();
        let (first, first_waker) = task();
        let (second, second_waker) = task();
        assert!(receive_once!(ending.receive, &first_waker).is_pending());
        assert!(receive_once!(copy, &second_waker).is_pending());
        finish(&pair, &mut ending);
        pair.settle();
        assert_eq!((first.woken(), second.woken()), (1, 1), "{index}");
        assert_eq!(receive_once!(ending.receive), Poll::Ready(Ok(None)));
        assert_eq!(receive_once!(copy), Poll::Ready(Ok(None)));
    }
}

#[test]
fn the_datagrams_dropped_before_the_request_was_accepted_are_counted() {
    let pair = Pair::with(
        Config::enabled(),
        Config {
            unclaimed: bounds(2),
            ..Config::enabled()
        },
    );
    let mut first = pair.open();
    let mut second = pair.open();
    pair.write(&mut first, extended()).unwrap();
    pair.write(&mut second, extended()).unwrap();
    pair.settle();
    for payload in [&b"1"[..], b"2", b"3", b"4", b"5"] {
        pair.datagram_to_server(0, payload);
    }
    pair.datagram_to_server(1, b"other");
    assert_eq!(counted(&pair), 1);

    let mut server = pair.accept();
    assert_eq!(server.id, first.id);
    assert_eq!(server.receive.lost_before_accept(), 4);
    assert_eq!(counted(&pair), 0);
    assert_eq!(payload(receive_once!(server.receive)), item(b"5"));
    let other = pair.accept();
    assert_eq!(other.receive.lost_before_accept(), 0);

    // What is dropped after that is not counted.
    for payload in [&b"1"[..], b"2", b"3"] {
        pair.datagram_to_server(1, payload);
    }
    assert_eq!(other.receive.lost_before_accept(), 0);
    assert_eq!(first.receive.lost_before_accept(), 0);
}

#[test]
fn early_evictions_accumulate_across_arrival_and_are_released_on_accept() {
    let pair = Pair::with(
        Config::enabled(),
        Config {
            unclaimed: bounds(1),
            ..Config::enabled()
        },
    );
    for quarter in 0..32 {
        // Keep one eligible ordinal as the cumulative limit grows.
        pair.client
            .layer
            .limit_bidirectional_streams(u64::from(quarter) + 1);
        pair.datagram_to_server(quarter, b"early");
        pair.datagram_to_server(quarter, b"next");
        assert_eq!(counted(&pair), 1);
        let mut request = pair.open();
        pair.write(&mut request, extended()).unwrap();
        pair.settle();
        pair.datagram_to_server(quarter, b"last");
        let mut server = pair.accept();
        assert_eq!(counted(&pair), 0);
        assert_eq!(server.receive.lost_before_accept(), 2);
        assert_eq!(payload(receive_once!(server.receive)), item(b"last"));
    }
}

#[test]
fn unknown_client_requests_never_occupy_the_client_buffer_or_loss_table() {
    let pair = Pair::with(
        Config {
            unclaimed: bounds(1),
            ..Config::enabled()
        },
        Config::enabled(),
    );
    for quarter in 0..64 {
        pair.datagram_to_client(quarter, b"unknown");
    }
    pair.client
        .shared
        .driver
        .borrow_mut()
        .lend::<Ref<StreamDatagrams<Numbering>>, _>(|datagrams| {
            assert_eq!(datagrams.counted(), 0);
            assert_eq!(datagrams.unclaimed(), (vec![], 0));
        })
        .unwrap();
    let first = pair.open();
    assert_eq!(first.receive.lost_before_accept(), 0);
}

#[test]
fn datagrams_that_are_dropped_with_the_connection_wake_the_receivers() {
    let (layer, _peer) = memory_layers();
    let args = DatagramDriverArgs {
        stream_queue: QueueBounds::default(),
        unclaimed: QueueBounds::default(),
        sent_h3_datagram: true,
    };
    let mut datagrams = StreamDatagrams::new(args, Numbering::new(layer), Wakes::of_connection());
    let stream = StreamId::new(VarInt::from_u32(0));
    datagrams.delivered(stream, RequestAbortHandle::for_test());
    let (waiting, waker) = task();
    let waits = datagrams.with_store(|store, effects| {
        store
            .poll_receive(stream, &mut None, &waker, true, effects)
            .is_pending()
    });
    assert!(waits);
    drop(datagrams);
    assert_eq!(waiting.woken(), 1);
}

#[test]
fn a_datagram_that_was_dropped_before_the_request_was_accepted_still_aborts_it() {
    let pair = Pair::with(
        Config::enabled(),
        Config {
            unclaimed: bounds(1),
            ..Config::enabled()
        },
    );
    let (mut first, mut second) = (pair.open(), pair.open());
    pair.write(&mut first, get()).unwrap();
    pair.write(&mut second, get()).unwrap();
    pair.settle();
    pair.datagram_to_server(0, b"dropped");
    pair.datagram_to_server(1, b"in its place");
    let mut server = pair.accept();
    pair.read_head(&mut server);
    assert_eq!(server.receive.lost_before_accept(), 1);
    assert_eq!(
        pair.write(&mut server, response(200)),
        Err(WriteFailure::DatagramWithoutSemantics)
    );
}

#[test]
fn the_count_of_a_stream_that_carries_no_request_is_forgotten() {
    let pair = Pair::with(
        Config::enabled(),
        Config {
            unclaimed: bounds(1),
            ..Config::enabled()
        },
    );
    let stream = pair.client.layer.open_bidirectional();
    // The first byte of a frame head, so that the stream is there.
    stream.send.write(&[0x01]);
    pair.settle();
    pair.datagram_to_server(0, b"one");
    pair.datagram_to_server(0, b"two");
    assert_eq!(counted(&pair), 1);
    let mut send = stream.send;
    hatate_connection::quic::ResetStream::reset(&mut send, ErrorCode::H3_REQUEST_CANCELLED);
    pair.settle();
    assert_eq!(counted(&pair), 0);
}

#[test]
fn a_datagram_without_a_whole_quarter_stream_id_fails_the_connection() {
    // Nothing, part of a varint, and 2^60.
    for malformed in [
        &[][..],
        &[0x40],
        &[0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ] {
        let pair = Pair::new();
        pair.client
            .layer
            .send_datagram(Bytes::copy_from_slice(malformed))
            .unwrap();
        pair.settle();
        assert_eq!(pair.server.layer.closed(), Some((true, H3_DATAGRAM_ERROR)));
    }
}

#[test]
fn a_datagram_after_a_stream_that_was_taken_was_read_to_its_end_aborts_nothing() {
    // The connection learns from the stream itself that it was read.
    for used in [false, true] {
        let pair = Pair::new();
        let (client, server) = pair.request(extended());
        let Ends {
            id: _,
            reader,
            mut writer,
            mut receive,
            send: _send,
        } = server;
        if used {
            assert!(receive_once!(receive).is_pending());
        } else {
            receive.forbid_datagrams().unwrap();
        }
        client.writer.finish().unwrap();
        pair.settle();
        let Ok(ReleasedReceiveStream::Frames(frames)) = reader.into_stream() else {
            panic!("the head of the first frame was read");
        };
        let mut stream = frames.into_parts().io.into_inner();
        let mut head = vec![];
        pair.complete(stream.read_to_end_unpin(&mut head)).unwrap();
        assert!(!head.is_empty());
        pair.datagram_to_server(0, b"late");
        if used {
            assert_eq!(receive_once!(receive), Poll::Ready(Ok(None)));
        }
        pair.complete(HeadersFrame(response(200)).encode_into(&mut writer))
            .unwrap();
    }
}

#[test]
fn a_datagram_after_the_stream_was_read_to_its_end_aborts_nothing() {
    let pair = Pair::new();
    let (client, mut server) = pair.request(get());
    pair.read_head(&mut server);
    client.writer.finish().unwrap();
    pair.settle();
    let end = pair
        .complete(server.reader.next_frame::<Headers>())
        .unwrap();
    assert!(end.is_none());
    pair.datagram_to_server(0, b"late");
    pair.write(&mut server, response(200)).unwrap();
}
