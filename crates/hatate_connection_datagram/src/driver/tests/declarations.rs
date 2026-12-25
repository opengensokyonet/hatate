//! Who answers for the datagrams of a request, and what becomes of those that
//! come meanwhile.
use hatate_connection_extended_connect::Headers as ExtendedHeaders;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{field::FieldSection, protocol::Protocol};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_driver::nitori_hetero::sum::Sum2;
use nitori_io::{calls::SendError, prelude::*};
use nitori_sync::IsExclusive;

use super::*;
use crate::{
    DatagramControlError, DatagramReceiveTag, DatagramSendTag, HttpDatagramReceiveComponent as _,
    HttpDatagramSendComponent as _, NoDatagramSemanticsError, QueueBounds, SendHttpDatagramError,
};
use hatate_connection::{LookupBy, Removed};

/// `CONNECT https://x/` with `:protocol` "u", which nothing here knows: the
/// connection decides nothing about it before its final response.
const EXTENDED_CONNECT: &[u8] = b"\x01\x15\0\0\xcf\x27\x02:protocol\x01u\xd7\xc1\x50\x01x";

/// As [`final_response`], with extended CONNECT.
fn extended_response() -> ExtendedHeaders {
    let Headers {
        pseudo: PseudoHeaders::Response(status),
        fields,
    } = final_response()
    else {
        unreachable!("it is a response");
    };
    ExtendedHeaders {
        pseudo: PseudoHeaders::Response(status),
        fields,
    }
}

/// As [`server`], with extended CONNECT.
fn extended_server(config: Config) -> (MemoryLayer, Shared<Both>) {
    let (client, server) = memory_layers();
    let driver = ConnectionDriver::<Both>::with_settings(
        server,
        Role::Server,
        ConnectionConfig::default(),
        list![(), Default::default(), config],
    );
    (client, Rc::new(RefCell::new(driver)))
}

/// Accepts the next request.
fn accept<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>>(
    shared: &Shared<T>,
) -> BidirectionalStream<Reader<T>, Writer<T>> {
    match poll(pin!(ConnectionHandle::new(shared.clone()).accept_request())) {
        Poll::Ready(Ok(request)) => request,
        _ => panic!("the server accepts the request"),
    }
}

#[test]
fn undecided_datagrams_survive_copies_and_a_server_response() {
    let (client, shared) = extended_server(Config::default());
    client.send_datagram(datagram(0, b"A")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(kept(&shared, stream(0)), (None, vec![stream(0)]));
    let opened = client.open_bidirectional();
    opened.send.write(EXTENDED_CONNECT);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let BidirectionalStream {
        receive: mut reader,
        send: writer,
    } = accept(&shared);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    assert!(matches!(
        poll(pin!(reader.next_frame::<ExtendedHeaders>())),
        Poll::Ready(Ok(Some(_)))
    ));
    let mut receive = reader.into_end();
    let mut send = writer.into_end();
    let rx = LookupBy::<DatagramReceiveTag, _>::get_by_mut(&mut receive).share_receiver();
    let tx = LookupBy::<DatagramSendTag, _>::get_by_mut(&mut send).share_sender();
    assert!(!receive.is_exclusive());
    assert!(!send.is_exclusive());
    client.send_datagram(datagram(0, b"B")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert!(matches!(
        poll(pin!(
            HeadersFrame(extended_response()).encode_into(&mut RequestStreamWriter::new(&mut send))
        )),
        Poll::Ready(Ok(()))
    ));
    client.send_datagram(datagram(0, b"C")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0); 3]));
    drop((rx, tx));
    assert!(receive.is_exclusive());
    assert!(send.is_exclusive());
    assert_eq!(opened.receive.reset_code(), None);
    assert_eq!(opened.send.stopped(), None);
    drop((receive, send));
    assert_eq!(kept(&shared, stream(0)), (None, vec![]));
}

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

#[test]
fn undecided_datagrams_do_not_change_a_client_response() {
    let (client, server) = memory_layers();
    let shared: Shared<Both> = Rc::new(RefCell::new(ConnectionDriver::<Both>::new(
        client,
        Role::Client,
    )));
    // SETTINGS with extended CONNECT and HTTP Datagrams.
    let control = server.open_unidirectional();
    control.write(&[0x00, 0x04, 0x04, 0x08, 0x01, 0x33, 0x01]);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let handle = ConnectionHandle::new(shared.clone());
    let Poll::Ready(Ok(mut request)) = poll(pin!(handle.open_request())) else {
        panic!("expected to open");
    };
    let head = ExtendedHeaders {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Protocol::from_static("u").unwrap()),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"x").unwrap())),
            path: allow(PathAndQuery::ROOT),
        })),
        fields: FieldSection::new(),
    };
    assert!(matches!(
        poll(pin!(HeadersFrame(head).encode_into(&mut request.send))),
        Poll::Ready(Ok(()))
    ));
    let stream_peer = server.accept_bidirectional().unwrap();
    server.send_datagram(datagram(0, b"early")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    for index in [24, 25] {
        stream_peer.send.write(&status_frame(index));
        assert!(matches!(
            poll(pin!(request.receive.next_frame::<ExtendedHeaders>())),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    }
    server.send_datagram(datagram(0, b"late")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0); 2]));
    assert_eq!(stream_peer.receive.reset_code(), None);
    assert_eq!(stream_peer.send.stopped(), None);
}

#[test]
fn a_get_and_a_datagram_meet_in_either_order() {
    for early in [true, false] {
        let (client, shared) = server(Config::default());
        let opened = open_request(&client);
        if early {
            client.send_datagram(datagram(0, b"A")).unwrap();
        }
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let request = accept(&shared);
        let mut receive = request.receive.into_end();
        let mut send = request.send.into_end();
        let mut receiver =
            LookupBy::<DatagramReceiveTag, _>::get_by_mut(&mut receive).share_receiver();
        let sender = LookupBy::<DatagramSendTag, _>::get_by_mut(&mut send).share_sender();
        assert_eq!(
            kept(&shared, stream(0)),
            (Some((0, 0)), if early { vec![stream(0)] } else { vec![] })
        );
        let mut reader = RequestStreamReader::new(receive);
        // The head shows that the request has no datagram semantics.
        match poll(pin!(reader.next_frame::<Headers>())) {
            Poll::Ready(Ok(Some(_))) => (),
            Poll::Ready(Ok(None)) => panic!("no head"),
            Poll::Ready(Err(e)) => panic!("head error: {e:?}"),
            Poll::Pending => panic!("head pending"),
        }
        let receive = reader.into_end();
        assert!(!receive.is_exclusive());
        assert!(!send.is_exclusive());
        if !early {
            assert_eq!(opened.receive.reset_code(), None);
            client.send_datagram(datagram(0, b"B")).unwrap();
            assert_eq!(settle(&mut shared.borrow_mut()), None);
        }
        assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
        assert_eq!(
            poll(pin!(receiver.receive_item_unpin())),
            Poll::Ready(Err(NoDatagramSemanticsError))
        );
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
        drop((sender, receiver));
        assert!(receive.is_exclusive());
        assert!(send.is_exclusive());
        // Nothing has attempted a response yet.
        let mut reader = RequestStreamReader::new(receive);
        let mut writer = RequestStreamWriter::new(send);
        let read = poll(pin!(reader.next_frame::<Headers>()));
        assert!(matches!(
            read,
            Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
        ));
        let written = poll(pin!(
            HeadersFrame(final_response()).encode_into(&mut writer)
        ));
        assert!(matches!(
            written,
            Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
        ));
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(opened.receive.read_available(), Vec::<u8>::new());
        assert_eq!(settle(&mut shared.borrow_mut()), None);
    }
}

#[test]
fn a_loss_between_dispatch_and_accept_keeps_no_payload_but_still_counts() {
    for oversized in [false, true] {
        let config = Config {
            unclaimed: QueueBounds {
                datagrams: core::num::NonZeroUsize::MIN,
                bytes: 1,
            },
            ..Config::default()
        };
        let (client, shared) = server(config);
        let opened = open_request(&client);
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        client
            .send_datagram(datagram(0, if oversized { b"ab" } else { b"" }))
            .unwrap();
        client.send_datagram(datagram(1, b"b")).unwrap();
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        assert_eq!(kept(&shared, stream(0)), (None, vec![stream(1)]));
        let request = accept(&shared);
        let receive = request.receive.into_end();
        let component = LookupBy::<DatagramReceiveTag, _>::get_by(&receive);
        assert_eq!(component.lost_before_accept(), 1);
        let mut reader = RequestStreamReader::new(receive);
        let mut writer = request.send;
        assert!(matches!(
            poll(pin!(reader.next_frame::<Headers>())),
            Poll::Ready(Ok(Some(_)))
        ));
        let written = poll(pin!(
            HeadersFrame(final_response()).encode_into(&mut writer)
        ));
        assert!(matches!(
            written,
            Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
        ));
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        drop((reader, writer));
        assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(kept(&shared, stream(0)), (None, vec![stream(1)]));
    }
}

#[test]
fn undecided_a_component_apart_from_its_end_can_forbid_before_the_first_response() {
    for receive_first in [false, true] {
        let (client, shared) = extended_server(Config::default());
        let opened = client.open_bidirectional();
        opened.send.write(EXTENDED_CONNECT);
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let request = accept(&shared);
        let Removed {
            value: receive,
            rest: reading,
        } = request.receive.into_end().take::<DatagramReceiveTag, _>();
        let Removed {
            value: send,
            rest: writing,
        } = request.send.into_end().take::<DatagramSendTag, _>();
        let mut reader = RequestStreamReader::new(reading);
        let mut writer = RequestStreamWriter::new(writing);
        assert!(matches!(
            poll(pin!(reader.next_frame::<ExtendedHeaders>())),
            Poll::Ready(Ok(Some(_)))
        ));
        if receive_first {
            client.send_datagram(datagram(0, b"first")).unwrap();
            assert_eq!(settle(&mut shared.borrow_mut()), None);
            receive.forbid_datagrams().unwrap();
        } else {
            send.forbid_datagrams().unwrap();
            assert_eq!(opened.send.stopped(), None);
            assert_eq!(opened.receive.reset_code(), None);
            client.send_datagram(datagram(0, b"last")).unwrap();
            assert_eq!(settle(&mut shared.borrow_mut()), None);
        }
        drop((send, receive));
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
        assert!(matches!(
            poll(pin!(
                HeadersFrame(extended_response()).encode_into(&mut writer)
            )),
            Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
        ));
        assert!(matches!(
            poll(pin!(reader.next_frame::<ExtendedHeaders>())),
            Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
        ));
        assert_eq!(opened.receive.read_available(), Vec::<u8>::new());
        assert_eq!(settle(&mut shared.borrow_mut()), None);
    }
}

#[test]
fn undecided_a_receive_uses_the_datagrams_and_a_send_that_must_wait_does_not() {
    let (client, shared) = server(Config::default());
    let _opened = open_request(&client);
    client.send_datagram(datagram(0, b"retained")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let request = accept(&shared);
    let mut receive = request.receive.into_end();
    let mut send = request.send.into_end();
    let mut rx = LookupBy::<DatagramReceiveTag, _>::get_by_mut(&mut receive).share_receiver();
    let mut tx = LookupBy::<DatagramSendTag, _>::get_by_mut(&mut send).share_sender();
    for _ in 0..2 {
        // The settings of the client have not arrived.
        assert_eq!(
            tx.sync_send_unpin(Bytes::new(), ()),
            Err(SendError::Receiver {
                source: SendHttpDatagramError::SettingsPending
            })
        );
        assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    }
    let Poll::Ready(Ok(Some(retained))) = poll(pin!(rx.receive_item_unpin())) else {
        panic!("the datagram that came is given");
    };
    assert_eq!(retained.value, Bytes::from_static(b"retained"));
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
    assert_eq!(
        send.forbid_datagrams(),
        Err(DatagramControlError::AlreadyOpen)
    );
    assert_eq!(
        send.sync_send_unpin(Bytes::new(), ()),
        Err(SendError::Receiver {
            source: SendHttpDatagramError::SettingsPending
        })
    );
}

#[test]
fn a_lower_get_still_reading_its_type_counts_a_datagram_even_after_an_eviction() {
    for discard in [false, true] {
        let local = Config {
            unclaimed: QueueBounds {
                datagrams: core::num::NonZeroUsize::MIN,
                bytes: 8,
            },
            ..Config::default()
        };
        let (client, shared) = server(local);
        let handle = ConnectionHandle::new(shared.clone());
        let lower = client.open_bidirectional();
        lower.send.write(&[0x40]);
        let _higher = open_request(&client);
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let mut higher = accept(&shared);
        assert_eq!(higher.receive.http().id(), stream(1));
        assert!(poll(pin!(handle.accept_request())).is_pending());
        client.send_datagram(datagram(0, b"a")).unwrap();
        if discard {
            client.send_datagram(datagram(2, b"b")).unwrap();
        }
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let left = if discard {
            vec![stream(2)]
        } else {
            vec![stream(0)]
        };
        assert_eq!(kept(&shared, stream(0)), (None, left));
        // The first field is now 40 01 instead of 01.
        lower.send.write(GET);
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let mut request = accept(&shared);
        assert_eq!(request.receive.http().id(), stream(0));
        let mut receive = request.receive.into_end();
        let component = LookupBy::<DatagramReceiveTag, _>::get_by_mut(&mut receive);
        assert_eq!(component.lost_before_accept(), u64::from(discard));
        let mut rx = component.share_receiver();
        let mut reader = RequestStreamReader::new(receive);
        assert!(matches!(
            poll(pin!(reader.next_frame::<Headers>())),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(
            poll(pin!(rx.receive_item_unpin())),
            Poll::Ready(Err(NoDatagramSemanticsError))
        );
        assert!(matches!(
            poll(pin!(
                HeadersFrame(final_response()).encode_into(&mut request.send)
            )),
            Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
        ));
        assert_eq!(lower.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        drop((reader, request.send));
        assert_eq!(lower.send.stopped(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(
            kept(&shared, stream(0)).1,
            if discard { vec![stream(2)] } else { vec![] }
        );
        assert_eq!(settle(&mut shared.borrow_mut()), None);
    }
}

#[test]
fn a_non_request_gives_back_an_eviction_mark_and_unclaimed_capacity() {
    use hatate_wire::frame::GoawayId;
    for refused_before_read in [true, false] {
        let (client, shared) = server(Config {
            unclaimed: crate::QueueBounds {
                datagrams: core::num::NonZeroUsize::MIN,
                bytes: 3,
            },
            ..Config::default()
        });
        let handle = ConnectionHandle::new(shared.clone());
        if refused_before_read {
            handle.send_goaway(GoawayId::new(VarInt::ZERO)).unwrap();
        }
        let lower = client.open_bidirectional();
        if !refused_before_read {
            lower.send.write(&[0x40]);
        }
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        client.send_datagram(datagram(0, b"wide")).unwrap();
        client.send_datagram(datagram(0, b"abc")).unwrap();
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let lost = || {
            shared
                .borrow_mut()
                .lend::<Ref<StreamDatagrams<MemoryLayer>>, _>(StreamDatagrams::counted)
                .unwrap()
        };
        assert_eq!(lost(), usize::from(!refused_before_read));
        if !refused_before_read {
            assert_eq!(kept(&shared, stream(0)), (None, vec![stream(0)]));
            // Completing the unknown frame (Length = 0) followed by FIN ends
            // the stream as an incomplete request. A truncated type followed
            // by FIN would end the connection.
            lower.send.write(&[0x10, 0x00]);
            lower.send.end();
            assert_eq!(settle(&mut shared.borrow_mut()), None);
            assert_eq!(
                lower.receive.reset_code(),
                Some(hatate_wire::error_code::ErrorCode::H3_REQUEST_INCOMPLETE)
            );
        }
        assert_eq!(lost(), 0);
        assert_eq!(kept(&shared, stream(0)), (None, vec![]));
        client.send_datagram(datagram(0, b"z")).unwrap();
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        assert_eq!(kept(&shared, stream(0)), (None, vec![]));
    }
}

#[test]
fn sharing_datagrams_and_releasing_nonfinal_handles_does_not_enter_the_driver() {
    let (client, shared) = server(Config::default());
    let _source = open_request(&client);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let request = accept(&shared);
    let mut read = request.receive.into_end();
    let mut write = request.send.into_end();
    let mut receive = {
        let _borrow = shared.borrow_mut();
        let receiver = LookupBy::<DatagramReceiveTag, _>::get_by_mut(&mut read).share_receiver();
        let sender = LookupBy::<DatagramSendTag, _>::get_by_mut(&mut write).share_sender();
        let receive = receiver.clone();
        drop(receiver);
        drop(sender.clone());
        drop(sender);
        receive
    };
    drop((read, write));
    assert_eq!(
        poll(pin!(receive.receive_item_unpin())),
        Poll::Ready(Ok(None))
    );
    drop(receive);
}
