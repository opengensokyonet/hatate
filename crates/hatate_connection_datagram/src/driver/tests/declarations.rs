//! Who answers for the datagrams of a request, and what becomes of those that
//! come meanwhile.
use hatate_connection_extended_connect::Headers as ExtendedHeaders;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{field::FieldSection, token::Token};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_driver::nitori_hetero::sum::Sum2;
use nitori_io::{calls::SendError, prelude::*};
use nitori_sync::IsExclusive;

use super::*;
use crate::{DatagramControlError, NoDatagramSemanticsError, QueueBounds, SendHttpDatagramError};
use hatate_connection::Removed;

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
    let driver = ConnectionCore::<Both>::with_settings(
        server,
        Role::Server,
        ConnectionConfig::default(),
        hatate_connection::protocol::PartLocals(list![
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            config
        ]),
    )
    .unwrap();
    (
        client,
        Rc::new(hatate_connection::test_support::Driven::new(driver)),
    )
}

/// Accepts the next request.
fn accept<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>>(
    shared: &Shared<T>,
) -> BidirectionalStream<Reader<T>, Writer<T>> {
    match poll(pin!(
        ConnectionHandle::new(shared.clone())
            .unwrap()
            .accept_request()
    )) {
        Poll::Ready(Ok(request)) => request,
        _ => panic!("the server accepts the request"),
    }
}

#[test]
fn undecided_datagrams_survive_copies_and_a_server_response() {
    let (client, shared) = extended_server(Config::enabled());
    client.send_datagram(datagram(0, b"A")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert_eq!(kept(&shared, stream(0)), (None, vec![stream(0)]));
    let opened = client.open_bidirectional();
    opened.send.write(EXTENDED_CONNECT);
    assert_eq!(settle(&mut shared.driver()), None);
    let BidirectionalStream {
        receive: mut reader,
        send: writer,
    } = accept(&shared);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    assert!(matches!(
        poll(pin!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<ExtendedHeaders>()
        )),
        Poll::Ready(Ok(Some(_)))
    ));
    let mut receive = reader;
    let mut send = writer;
    let rx = receive.part_mut::<crate::Part>().share_receiver();
    let tx = send.part_mut::<crate::Part>().share_sender();
    assert!(!receive.is_exclusive());
    assert!(!send.is_exclusive());
    client.send_datagram(datagram(0, b"B")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert!(matches!(
        poll(pin!(HeadersFrame(extended_response()).encode_into(
            &mut send.part_mut::<hatate_connection::Http>()
        ))),
        Poll::Ready(Ok(()))
    ));
    client.send_datagram(datagram(0, b"C")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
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
    let shared: Shared<Both> = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Both>::with_settings(
            client,
            Role::Client,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                hatate_connection_extended_connect::Settings::enabled(),
                Config::enabled()
            ]),
        )
        .unwrap(),
    ));
    // SETTINGS with extended CONNECT and HTTP Datagrams.
    let control = server.open_unidirectional();
    control.write(&[0x00, 0x04, 0x04, 0x08, 0x01, 0x33, 0x01]);
    assert_eq!(settle(&mut shared.driver()), None);
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let Poll::Ready(Ok(mut request)) = poll(pin!(handle.open_request())) else {
        panic!("expected to open");
    };
    let head = ExtendedHeaders {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Token::from_static("u").unwrap()),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"x").unwrap())),
            path: allow(PathAndQuery::ROOT),
        })),
        fields: FieldSection::new(),
    };
    assert!(matches!(
        poll(pin!(HeadersFrame(head).encode_into(
            request.send.part_mut::<hatate_connection::Http>()
        ))),
        Poll::Ready(Ok(()))
    ));
    let stream_peer = server.accept_bidirectional().unwrap();
    server.send_datagram(datagram(0, b"early")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    for index in [24, 25] {
        stream_peer.send.write(&status_frame(index));
        assert!(matches!(
            poll(pin!(
                request
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<ExtendedHeaders>()
            )),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    }
    server.send_datagram(datagram(0, b"late")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0); 2]));
    assert_eq!(stream_peer.receive.reset_code(), None);
    assert_eq!(stream_peer.send.stopped(), None);
}

#[test]
fn a_get_and_a_datagram_meet_in_either_order() {
    for early in [true, false] {
        let (client, shared) = server(Config::enabled());
        let opened = open_request(&client);
        if early {
            client.send_datagram(datagram(0, b"A")).unwrap();
        }
        assert_eq!(settle(&mut shared.driver()), None);
        let request = accept(&shared);
        let mut receive = request.receive;
        let mut send = request.send;
        let mut receiver = receive.part_mut::<crate::Part>().share_receiver();
        let sender = send.part_mut::<crate::Part>().share_sender();
        assert_eq!(
            kept(&shared, stream(0)),
            (Some((0, 0)), if early { vec![stream(0)] } else { vec![] })
        );
        let mut reader = receive;
        // The head shows that the request has no datagram semantics.
        match poll(pin!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        )) {
            Poll::Ready(Ok(Some(_))) => (),
            Poll::Ready(Ok(None)) => panic!("no head"),
            Poll::Ready(Err(e)) => panic!("head error: {e:?}"),
            Poll::Pending => panic!("head pending"),
        }
        let receive = reader;
        assert!(!receive.is_exclusive());
        assert!(!send.is_exclusive());
        if !early {
            assert_eq!(opened.receive.reset_code(), None);
            client.send_datagram(datagram(0, b"B")).unwrap();
            assert_eq!(settle(&mut shared.driver()), None);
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
        let mut reader = receive;
        let mut writer = send;
        let read = poll(pin!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ));
        assert!(matches!(
            read,
            Poll::Ready(Err(ReadRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
        ));
        let written = poll(pin!(
            HeadersFrame(final_response())
                .encode_into(writer.part_mut::<hatate_connection::Http>())
        ));
        assert!(matches!(
            written,
            Poll::Ready(Err(WriteRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
        ));
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(opened.receive.read_available(), Vec::<u8>::new());
        assert_eq!(settle(&mut shared.driver()), None);
    }
}

#[test]
fn a_loss_between_dispatch_and_accept_keeps_no_payload_but_still_counts() {
    for oversized in [false, true] {
        let config = Config {
            unclaimed: QueueBounds {
                bytes: crate::DATAGRAM_OVERHEAD + 1,
            },
            ..Config::enabled()
        };
        let (client, shared) = server(config);
        let opened = open_request(&client);
        assert_eq!(settle(&mut shared.driver()), None);
        client
            .send_datagram(datagram(0, if oversized { b"ab" } else { b"" }))
            .unwrap();
        client.send_datagram(datagram(1, b"b")).unwrap();
        assert_eq!(settle(&mut shared.driver()), None);
        assert_eq!(kept(&shared, stream(0)), (None, vec![stream(1)]));
        let request = accept(&shared);
        let receive = request.receive;
        let component = receive.part::<crate::Part>();
        assert_eq!(component.lost_before_accept(), 1);
        let mut reader = receive;
        let mut writer = request.send;
        assert!(matches!(
            poll(pin!(
                reader
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
            )),
            Poll::Ready(Ok(Some(_)))
        ));
        let written = poll(pin!(
            HeadersFrame(final_response())
                .encode_into(writer.part_mut::<hatate_connection::Http>())
        ));
        assert!(matches!(
            written,
            Poll::Ready(Err(WriteRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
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
        let (client, shared) = extended_server(Config::enabled());
        let opened = client.open_bidirectional();
        opened.send.write(EXTENDED_CONNECT);
        assert_eq!(settle(&mut shared.driver()), None);
        let request = accept(&shared);
        let Removed {
            value: receive,
            rest: reading,
        } = request.receive.take::<crate::Part>();
        let Removed {
            value: send,
            rest: writing,
        } = request.send.take::<crate::Part>();
        let mut reader = reading.into_only();
        let mut writer = writing.into_only();
        assert!(matches!(
            poll(pin!(reader.next_frame::<ExtendedHeaders>())),
            Poll::Ready(Ok(Some(_)))
        ));
        if receive_first {
            client.send_datagram(datagram(0, b"first")).unwrap();
            assert_eq!(settle(&mut shared.driver()), None);
            receive.forbid_datagrams().unwrap();
        } else {
            send.forbid_datagrams().unwrap();
            assert_eq!(opened.send.stopped(), None);
            assert_eq!(opened.receive.reset_code(), None);
            client.send_datagram(datagram(0, b"last")).unwrap();
            assert_eq!(settle(&mut shared.driver()), None);
        }
        drop((send, receive));
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
        assert!(matches!(
            poll(pin!(
                HeadersFrame(extended_response()).encode_into(&mut writer)
            )),
            Poll::Ready(Err(WriteRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
        ));
        assert!(matches!(
            poll(pin!(reader.next_frame::<ExtendedHeaders>())),
            Poll::Ready(Err(ReadRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
        ));
        assert_eq!(opened.receive.read_available(), Vec::<u8>::new());
        assert_eq!(settle(&mut shared.driver()), None);
    }
}

#[test]
fn undecided_a_receive_uses_the_datagrams_and_a_send_that_must_wait_does_not() {
    let (client, shared) = server(Config::enabled());
    let _opened = open_request(&client);
    client.send_datagram(datagram(0, b"retained")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    let request = accept(&shared);
    let mut receive = request.receive;
    let mut send = request.send;
    let mut rx = receive.part_mut::<crate::Part>().share_receiver();
    let mut tx = send.part_mut::<crate::Part>().share_sender();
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
        send.part::<crate::Part>().forbid_datagrams(),
        Err(DatagramControlError::AlreadyOpen)
    );
    assert_eq!(
        send.part_mut::<crate::Part>()
            .sync_send_unpin(Bytes::new(), ()),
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
                bytes: crate::DATAGRAM_OVERHEAD + 8,
            },
            ..Config::enabled()
        };
        let (client, shared) = server(local);
        let handle = ConnectionHandle::new(shared.clone()).unwrap();
        let lower = client.open_bidirectional();
        lower.send.write(&[0x40]);
        let _higher = open_request(&client);
        assert_eq!(settle(&mut shared.driver()), None);
        let higher = accept(&shared);
        assert_eq!(higher.receive.id(), stream(1));
        assert!(poll(pin!(handle.accept_request())).is_pending());
        client.send_datagram(datagram(0, b"a")).unwrap();
        if discard {
            client.send_datagram(datagram(2, b"b")).unwrap();
        }
        assert_eq!(settle(&mut shared.driver()), None);
        let left = if discard {
            vec![stream(2)]
        } else {
            vec![stream(0)]
        };
        assert_eq!(kept(&shared, stream(0)), (None, left));
        // The first field is now 40 01 instead of 01.
        lower.send.write(GET);
        assert_eq!(settle(&mut shared.driver()), None);
        let mut request = accept(&shared);
        assert_eq!(request.receive.id(), stream(0));
        let mut reader = request.receive;
        let lost = u64::from(discard);
        assert_eq!(reader.part::<crate::Part>().lost_before_accept(), lost);
        let component = reader.part::<crate::Part>();
        assert_eq!(component.lost_before_accept(), lost);
        let mut rx = reader.part_mut::<crate::Part>().share_receiver();
        assert!(matches!(
            poll(pin!(
                reader
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
            )),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(
            poll(pin!(rx.receive_item_unpin())),
            Poll::Ready(Err(NoDatagramSemanticsError))
        );
        assert!(matches!(
            poll(pin!(HeadersFrame(final_response()).encode_into(
                request.send.part_mut::<hatate_connection::Http>()
            ))),
            Poll::Ready(Err(WriteRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
        ));
        assert_eq!(lower.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        drop((reader, request.send));
        assert_eq!(lower.send.stopped(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(
            kept(&shared, stream(0)).1,
            if discard { vec![stream(2)] } else { vec![] }
        );
        assert_eq!(settle(&mut shared.driver()), None);
    }
}

#[test]
fn a_non_request_gives_back_an_eviction_mark_and_unclaimed_capacity() {
    use hatate_wire::frame::GoawayId;
    for refused_before_read in [true, false] {
        let (client, shared) = server(Config {
            unclaimed: crate::QueueBounds {
                bytes: crate::DATAGRAM_OVERHEAD + 3,
            },
            ..Config::enabled()
        });
        let handle = ConnectionHandle::new(shared.clone()).unwrap();
        if refused_before_read {
            handle.send_goaway(GoawayId::new(VarInt::ZERO)).unwrap();
        }
        let lower = client.open_bidirectional();
        if !refused_before_read {
            lower.send.write(&[0x40]);
        }
        assert_eq!(settle(&mut shared.driver()), None);
        client.send_datagram(datagram(0, b"wide")).unwrap();
        client.send_datagram(datagram(0, b"abc")).unwrap();
        assert_eq!(settle(&mut shared.driver()), None);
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
            assert_eq!(settle(&mut shared.driver()), None);
            assert_eq!(
                lower.receive.reset_code(),
                Some(hatate_wire::error_code::ErrorCode::H3_REQUEST_INCOMPLETE)
            );
        }
        assert_eq!(lost(), 0);
        assert_eq!(kept(&shared, stream(0)), (None, vec![]));
        client.send_datagram(datagram(0, b"z")).unwrap();
        assert_eq!(settle(&mut shared.driver()), None);
        assert_eq!(kept(&shared, stream(0)), (None, vec![]));
    }
}

#[test]
fn sharing_datagrams_and_releasing_nonfinal_handles_does_not_enter_the_driver() {
    let (client, shared) = server(Config::enabled());
    let _source = open_request(&client);
    assert_eq!(settle(&mut shared.driver()), None);
    let request = accept(&shared);
    let mut read = request.receive;
    let mut write = request.send;
    let mut receive = {
        let _borrow = shared.borrow_mut();
        let receiver = read.part_mut::<crate::Part>().share_receiver();
        let sender = write.part_mut::<crate::Part>().share_sender();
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
