//! The driver part in a connection: the settings it sends, the datagrams its
//! call receives and keeps for the request streams, and the aborts that
//! the connection carries out and the readers and writers report.
use alloc::{rc::Rc, vec, vec::Vec};
use core::{
    future::Future,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    ConnectionComposition, ConnectionConfig, ConnectionCore, ConnectionHandle, Data, Headers,
    HeadersFrame, Http, LayerChoices, PseudoHeaders, ReadRequestStreamError, ReceiveEnd, SendEnd,
    Server, WriteRequestStreamError,
    driver_declarations::PeerSide,
    error::{ConnectionEnd, ConnectionError},
    quic::{BidirectionalStream, DatagramLayer as _, StreamId},
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_datagram::{H3_DATAGRAM_ERROR, H3Datagram};
use hatate_wire_extended_connect::EnableConnectProtocol;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    status::StatusCode,
};
use nitori_codec::EncodeInto as _;
use nitori_driver::{call::RootOf, driver::Lend, need::Ref, nitori_hetero::list::list};
use sakuya_var_int::VarInt;

use crate::{Config, HttpDatagramControl as _, streams::StreamDatagrams};

/// HTTP/3 with HTTP Datagrams.
struct Datagrams;
hatate_connection::composition!(impl for Datagrams: LayerChoices<MemoryLayer>, [Http, crate::Part]);

/// HTTP/3 with extended CONNECT and HTTP Datagrams.
struct Both;
hatate_connection::composition!(
    impl for Both: LayerChoices<MemoryLayer>,
    [Http, hatate_connection_extended_connect::Part, crate::Part]
);

type Shared<T = Datagrams> = Rc<hatate_connection::test_support::Driven<T>>;

fn poll<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Polls `driver` a few times: `Ready` once it ended.
fn settle<T: ConnectionComposition>(
    driver: &mut hatate_connection::test_support::LocalDriver<T>,
) -> Option<ConnectionEnd> {
    (0..20).find_map(|_| match poll(Pin::new(&mut *driver)) {
        Poll::Ready(end) => Some(end),
        Poll::Pending => None,
    })
}

fn server(config: Config) -> (MemoryLayer, Shared) {
    let (client, server) = memory_layers();
    let driver = ConnectionCore::<Datagrams>::with_settings(
        server,
        Role::Server,
        ConnectionConfig::default(),
        hatate_connection::protocol::PartLocals(list![(), config]),
    )
    .unwrap();
    (
        client,
        Rc::new(hatate_connection::test_support::Driven::new(driver)),
    )
}

/// The request stream with the Quarter Stream ID `quarter`.
fn stream(quarter: u32) -> StreamId {
    StreamId::new(VarInt::from_u32(4 * quarter))
}

/// A datagram for the stream with the Quarter Stream ID `quarter`, below 64.
fn datagram(quarter: u8, payload: &[u8]) -> Bytes {
    let mut bytes = vec![quarter];
    bytes.extend_from_slice(payload);
    Bytes::from(bytes)
}

/// What the server keeps of the stream `stream`, and of the unclaimed
/// datagrams.
fn kept<T: ConnectionComposition>(
    shared: &Shared<T>,
    stream: StreamId,
) -> (Option<(usize, usize)>, Vec<StreamId>)
where
    T::Driver: Lend<RootOf<T::Driver>, Ref<StreamDatagrams<MemoryLayer>>>,
{
    shared
        .borrow_mut()
        .lend::<Ref<StreamDatagrams<MemoryLayer>>, _>(|datagrams| {
            (datagrams.queued(stream), datagrams.unclaimed().0)
        })
        .expect("the driver can be entered")
}

/// The peer's SETTINGS_H3_DATAGRAM, once the peer's SETTINGS arrived.
fn peer_h3_datagram<T: ConnectionComposition>(
    driver: &mut ConnectionCore<T>,
) -> Option<Option<H3Datagram>>
where
    T::Driver: Lend<RootOf<T::Driver>, Ref<PeerSide<T>>>,
{
    driver
        .lend::<Ref<PeerSide<T>>, _>(|peer| {
            peer.settings()
                .map(|settings| settings.find::<H3Datagram>())
        })
        .expect("the driver can be entered")
}

/// A client and a server of the composition `T` with the parameters
/// `client` and `server`, polled until each has the SETTINGS of the other.
fn exchange<T: ConnectionComposition<Choices = LayerChoices<MemoryLayer>>>(
    client: hatate_connection::protocol::PartLocals<T>,
    server: hatate_connection::protocol::PartLocals<T>,
) -> (Shared<T>, Shared<T>) {
    let (client_layer, server_layer) = memory_layers();
    let client = ConnectionCore::<T>::with_settings(
        client_layer,
        Role::Client,
        ConnectionConfig::default(),
        client,
    )
    .unwrap();
    let server = ConnectionCore::<T>::with_settings(
        server_layer,
        Role::Server,
        ConnectionConfig::default(),
        server,
    )
    .unwrap();
    let client = Rc::new(hatate_connection::test_support::Driven::new(client));
    let server = Rc::new(hatate_connection::test_support::Driven::new(server));
    assert_eq!(settle(&mut client.driver()), None);
    assert_eq!(settle(&mut server.driver()), None);
    assert_eq!(settle(&mut client.driver()), None);
    (client, server)
}

#[test]
fn both_ends_send_the_setting_with_the_value_one_when_enabled() {
    let (client, server) = exchange::<Datagrams>(
        hatate_connection::protocol::PartLocals(list![(), Config::enabled()]),
        hatate_connection::protocol::PartLocals(list![(), Config::enabled()]),
    );
    assert_eq!(
        peer_h3_datagram(&mut client.borrow_mut()),
        Some(Some(H3Datagram::new(true)))
    );
    assert_eq!(
        peer_h3_datagram(&mut server.borrow_mut()),
        Some(Some(H3Datagram::new(true)))
    );
}

#[test]
fn default_config_omits_the_setting() {
    let none = Config::default();
    let (client, server) = exchange::<Datagrams>(
        hatate_connection::protocol::PartLocals(list![(), none]),
        hatate_connection::protocol::PartLocals(list![(), Config::enabled()]),
    );
    assert_eq!(peer_h3_datagram(&mut server.borrow_mut()), Some(None));
    assert_eq!(
        peer_h3_datagram(&mut client.borrow_mut()),
        Some(Some(H3Datagram::new(true)))
    );
    assert_eq!(
        client.borrow_mut().local_settings().find::<H3Datagram>(),
        None
    );
}

#[test]
fn the_part_follows_extended_connect() {
    let (client, server) = exchange::<Both>(
        hatate_connection::protocol::PartLocals(list![
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            Config::enabled()
        ]),
        hatate_connection::protocol::PartLocals(list![
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            Config::enabled()
        ]),
    );
    assert_eq!(
        peer_h3_datagram(&mut client.borrow_mut()),
        Some(Some(H3Datagram::new(true)))
    );
    assert_eq!(
        peer_h3_datagram(&mut server.borrow_mut()),
        Some(Some(H3Datagram::new(true)))
    );
    let enabled = client
        .borrow_mut()
        .lend::<Ref<PeerSide<Both>>, _>(|peer| {
            peer.settings()
                .and_then(|settings| settings.find::<EnableConnectProtocol>())
        })
        .unwrap();
    assert_eq!(enabled, Some(EnableConnectProtocol::new(true)));
}

// HEADERS with `:method GET`, `:scheme https`, `:path /` from the
// static table, with literal authority "x".
const GET: &[u8] = &[0x01, 0x08, 0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 1, b'x'];

/// Opens the next request stream from the raw client with a HEADERS frame.
fn open_request(
    client: &MemoryLayer,
) -> hatate_connection::test_support::MemoryBidirectionalStream {
    let opened = client.open_bidirectional();
    opened.send.write(GET);
    opened
}

#[test]
fn unclaimed_datagrams_move_when_the_application_says_so_after_accept() {
    let (client, shared) = server(Config::enabled());
    client.send_datagram(datagram(0, b"early")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert_eq!(kept(&shared, stream(0)), (None, vec![stream(0)]));

    let _opened = open_request(&client);
    assert_eq!(settle(&mut shared.driver()), None);
    // Dispatched, not accepted: still unclaimed.
    assert_eq!(kept(&shared, stream(0)), (None, vec![stream(0)]));

    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let Poll::Ready(Ok(BidirectionalStream {
        receive: reader,
        send: _writer,
    })) = poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    reader.part::<crate::Part>().move_to_stream_queue().unwrap();
    assert_eq!(kept(&shared, stream(0)), (Some((1, 5)), vec![]));

    client.send_datagram(datagram(0, b"later")).unwrap();
    // A stream past the accepted one waits unclaimed.
    client.send_datagram(datagram(1, b"next")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((2, 10)), vec![stream(1)]));
}

#[test]
fn datagrams_are_dropped_by_an_endpoint_that_did_not_send_the_setting_with_one() {
    for h3_datagram in [None, Some(H3Datagram::new(false))] {
        let (client, shared) = server(Config {
            h3_datagram,
            ..Config::default()
        });
        client.send_datagram(datagram(0, b"early")).unwrap();
        assert_eq!(settle(&mut shared.driver()), None);
        assert_eq!(kept(&shared, stream(0)), (None, vec![]));
    }
}

#[test]
fn the_server_checks_stream_ordinals_before_the_datagram_setting() {
    for enabled in [true, false] {
        for (limit, quarter) in [(0, 0), (2, 1), (2, 2), (2, 3)] {
            let (client, shared) = server(Config {
                h3_datagram: Some(H3Datagram::new(enabled)),
                ..Config::default()
            });
            client.limit_bidirectional_streams(limit);
            client.send_datagram(datagram(quarter, b"early")).unwrap();
            let result = settle(&mut shared.driver());
            if u64::from(quarter) < limit {
                assert_eq!(result, None);
                assert_eq!(kept(&shared, stream(1)).1.len(), usize::from(enabled));
                continue;
            }
            let Some(ConnectionEnd::Failed { error }) = result else {
                panic!("out-of-range stream accepted");
            };
            assert_eq!(error.code(), ErrorCode::H3_ID_ERROR);
            assert_eq!(client.closed(), Some((false, ErrorCode::H3_ID_ERROR)));
            let ConnectionError::DatagramStreamOutOfRange {
                quarter_stream_id,
                limit: reported,
            } = error
            else {
                panic!("wrong failure: {error:?}");
            };
            assert_eq!(quarter_stream_id.get().get(), u64::from(quarter));
            assert_eq!(reported.get(), limit);
        }
    }
}

#[test]
fn the_full_quic_stream_count_includes_the_last_ordinal() {
    use hatate_connection::quic::{PeerStreamLimit as _, StreamDirection::*};
    let (client, layer) = memory_layers();
    assert_eq!(layer.peer_limit(Bidirectional).unwrap().get(), 1 << 60);
    client.limit_unidirectional_streams(3);
    assert_eq!(layer.peer_limit(Unidirectional).unwrap().get(), 3);
    layer.reject_zero_rtt();
    assert!(layer.peer_limit(Bidirectional).is_err());

    let (client, shared) = server(Config::enabled());
    client
        .send_datagram(Bytes::from_static(&[
            0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ]))
        .unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert_eq!(kept(&shared, stream(0)).1[0].get().get(), (1 << 62) - 4);
}

#[test]
fn a_queued_datagram_cannot_turn_layer_end_into_an_id_error() {
    use hatate_connection::quic::{CloseReason, ConnectionClose, LayerEnd, QuicLayer as _};
    let (client, shared) = server(Config::enabled());
    assert_eq!(settle(&mut shared.driver()), None);
    client.limit_bidirectional_streams(0);
    client.send_datagram(datagram(0, b"queued")).unwrap();
    client.close(ErrorCode::H3_NO_ERROR);
    assert!(matches!(
        settle(&mut shared.driver()),
        Some(ConnectionEnd::LayerEnded {
            end: LayerEnd::ConnectionClosed {
                reason: CloseReason::Peer(ConnectionClose::Application {
                    code: ErrorCode::H3_NO_ERROR,
                    ..
                })
            }
        })
    ));
}

#[test]
fn a_malformed_datagram_fails_the_connection_with_h3_datagram_error() {
    for malformed in [
        // Too short for its Quarter Stream ID.
        &[0x40][..],
        // 2^60.
        &[0xd0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let (client, shared) = server(Config {
            h3_datagram: None,
            ..Config::default()
        });
        client.limit_bidirectional_streams(0);
        client
            .send_datagram(Bytes::copy_from_slice(malformed))
            .unwrap();
        let Some(ConnectionEnd::Failed { error }) = settle(&mut shared.driver()) else {
            panic!("the connection fails");
        };
        assert!(matches!(error, ConnectionError::Datagram { .. }));
        assert_eq!(error.code(), H3_DATAGRAM_ERROR);
        assert_eq!(client.closed(), Some((false, H3_DATAGRAM_ERROR)));
    }
}

type Reader<T = Datagrams> = ReceiveEnd<Shared<T>, Server>;
type Writer<T = Datagrams> = SendEnd<Shared<T>, Server>;

fn final_response() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(WithIndexing {
            value: StatusCode::new(200).unwrap(),
            indexing: FieldIndexing::Allow,
        }),
        fields: FieldSection::new(),
    }
}

#[test]
fn a_request_with_early_datagrams_and_an_explicit_denial_writes_no_response() {
    let (client, shared) = server(Config::enabled());
    let opened = open_request(&client);
    client.send_datagram(datagram(0, b"early")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let Poll::Ready(Ok(BidirectionalStream {
        receive: mut reader,
        send: mut writer,
    })) = poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    writer.part::<crate::Part>().forbid_datagrams().unwrap();
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    let written = poll(pin!(
        HeadersFrame(final_response()).encode_into(writer.part_mut::<hatate_connection::Http>())
    ));
    assert!(matches!(
        written,
        Poll::Ready(Err(WriteRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        }))
    ));
    assert_eq!(opened.receive.read_available(), Vec::<u8>::new());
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
    // The writer writes no more, and is not reset again.
    assert!(matches!(
        writer.take::<hatate_connection::Http>().value.finish(),
        Err(
            hatate_connection::FinishRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }
        )
    ));
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    // The stream is kept, judged, while the reader is held.
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
    drop(reader);
    assert_eq!(kept(&shared, stream(0)), (None, vec![]));
}

#[test]
fn a_datagram_after_the_final_response_aborts_at_once() {
    let (client, shared) = server(Config::enabled());
    let opened = open_request(&client);
    assert_eq!(settle(&mut shared.driver()), None);
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let Poll::Ready(Ok(BidirectionalStream {
        receive: _reader,
        send: mut writer,
    })) = poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    let written = poll(pin!(
        HeadersFrame(final_response()).encode_into(writer.part_mut::<hatate_connection::Http>())
    ));
    assert!(matches!(written, Poll::Ready(Ok(()))));
    // This is still possible after the final response.
    writer.part::<crate::Part>().forbid_datagrams().unwrap();
    client.send_datagram(datagram(0, b"late")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    let written = poll(pin!(
        Data(nitori_call::DirectAccess(Bytes::from_static(b"body")))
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
}

#[test]
fn a_closed_stream_is_forgotten_and_its_datagrams_dropped() {
    let (client, shared) = server(Config::enabled());
    let _opened = open_request(&client);
    assert_eq!(settle(&mut shared.driver()), None);
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let Poll::Ready(Ok(BidirectionalStream { receive, send })) =
        poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
    drop(receive);
    client.send_datagram(datagram(0, b"dropped")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
    drop(send);
    assert_eq!(kept(&shared, stream(0)), (None, vec![]));
    // The component can still be inspected after the request ends.
    assert!(
        shared
            .borrow_mut()
            .lend::<Ref<StreamDatagrams<MemoryLayer>>, _>(|_| ())
            .is_some()
    );
}

/// A HEADERS frame with `:status` from the static table at `index`.
fn status_frame(index: u8) -> [u8; 5] {
    [0x01, 0x03, 0x00, 0x00, 0xc0 | index]
}

#[test]
fn a_client_forbidding_datagrams_after_an_informational_response_aborts_both_ends() {
    let (client, server) = memory_layers();
    let shared: Shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Datagrams>::with_settings(
            client,
            Role::Client,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![(), Config::enabled()]),
        )
        .unwrap(),
    ));
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let Poll::Ready(Ok(BidirectionalStream {
        receive: mut reader,
        send: mut writer,
    })) = poll(pin!(handle.open_request()))
    else {
        panic!("the request stream is opened");
    };
    // Opening the stream is taking it over.
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
    let opened = server.accept_bidirectional().expect("the stream is open");
    server.send_datagram(datagram(0, b"early")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));

    // An informational response does not judge (`:status 103`).
    opened.send.write(&status_frame(24));
    let read = poll(pin!(
        reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
    ));
    assert!(matches!(read, Poll::Ready(Ok(Some(_)))));
    assert_eq!(opened.send.stopped(), None);

    // This finds the early datagram, and aborts both ends. The
    // next operation of each says why.
    reader.part::<crate::Part>().forbid_datagrams().unwrap();
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    opened.send.write(&status_frame(25));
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
        Data(nitori_call::DirectAccess(Bytes::from_static(b"body")))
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
}

/// A server whose request stream 0 was accepted and answered without
/// datagram semantics, and then had a datagram: it was aborted, which the
/// reader and the writer have not reported.
fn aborted_after_the_response() -> (
    MemoryLayer,
    Shared,
    hatate_connection::test_support::MemoryBidirectionalStream,
    Reader,
    Writer,
) {
    let (client, shared) = server(Config::enabled());
    let opened = open_request(&client);
    assert_eq!(settle(&mut shared.driver()), None);
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let Poll::Ready(Ok(BidirectionalStream {
        receive: reader,
        send: mut writer,
    })) = poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    let written = poll(pin!(
        HeadersFrame(final_response()).encode_into(writer.part_mut::<hatate_connection::Http>())
    ));
    assert!(matches!(written, Poll::Ready(Ok(()))));
    // This is still possible after the final response.
    writer.part::<crate::Part>().forbid_datagrams().unwrap();
    client.send_datagram(datagram(0, b"late")).unwrap();
    assert_eq!(settle(&mut shared.driver()), None);
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    (client, shared, opened, reader, writer)
}

#[test]
fn a_reader_and_a_writer_dropped_after_an_abort_leave_its_code() {
    let (_client, shared, opened, reader, writer) = aborted_after_the_response();
    drop(writer);
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    drop(reader);
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(kept(&shared, stream(0)), (None, vec![]));
}

#[test]
fn reset_and_stop_sending_after_an_abort_leave_its_code() {
    let (_client, shared, opened, reader, writer) = aborted_after_the_response();
    writer
        .take::<hatate_connection::Http>()
        .value
        .reset(hatate_wire::error_code::ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    reader
        .take::<hatate_connection::Http>()
        .value
        .stop_sending(hatate_wire::error_code::ErrorCode::H3_NO_ERROR);
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(kept(&shared, stream(0)), (None, vec![]));
}

#[test]
fn giving_the_streams_up_after_an_abort_leaves_its_code() {
    let (_client, _shared, opened, reader, writer) = aborted_after_the_response();
    let _send = writer.take::<hatate_connection::Http>().value.into_stream();
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    assert!(
        reader
            .take::<hatate_connection::Http>()
            .value
            .into_stream()
            .is_err()
    );
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
}

#[test]
fn without_an_abort_a_dropped_writer_resets_with_h3_request_cancelled() {
    let (client, shared) = server(Config::enabled());
    let opened = open_request(&client);
    assert_eq!(settle(&mut shared.driver()), None);
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let Poll::Ready(Ok(BidirectionalStream {
        receive: _reader,
        send: writer,
    })) = poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    drop(writer);
    assert_eq!(
        opened.receive.reset_code(),
        Some(hatate_wire::error_code::ErrorCode::H3_REQUEST_CANCELLED)
    );
}

mod declarations;

#[test]
fn a_local_transport_mismatch_fails_before_starting_http() {
    use hatate_connection::quic::LocalTransportError;
    let (peer, local) = memory_layers();
    // The peer observes the local endpoint's advertised frame limit.
    peer.set_datagram_frame_limits(None);
    let start = |config| {
        ConnectionCore::<Datagrams>::with_settings(
            local.clone(),
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![(), config]),
        )
    };
    assert!(matches!(
        start(Config::enabled()),
        Err(LocalTransportError::DatagramsDisabled)
    ));
    assert!(peer.accept_unidirectional().is_none());
    assert!(start(Config::default()).is_ok());
    local.reject_zero_rtt();
    assert!(matches!(
        start(Config::enabled()),
        Err(LocalTransportError::LayerEnded { .. })
    ));
    assert!(start(Config::default()).is_ok());
}
