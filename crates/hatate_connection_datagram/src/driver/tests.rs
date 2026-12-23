//! The driver part in a connection: the settings it sends, the datagrams its
//! call receives and keeps for the request streams, and the aborts that
//! the connection carries out and the readers and writers report.
use alloc::{rc::Rc, vec, vec::Vec};
use core::{
    cell::RefCell,
    future::Future,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    ConnectionComposition, ConnectionConfig, ConnectionDriver, ConnectionHandle, Headers, Http,
    LayerChoices, PseudoHeaders, ReadRequestStreamError, RequestStreamFrame,
    WriteRequestStreamError,
    driver_declarations::PeerSide,
    error::{ConnectionEnd, ConnectionError},
    quic::{BidirectionalStream, DatagramLayer as _, StreamId},
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::Role;
use hatate_wire_datagram::{H3_DATAGRAM_ERROR, H3Datagram};
use hatate_wire_extended_connect::EnableConnectProtocol;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    status::StatusCode,
};
use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Mut, Ref},
    nitori_hetero::list::list,
};
use sakuya_var_int::VarInt;

use crate::{Config, DatagramDeclaration, streams::StreamDatagrams};

/// HTTP/3 with HTTP Datagrams.
struct Datagrams;
hatate_connection::composition!(impl for Datagrams: LayerChoices<MemoryLayer>, [Http, crate::Part]);

/// HTTP/3 with extended CONNECT and HTTP Datagrams.
struct Both;
hatate_connection::composition!(
    impl for Both: LayerChoices<MemoryLayer>,
    [Http, hatate_connection_extended_connect::Part, crate::Part]
);

type Shared = Rc<RefCell<ConnectionDriver<Datagrams>>>;

fn poll<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Polls `driver` a few times: `Ready` once it ended.
fn settle<T: ConnectionComposition>(driver: &mut ConnectionDriver<T>) -> Option<ConnectionEnd> {
    (0..20).find_map(|_| match poll(Pin::new(&mut *driver)) {
        Poll::Ready(end) => Some(end),
        Poll::Pending => None,
    })
}

fn server(config: Config) -> (MemoryLayer, Shared) {
    let (client, server) = memory_layers();
    let driver = ConnectionDriver::<Datagrams>::with_settings(
        server,
        Role::Server,
        ConnectionConfig::default(),
        list![(), config],
    );
    (client, Rc::new(RefCell::new(driver)))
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
fn kept(shared: &Shared, stream: StreamId) -> (Option<(usize, usize)>, Vec<StreamId>) {
    shared
        .borrow_mut()
        .lend::<Ref<StreamDatagrams<MemoryLayer>>, _>(|datagrams| {
            (datagrams.queued(stream), datagrams.unclaimed().0)
        })
        .expect("the driver can be entered")
}

/// The peer's SETTINGS_H3_DATAGRAM, once the peer's SETTINGS arrived.
fn peer_h3_datagram<T: ConnectionComposition>(
    driver: &mut ConnectionDriver<T>,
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
) -> (ConnectionDriver<T>, ConnectionDriver<T>) {
    let (client_layer, server_layer) = memory_layers();
    let mut client = ConnectionDriver::<T>::with_settings(
        client_layer,
        Role::Client,
        ConnectionConfig::default(),
        client,
    );
    let mut server = ConnectionDriver::<T>::with_settings(
        server_layer,
        Role::Server,
        ConnectionConfig::default(),
        server,
    );
    assert_eq!(settle(&mut client), None);
    assert_eq!(settle(&mut server), None);
    assert_eq!(settle(&mut client), None);
    (client, server)
}

#[test]
fn both_ends_send_the_setting_with_the_value_one_by_default() {
    let (mut client, mut server) =
        exchange::<Datagrams>(list![(), Config::default()], list![(), Config::default()]);
    assert_eq!(
        peer_h3_datagram(&mut client),
        Some(Some(H3Datagram::new(true)))
    );
    assert_eq!(
        peer_h3_datagram(&mut server),
        Some(Some(H3Datagram::new(true)))
    );
}

#[test]
fn a_config_without_the_setting_leaves_it_out() {
    let none = Config {
        h3_datagram: None,
        ..Config::default()
    };
    let (mut client, mut server) =
        exchange::<Datagrams>(list![(), none], list![(), Config::default()]);
    assert_eq!(peer_h3_datagram(&mut server), Some(None));
    assert_eq!(
        peer_h3_datagram(&mut client),
        Some(Some(H3Datagram::new(true)))
    );
    assert_eq!(client.local_settings().find::<H3Datagram>(), None);
}

#[test]
fn the_part_follows_extended_connect() {
    let (mut client, mut server) = exchange::<Both>(
        list![(), Default::default(), Config::default()],
        list![(), Default::default(), Config::default()],
    );
    assert_eq!(
        peer_h3_datagram(&mut client),
        Some(Some(H3Datagram::new(true)))
    );
    assert_eq!(
        peer_h3_datagram(&mut server),
        Some(Some(H3Datagram::new(true)))
    );
    let enabled = client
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
fn unclaimed_datagrams_move_when_the_application_declares_after_accept() {
    use crate::DatagramReceiveExt as _;
    let (client, shared) = server(Config::default());
    client.send_datagram(datagram(0, b"early")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(kept(&shared, stream(0)), (None, vec![stream(0)]));

    let _opened = open_request(&client);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    // Dispatched, not accepted: still unclaimed.
    assert_eq!(kept(&shared, stream(0)), (None, vec![stream(0)]));

    let handle = ConnectionHandle::new(shared.clone());
    let Poll::Ready(Ok(BidirectionalStream {
        receive: reader,
        send: _writer,
    })) = poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    let receiver = reader.datagram_receiver().unwrap();
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    receiver.declare(DatagramDeclaration::Use).unwrap();
    assert_eq!(kept(&shared, stream(0)), (Some((1, 5)), vec![]));

    client.send_datagram(datagram(0, b"later")).unwrap();
    // A stream past the accepted one waits unclaimed.
    client.send_datagram(datagram(1, b"next")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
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
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        assert_eq!(kept(&shared, stream(0)), (None, vec![]));
    }
}

#[test]
fn a_malformed_datagram_fails_the_connection_with_h3_datagram_error() {
    for malformed in [
        // Too short for its Quarter Stream ID.
        &[0x40][..],
        // 2^60.
        &[0xd0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let (client, shared) = server(Config::default());
        client
            .send_datagram(Bytes::copy_from_slice(malformed))
            .unwrap();
        let Some(ConnectionEnd::Failed { error }) = settle(&mut shared.borrow_mut()) else {
            panic!("the connection fails");
        };
        assert!(matches!(error, ConnectionError::Datagram { .. }));
        assert_eq!(error.code(), H3_DATAGRAM_ERROR);
        assert_eq!(client.closed(), Some((false, H3_DATAGRAM_ERROR)));
    }
}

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
    use crate::DatagramSendExt as _;
    let (client, shared) = server(Config::default());
    let opened = open_request(&client);
    client.send_datagram(datagram(0, b"early")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let handle = ConnectionHandle::new(shared.clone());
    let Poll::Ready(Ok(BidirectionalStream {
        receive: mut reader,
        send: mut writer,
    })) = poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    let written = poll(pin!(writer.write_headers(final_response())));
    assert!(matches!(
        written,
        Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
    ));
    assert_eq!(opened.receive.read_available(), Vec::<u8>::new());
    let read = poll(pin!(reader.next_frame::<RequestStreamFrame<_>>()));
    assert!(matches!(
        read,
        Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
    ));
    // The writer writes no more, and is not reset again.
    assert!(matches!(
        writer.finish(),
        Err(hatate_connection::FinishRequestStreamError::DatagramWithoutSemantics)
    ));
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    // The stream is kept, judged, while the reader is held.
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
    drop(reader);
    assert_eq!(kept(&shared, stream(0)), (None, vec![]));
}

#[test]
fn a_datagram_after_the_final_response_aborts_at_once() {
    let (client, shared) = server(Config::default());
    let opened = open_request(&client);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let handle = ConnectionHandle::new(shared.clone());
    let Poll::Ready(Ok(BidirectionalStream {
        receive: _reader,
        send: mut writer,
    })) = poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    let written = poll(pin!(writer.write_headers(final_response())));
    assert!(matches!(written, Poll::Ready(Ok(()))));
    // An explicit declaration is still possible after the final response.
    use crate::DatagramSendExt as _;
    writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    client.send_datagram(datagram(0, b"late")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    let written = poll(pin!(
        writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body")))
    ));
    assert!(matches!(
        written,
        Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
    ));
}

#[test]
fn a_closed_stream_is_forgotten_and_its_datagrams_dropped() {
    let (client, shared) = server(Config::default());
    let _opened = open_request(&client);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let handle = ConnectionHandle::new(shared.clone());
    let Poll::Ready(Ok(BidirectionalStream { receive, send })) =
        poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
    drop(receive);
    client.send_datagram(datagram(0, b"dropped")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
    drop(send);
    assert_eq!(kept(&shared, stream(0)), (None, vec![]));
    // The component is reached with a mutable loan as well.
    assert!(
        shared
            .borrow_mut()
            .lend::<Mut<StreamDatagrams<MemoryLayer>>, _>(|_| ())
            .is_some()
    );
}

/// A HEADERS frame with `:status` from the static table at `index`.
fn status_frame(index: u8) -> [u8; 5] {
    [0x01, 0x03, 0x00, 0x00, 0xc0 | index]
}

#[test]
fn a_client_declaring_no_semantics_after_an_informational_response_aborts_both_ends() {
    use crate::DatagramReceiveExt as _;
    let (client, server) = memory_layers();
    let shared: Shared = Rc::new(RefCell::new(ConnectionDriver::<Datagrams>::new(
        client,
        Role::Client,
    )));
    let handle = ConnectionHandle::new(shared.clone());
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
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));

    // An informational response does not judge (`:status 103`).
    opened.send.write(&status_frame(24));
    let read = poll(pin!(reader.next_frame::<RequestStreamFrame<_>>()));
    assert!(matches!(read, Poll::Ready(Ok(Some(_)))));
    assert_eq!(opened.send.stopped(), None);

    // The declaration finds the early datagram, and aborts both ends. The
    // next operation of each says why.
    reader
        .datagram_receiver()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    opened.send.write(&status_frame(25));
    let read = poll(pin!(reader.next_frame::<RequestStreamFrame<_>>()));
    assert!(matches!(
        read,
        Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
    ));
    let written = poll(pin!(
        writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body")))
    ));
    assert!(matches!(
        written,
        Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
    ));
}

/// A server whose request stream 0 was accepted and answered without
/// datagram semantics, and then had a datagram: it was aborted, which the
/// reader and the writer have not reported.
fn aborted_after_the_response() -> (
    MemoryLayer,
    Shared,
    hatate_connection::test_support::MemoryBidirectionalStream,
    hatate_connection::RequestStreamReader<Shared, hatate_connection::Server>,
    hatate_connection::RequestStreamWriter<Shared, hatate_connection::Server>,
) {
    let (client, shared) = server(Config::default());
    let opened = open_request(&client);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let handle = ConnectionHandle::new(shared.clone());
    let Poll::Ready(Ok(BidirectionalStream {
        receive: reader,
        send: mut writer,
    })) = poll(pin!(handle.accept_request()))
    else {
        panic!("the request is accepted");
    };
    let written = poll(pin!(writer.write_headers(final_response())));
    assert!(matches!(written, Poll::Ready(Ok(()))));
    // An explicit declaration is still possible after the final response.
    use crate::DatagramSendExt as _;
    writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    client.send_datagram(datagram(0, b"late")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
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
    let (_client, shared, opened, mut reader, writer) = aborted_after_the_response();
    writer.reset(hatate_wire::error_code::ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    reader.stop_sending(hatate_wire::error_code::ErrorCode::H3_NO_ERROR);
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
    drop(reader);
    assert_eq!(kept(&shared, stream(0)), (None, vec![]));
}

#[test]
fn giving_the_streams_up_after_an_abort_leaves_its_code() {
    let (_client, _shared, opened, reader, writer) = aborted_after_the_response();
    let _send = writer.into_send_stream();
    assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    assert!(reader.into_stream().is_none());
    assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
}

#[test]
fn without_an_abort_a_dropped_writer_resets_with_h3_request_cancelled() {
    let (client, shared) = server(Config::default());
    let opened = open_request(&client);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let handle = ConnectionHandle::new(shared.clone());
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
