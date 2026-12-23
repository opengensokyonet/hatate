use bytes::Bytes;
use hatate_connection::{
    ReadRequestStreamError, WriteRequestStreamError,
    error::{StreamReadError, StreamWriteError},
    quic::DatagramLayer as _,
    test_support::{MemoryReadError, MemoryWriteError},
};
use hatate_connection_datagram::{
    DatagramDeclaration, DatagramReceiveExt as _, DatagramSendExt as _, DatagramUseError,
    NoDatagramSemanticsError, SendHttpDatagramError,
};
use hatate_wire_datagram::H3_DATAGRAM_ERROR;

use super::{
    Datagrams, End, ErrorCode, RequestStreamFrame, RequestStreamReader, Shared, Streams, bytes,
    complete, declared_sender, default_pair, read_to_end, request, request_streams, response,
    settle,
};

/// Reads `reader` until a read fails, and gives the code of the reset it
/// failed with: the frames before it may not be read, as the layer drops
/// what a reset stream had not delivered.
pub(super) fn reset_code_after_frames(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    reader: &mut RequestStreamReader<Shared<Datagrams>, impl hatate_connection::RequestStreamRole>,
) -> ErrorCode {
    loop {
        match complete(client, server, reader.next_frame::<RequestStreamFrame<_>>()) {
            Ok(Some(RequestStreamFrame::Headers(_))) => {}
            other => return reset_code(other),
        }
    }
}

/// The code of the reset that a read failed with.
fn reset_code<E: core::fmt::Debug>(
    read: Result<E, ReadRequestStreamError<MemoryReadError>>,
) -> ErrorCode {
    match read {
        Err(ReadRequestStreamError::Stream {
            source:
                StreamReadError {
                    source: MemoryReadError::Reset { code },
                },
        }) => code,
        other => panic!("expected a reset stream, got {other:?}"),
    }
}

/// The code of the STOP_SENDING that a write failed with.
pub(super) fn stop_code<L: core::fmt::Debug, E: core::fmt::Debug>(
    written: Result<(), WriteRequestStreamError<MemoryWriteError, L, E>>,
) -> ErrorCode {
    match written {
        Err(WriteRequestStreamError::Stream {
            source:
                StreamWriteError {
                    source: MemoryWriteError::Stopped { code },
                },
        }) => code,
        other => panic!("expected a stopped stream, got {other:?}"),
    }
}

#[test]
fn a_server_declining_early_datagrams_aborts_before_writing_the_response() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        mut client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    declared_sender(&client_writer)
        .send(Bytes::from_static(b"unwanted"))
        .unwrap();
    settle(&client, &server);
    server_writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    let written = complete(&client, &server, server_writer.write_headers(response(200)));
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::DatagramWithoutSemantics)
    ));
    // The response was not written: the client sees the reset.
    let read = complete(
        &client,
        &server,
        client_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert_eq!(reset_code(read), H3_DATAGRAM_ERROR);
    // The reader of the server stops the request at its next read.
    let read = complete(
        &client,
        &server,
        server_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(matches!(
        read,
        Err(ReadRequestStreamError::DatagramWithoutSemantics)
    ));
    settle(&client, &server);
    let written = complete(
        &client,
        &server,
        client_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    );
    assert_eq!(stop_code(written), H3_DATAGRAM_ERROR);
}

#[test]
fn a_datagram_after_the_final_response_and_denial_aborts_the_next_operation() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        client_writer,
        server_reader: _server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    server_writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    declared_sender(&client_writer)
        .send(Bytes::from_static(b"late"))
        .unwrap();
    settle(&client, &server);
    let written = complete(
        &client,
        &server,
        server_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    );
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::DatagramWithoutSemantics)
    ));
    assert_eq!(
        reset_code_after_frames(&client, &server, &mut client_reader),
        H3_DATAGRAM_ERROR
    );
}

#[test]
fn the_client_can_read_both_response_heads_before_declining_early_datagrams() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        mut client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    declared_sender(&server_writer)
        .send(Bytes::from_static(b"unwanted"))
        .unwrap();
    settle(&client, &server);
    // Neither response decides whether this request uses datagrams.
    complete(&client, &server, server_writer.write_headers(response(103))).unwrap();
    let read = complete(
        &client,
        &server,
        client_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(matches!(read, Ok(Some(RequestStreamFrame::Headers(_)))));
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    let read = complete(
        &client,
        &server,
        client_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(matches!(read, Ok(Some(RequestStreamFrame::Headers(_)))));
    let receiver = client_reader.datagram_receiver().unwrap();
    assert_eq!(
        complete(&client, &server, receiver.receive()),
        Err(DatagramUseError::Undeclared)
    );
    receiver
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    let read = complete(
        &client,
        &server,
        client_reader.next_frame::<RequestStreamFrame<_>>(),
    );
    assert!(
        matches!(read, Err(ReadRequestStreamError::DatagramWithoutSemantics)),
        "{read:?}"
    );
    settle(&client, &server);
    let written = complete(
        &client,
        &server,
        server_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    );
    assert_eq!(stop_code(written), H3_DATAGRAM_ERROR);
    // The writer of the client resets the request at its next operation.
    let written = complete(
        &client,
        &server,
        client_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    );
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::DatagramWithoutSemantics)
    ));
    assert_eq!(
        reset_code_after_frames(&client, &server, &mut server_reader),
        H3_DATAGRAM_ERROR
    );
}

#[test]
fn no_sender_or_receiver_is_taken_after_the_request_was_judged_without_semantics() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer: _client_writer,
        server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    let sender = server_writer.datagram_sender().unwrap();
    let receiver = server_reader.datagram_receiver().unwrap();
    assert_eq!(
        sender.send(Bytes::new()),
        Err(SendHttpDatagramError::Declaration {
            source: DatagramUseError::Undeclared,
        })
    );
    receiver
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    assert!(matches!(
        server_writer.datagram_sender(),
        Err(NoDatagramSemanticsError)
    ));
    assert!(matches!(
        server_reader.datagram_receiver(),
        Err(NoDatagramSemanticsError)
    ));
}

#[test]
fn a_declared_request_is_not_aborted() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer,
        server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    let receiver = server_reader.datagram_receiver().unwrap();
    let sender = declared_sender(&client_writer);
    receiver.declare(DatagramDeclaration::Use).unwrap();
    sender.send(Bytes::from_static(b"before")).unwrap();
    settle(&client, &server);
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    sender.send(Bytes::from_static(b"after")).unwrap();
    settle(&client, &server);
    complete(
        &client,
        &server,
        server_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    )
    .unwrap();
    for expected in [&b"before"[..], b"after"] {
        let received = complete(&client, &server, receiver.receive())
            .unwrap()
            .unwrap();
        assert_eq!(bytes(received), expected);
    }
}

#[test]
fn a_server_can_accept_queued_datagrams_after_its_final_response() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, request());
    let sender = declared_sender(&streams.client_writer);
    let receiver = streams.server_reader.datagram_receiver().unwrap();
    sender.send(Bytes::from_static(b"before")).unwrap();
    settle(&client, &server);
    complete(
        &client,
        &server,
        streams.server_writer.write_headers(response(200)),
    )
    .unwrap();
    sender.send(Bytes::from_static(b"after")).unwrap();
    settle(&client, &server);
    assert_eq!(
        complete(&client, &server, receiver.receive()),
        Err(DatagramUseError::Undeclared)
    );
    streams
        .server_writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::Use)
        .unwrap();
    for expected in [b"before".as_slice(), b"after"] {
        let received = complete(&client, &server, receiver.receive())
            .unwrap()
            .unwrap();
        assert_eq!(bytes(received), expected);
    }
}

#[test]
fn a_judged_request_takes_no_sender_or_receiver_while_its_reader_or_writer_is_held() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    declared_sender(&client_writer)
        .send(Bytes::from_static(b"unwanted"))
        .unwrap();
    settle(&client, &server);
    client_writer.finish().unwrap();
    // The datagram arrived before FIN. Declining after FIN still aborts
    // the open sending side when the server tries to write the response.
    read_to_end(&client, &server, &mut server_reader);
    server_writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    let written = complete(&client, &server, server_writer.write_headers(response(200)));
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::DatagramWithoutSemantics)
    ));
    assert!(matches!(
        server_writer.datagram_sender(),
        Err(NoDatagramSemanticsError)
    ));
    assert!(matches!(
        server_reader.datagram_receiver(),
        Err(NoDatagramSemanticsError)
    ));
}

#[test]
fn a_server_that_finished_its_response_takes_no_receiver_while_its_reader_is_held() {
    let (client, server) = default_pair();
    let Streams {
        client_reader: _client_reader,
        client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    client_writer.finish().unwrap();
    read_to_end(&client, &server, &mut server_reader);
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    server_reader
        .datagram_receiver()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    server_writer.finish().unwrap();
    assert!(matches!(
        server_reader.datagram_receiver(),
        Err(NoDatagramSemanticsError)
    ));
}

#[test]
fn a_client_that_read_its_response_takes_no_receiver_while_its_reader_is_held() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        client_writer,
        server_reader: _server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    client_writer.finish().unwrap();
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    server_writer.finish().unwrap();
    client_reader
        .datagram_receiver()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    read_to_end(&client, &server, &mut client_reader);
    assert!(matches!(
        client_reader.datagram_receiver(),
        Err(NoDatagramSemanticsError)
    ));
}

#[test]
fn a_datagram_after_the_receiving_side_closed_is_dropped_without_aborting() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        client_writer,
        mut server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    client_writer.finish().unwrap();
    read_to_end(&client, &server, &mut server_reader);
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    server_writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    // The peer sends one for the stream 0 although the request has no
    // datagram semantics, after the server read the request to its end.
    client
        .layer
        .send_datagram(Bytes::from_static(&[0, b'x']))
        .unwrap();
    settle(&client, &server);
    complete(
        &client,
        &server,
        server_writer.write_data(nitori_call::DirectAccess(Bytes::from_static(b"body"))),
    )
    .unwrap();
    server_writer.finish().unwrap();
    read_to_end(&client, &server, &mut client_reader);
}
