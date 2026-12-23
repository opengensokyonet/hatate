//! A datagram for a request without semantics aborts the ends that the
//! application holds at once: also those it does not touch, and those it
//! took out of the reader and the writer.
use std::pin::Pin;

use bytes::Bytes;
use hatate_connection::{
    Client, ReleasedReceiveStream, RequestReceiveStream, RequestSendStream, RequestStreamWriter,
    Server,
    quic::{AbortReading as _, DatagramLayer as _, FinishSending as _, ResetStream as _},
};
use hatate_connection_datagram::{
    DatagramDeclaration, DatagramSendExt as _, SendHttpDatagramError,
};
use hatate_wire_datagram::H3_DATAGRAM_ERROR;
use nitori_call::DirectAccess;
use nitori_io::prelude::*;

use super::{
    Datagrams, End, ErrorCode, RequestStreamReader, Shared, Streams, complete, declared_sender,
    default_pair, request, request_streams, response, semantics, settle,
};

type Reader<R> = RequestStreamReader<Shared<Datagrams>, R>;
type Writer<R> = RequestStreamWriter<Shared<Datagrams>, R>;

fn without_semantics(writer: &Writer<Server>) {
    writer
        .datagram_sender()
        .unwrap()
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
}

/// The client sends a datagram for the request on the stream 0, which has no
/// datagram semantics.
fn send_unwanted(client: &End<Datagrams>, server: &End<Datagrams>) {
    client
        .layer
        .send_datagram(Bytes::from_static(&[0, b'x']))
        .unwrap();
    settle(client, server);
}

/// The client finds the request aborted in both directions.
fn assert_aborted(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    reader: &mut Reader<Client>,
    writer: &mut Writer<Client>,
) {
    assert_eq!(
        semantics::reset_code_after_frames(client, server, reader),
        H3_DATAGRAM_ERROR
    );
    let written = complete(
        client,
        server,
        writer.write_data(DirectAccess(Bytes::from_static(b"x"))),
    );
    assert_eq!(semantics::stop_code(written), H3_DATAGRAM_ERROR);
}

fn raw_receive(reader: Reader<Server>) -> RequestReceiveStream<Shared<Datagrams>> {
    match reader.into_stream() {
        Some(ReleasedReceiveStream::Frames(frames)) => frames.into_io(),
        Some(ReleasedReceiveStream::Unread(stream)) => stream,
        None => panic!("the reader has its stream"),
    }
}

#[test]
fn the_ends_that_nobody_touches_are_aborted() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, request());
    without_semantics(&streams.server_writer);
    send_unwanted(&client, &server);
    assert_aborted(
        &client,
        &server,
        &mut streams.client_reader,
        &mut streams.client_writer,
    );
}

#[test]
fn declining_the_datagrams_that_came_aborts_the_ends_that_nobody_touches() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, request());
    send_unwanted(&client, &server);
    without_semantics(&streams.server_writer);
    assert_aborted(
        &client,
        &server,
        &mut streams.client_reader,
        &mut streams.client_writer,
    );
}

#[test]
fn the_ends_that_the_reader_and_the_writer_gave_up_are_aborted() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        mut client_writer,
        server_reader,
        server_writer,
    } = request_streams(&client, &server, request());
    without_semantics(&server_writer);
    let mut receive = raw_receive(server_reader);
    let mut send = server_writer.into_send_stream();
    send_unwanted(&client, &server);
    assert_aborted(&client, &server, &mut client_reader, &mut client_writer);
    assert!(receive.reading_ended());
    assert!(
        complete(
            &client,
            &server,
            Pin::new(&mut receive).read(&mut Vec::new())
        )
        .is_err()
    );
    assert!(
        complete(
            &client,
            &server,
            send.write_all_unpin(Bytes::from_static(b"x"), ())
        )
        .is_err()
    );
}

#[test]
fn a_datagram_after_the_application_read_the_stream_to_its_end_aborts_nothing() {
    let (client, server) = default_pair();
    let Streams {
        mut client_reader,
        client_writer,
        server_reader,
        mut server_writer,
    } = request_streams(&client, &server, request());
    without_semantics(&server_writer);
    let mut receive = raw_receive(server_reader);
    client_writer.finish().unwrap();
    let mut left = Vec::new();
    while complete(&client, &server, Pin::new(&mut receive).read(&mut left))
        .unwrap()
        .is_some()
    {}
    send_unwanted(&client, &server);
    complete(&client, &server, server_writer.write_headers(response(200))).unwrap();
    server_writer.finish().unwrap();
    super::read_to_end(&client, &server, &mut client_reader);
}

#[test]
fn a_sending_end_that_was_given_up_closes_its_side_when_it_is_dropped() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, request());
    let sender = declared_sender(&streams.server_writer);
    let send = |payload: &'static [u8]| sender.send(Bytes::from_static(payload));
    let stream: RequestSendStream<_> = streams.server_writer.into_send_stream();
    assert_eq!(send(b"the side is open"), Ok(()));
    drop(stream);
    assert_eq!(send(b"late"), Err(SendHttpDatagramError::SendSideClosed));
}

#[test]
fn a_sending_end_that_was_given_up_closes_its_side_when_it_ends() {
    type Finish = fn(&mut RequestSendStream<Shared<Datagrams>>);
    let ways: [Finish; 2] = [
        |stream| stream.finish().unwrap(),
        |stream| stream.reset(ErrorCode::H3_REQUEST_CANCELLED),
    ];
    for end in ways {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, request());
        let sender = declared_sender(&streams.server_writer);
        let mut stream = streams.server_writer.into_send_stream();
        end(&mut stream);
        assert_eq!(
            sender.send(Bytes::from_static(b"late")),
            Err(SendHttpDatagramError::SendSideClosed)
        );
    }
}
