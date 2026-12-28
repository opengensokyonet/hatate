//! A datagram for a request without semantics aborts the ends that the
//! application holds at once: also those it does not touch, and those it
//! took out of the reader and the writer.
use std::pin::Pin;

use bytes::Bytes;
use hatate_connection::{
    Client, FinishRequestStreamError, ReleasedReceiveStream, RequestReceiveStream,
    RequestSendStream, Server,
    quic::{AbortReading as _, DatagramLayer as _, FinishSending as _, ResetStream as _},
};
use hatate_connection_datagram::{HttpDatagramControl as _, SendHttpDatagramError};
use hatate_wire_datagram::H3_DATAGRAM_ERROR;
use nitori_io::prelude::*;

use super::{
    Datagrams, End, ErrorCode, Receive, Send, Shared, Streams, complete, default_pair, finish,
    request_streams, response, semantics, send, settle, write_body, write_head,
};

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
    receive: &mut Receive<Client>,
    send: &mut Send<Client>,
) {
    assert_eq!(
        semantics::reset_code_after_frames(client, server, receive),
        H3_DATAGRAM_ERROR
    );
    let written = write_body(client, server, send, b"x");
    assert_eq!(semantics::stop_code(written), H3_DATAGRAM_ERROR);
}

fn raw_receive(end: Receive<Server>) -> RequestReceiveStream<Shared<Datagrams>> {
    match end.take::<hatate_connection::Http>().value.into_stream() {
        Ok(ReleasedReceiveStream::Frames(frames)) => frames.into_io(),
        Ok(ReleasedReceiveStream::Unread(stream)) => stream,
        Err(_) => panic!("the reader has its stream"),
    }
}

fn raw_send(end: Send<Server>) -> RequestSendStream<Shared<Datagrams>> {
    end.take::<hatate_connection::Http>().value.into_stream()
}

#[test]
fn the_ends_that_nobody_touches_are_aborted() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    streams
        .server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    send_unwanted(&client, &server);
    assert_aborted(
        &client,
        &server,
        &mut streams.client_receive,
        &mut streams.client_send,
    );
}

#[test]
fn declining_the_datagrams_that_came_aborts_the_ends_that_nobody_touches() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    send_unwanted(&client, &server);
    streams
        .server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    assert_aborted(
        &client,
        &server,
        &mut streams.client_receive,
        &mut streams.client_send,
    );
}

#[test]
fn the_ends_that_the_reader_and_the_writer_gave_up_are_aborted() {
    let (client, server) = default_pair();
    let Streams {
        mut client_receive,
        mut client_send,
        server_receive,
        server_send,
    } = request_streams(&client, &server);
    server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    let mut receive = raw_receive(server_receive);
    let mut send = raw_send(server_send);
    send_unwanted(&client, &server);
    assert_aborted(&client, &server, &mut client_receive, &mut client_send);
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
        mut client_receive,
        client_send,
        server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    let mut receive = raw_receive(server_receive);
    finish(client_send);
    let mut left = Vec::new();
    while complete(&client, &server, Pin::new(&mut receive).read(&mut left))
        .unwrap()
        .is_some()
    {}
    send_unwanted(&client, &server);
    write_head(&client, &server, &mut server_send, response(200)).unwrap();
    finish(server_send);
    super::read_to_end(&client, &server, &mut client_receive);
}

#[test]
fn a_sending_end_that_was_given_up_closes_its_side_when_it_is_dropped() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut sender = streams
        .server_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut send = |payload: &'static [u8]| send(&mut sender, Bytes::from_static(payload));
    let stream = raw_send(streams.server_send);
    assert_eq!(send(b"the side is open"), Ok(()));
    drop(stream);
    assert_eq!(send(b"late"), Err(SendHttpDatagramError::SendSideClosed));
}

#[test]
fn a_finish_that_fails_on_the_stream_closes_the_side_of_an_end_that_stays() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut sender = streams
        .server_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    write_head(&client, &server, &mut streams.server_send, response(200)).unwrap();
    streams
        .client_receive
        .take::<hatate_connection::Http>()
        .value
        .stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
    settle(&client, &server);
    assert_eq!(send(&mut sender, Bytes::from_static(b"open")), Ok(()));
    let finished = streams
        .server_send
        .take::<hatate_connection::Http>()
        .value
        .finish();
    assert!(matches!(
        finished,
        Err(FinishRequestStreamError::Stream { .. })
    ));
    assert_eq!(
        send(&mut sender, Bytes::from_static(b"late")),
        Err(SendHttpDatagramError::SendSideClosed)
    );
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
        let mut streams = request_streams(&client, &server);
        let mut sender = streams
            .server_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender();
        let mut stream = raw_send(streams.server_send);
        end(&mut stream);
        assert_eq!(
            send(&mut sender, Bytes::from_static(b"late")),
            Err(SendHttpDatagramError::SendSideClosed)
        );
    }
}
