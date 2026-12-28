//! Sessions exchange response heads directly. Only a rejection makes
//! the two CONNECT ends available to the application.
mod common;

use common::{
    End, Locals, SERVER_CONTROL, Wt, bytes, complete, connect, data_frame, default_pair, poll,
    read_response, read_response_head, request_streams, response, stays_pending, wire_headers,
};
use hatate_connection::{
    Client, Data, HeadersFrame, PseudoHeaders, RequestStreamFrame, WriteRequestStreamError,
    test_support::{MemoryBidirectionalStream, MemoryLayer, memory_layers},
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::Session;
use hatate_wire::Role;
use iku_semantics::field::FieldSection;
use nitori_codec::EncodeInto as _;
use nitori_io::{adapters::UnitWriteBuffer, prelude::*};
use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
};

#[test]
fn the_session_handles_early_hints_and_lends_the_stream_only_after_rejection() {
    for status in [200, 404] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let request = request_streams(&client, &server, connect("/session"));
        let local = Session::declare(request.client).unwrap();
        let remote = Session::declare(request.server).unwrap();
        let id = local.id();
        assert_eq!(remote.id(), id);
        let remote =
            common::informational(complete(&ends, remote.write_response(response(103))).unwrap());
        let local = common::informational(read_response(&client, &server, local, 103));
        let written = complete(&ends, remote.write_response(response(status))).unwrap();
        let read = read_response(&client, &server, local, status);
        if status == 200 {
            assert_eq!(common::running(read).session.id(), id);
            assert_eq!(common::running(written).session.id(), id);
            continue;
        }
        let mut local = common::rejected(read, status);
        let mut remote = common::rejected(written, status);
        let mut reader = local.connect_stream().unwrap().reader;
        let mut writer = remote.connect_stream().unwrap().writer;
        assert_eq!(reader.id(), id);
        assert_eq!(writer.id(), id);
        assert!(reader.connection_handle().peer_settings_received());
        assert!(writer.connection_handle().peer_settings_received());
        complete(&ends, Data(*b"not ").encode_into(&mut writer)).unwrap();
        let Some(RequestStreamFrame::Data(mut payload)) =
            complete(&ends, reader.next_frame::<Headers>()).unwrap()
        else {
            panic!("expected the first DATA frame")
        };
        let mut body = Vec::new();
        complete(&ends, Pin::new(&mut payload).read_to_end(&mut body)).unwrap();
        assert_eq!(body, b"not ");

        {
            let mut buffered =
                pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 8]).unwrap());
            complete(&ends, buffered.as_mut().write_all(&b"found"[..], ())).unwrap();
            complete(&ends, buffered.as_mut().flush()).unwrap();
        }
        complete(&ends, Data(*b"!").encode_into(&mut writer)).unwrap();
        remote.finish().unwrap();
        {
            let mut data = std::pin::pin!(reader.data_stream().unwrap());
            complete(&ends, data.as_mut().read_to_end(&mut body)).unwrap();
        }
        assert_eq!(body, b"not found!");
    }
}

#[test]
fn a_pending_read_leaves_the_other_direction_available_after_rejection() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let request = request_streams(&client, &server, connect("/session"));
    let local = Session::declare(request.client).unwrap();
    let remote = Session::declare(request.server).unwrap();
    let remote = crate::common::rejected(
        complete(&ends, remote.write_response(response(404))).unwrap(),
        404,
    );
    let local = crate::common::rejected(read_response(&client, &server, local, 404), 404);
    let mut remote = remote;
    let mut local = local;
    let mut stream = remote.connect_stream().unwrap();

    {
        let mut end = pin!(stream.reader.next_frame::<Headers>());
        assert!(poll(end.as_mut()).is_pending());
        complete(&ends, Data(*b"missing").encode_into(&mut stream.writer)).unwrap();
        local.finish().unwrap();
        assert!(complete(&ends, end).unwrap().is_none());
    }
    remote.finish().unwrap();
}

/// A session of a client that a bare server rejected: the test writes the bytes
/// that follow the head of the response.
struct Rejected {
    client: End<Wt>,
    _peer: MemoryLayer,
    /// The CONNECT stream at the server.
    stream: MemoryBidirectionalStream,
    session: hatate_connection_web_transport::RejectedSession<common::Shared<Wt>, Client>,
}

impl Rejected {
    fn new() -> Self {
        let (layer, peer) = memory_layers();
        let client = End::<Wt>::new(layer, Role::Client, Locals::default().list());
        client.poll_driver();
        peer.open_unidirectional().write(&SERVER_CONTROL);
        complete(&[&client], client.handle.peer_settings(|_| ())).unwrap();
        let mut request = complete(&[&client], client.handle.open_request()).unwrap();
        complete(
            &[&client],
            HeadersFrame(connect("/session"))
                .encode_into(request.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let session = Session::declare(request).unwrap();
        let stream = peer.accept_bidirectional().unwrap();
        stream.send.write(&wire_headers(&[(b":status", b"404")]));
        let read = read_response_head(&[&client], session);
        let session = common::rejected(read.handshake, 404);
        let head = read.headers.unwrap();
        assert_eq!(head.status().get(), 404);
        Self {
            client,
            _peer: peer,
            stream,
            session,
        }
    }
}

#[test]
fn the_reader_goes_on_where_an_earlier_loan_left_the_content() {
    let Rejected {
        client,
        _peer,
        stream,
        session,
    } = Rejected::new();
    let mut session = session;
    let mut wire = data_frame(b"not ");
    wire.extend(data_frame(b"found"));
    let (first, rest) = wire.split_at(wire.len() - 4);
    stream.send.write(first);
    let mut body = Vec::new();
    {
        let mut reader = session.connect_stream().unwrap().reader;
        let mut data = std::pin::pin!(reader.data_stream().unwrap());
        for _ in 0..2 {
            let maximum = NonZeroUsize::new(3).unwrap();
            let chunk = complete(&[&client], data.read_chunk_unpin(maximum)).unwrap();
            body.extend(bytes(chunk.unwrap().chunk));
        }
    }
    assert_eq!(body, b"not ");
    {
        // One octet of the second frame is there.
        let mut reader = session.connect_stream().unwrap().reader;
        let mut data = std::pin::pin!(reader.data_stream().unwrap());
        complete(&[&client], data.read_exact_unpin(&mut body, 1)).unwrap();
    }
    assert_eq!(body, b"not f");
    stream.send.write(rest);
    stream.send.end();
    let mut reader = session.connect_stream().unwrap().reader;
    let mut data = std::pin::pin!(reader.data_stream().unwrap());
    complete(&[&client], data.read_to_end_unpin(&mut body)).unwrap();
    assert_eq!(body, b"not found");
}

#[test]
fn a_dropped_body_with_a_partial_frame_header_interrupts_frame_reads() {
    for lends_again in [false, true] {
        let Rejected {
            client,
            _peer,
            stream,
            session,
        } = Rejected::new();
        let mut session = session;
        let wire = data_frame(b"missing");
        let (first, rest) = wire.split_at(1);
        let mut reader = session.connect_stream().unwrap().reader;
        stream.send.write(first);
        {
            let mut body = Vec::new();
            let mut data = std::pin::pin!(reader.data_stream().unwrap());
            stays_pending(&[&client], pin!(data.read_to_end_unpin(&mut body)));
        }
        if lends_again {
            reader = session.connect_stream().unwrap().reader;
        }
        stream.send.write(rest);
        stream.send.end();
        assert!(matches!(
            complete(&[&client], reader.next_frame::<Headers>()),
            Err(hatate_connection::ReadRequestStreamError::Interrupted)
        ));
    }
}

#[test]
fn the_writer_goes_on_where_an_earlier_loan_left_the_message() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let request = request_streams(&client, &server, connect("/session"));
    let _local = Session::declare(request.client).unwrap();
    let remote = Session::declare(request.server).unwrap();
    let remote = crate::common::rejected(
        complete(&ends, remote.write_response(response(404))).unwrap(),
        404,
    );
    let mut remote = remote;
    let trailers = || Headers {
        pseudo: PseudoHeaders::Trailers,
        fields: FieldSection::new(),
    };
    let mut writer = remote.connect_stream().unwrap().writer;
    complete(&ends, Data(*b"missing").encode_into(&mut writer)).unwrap();
    let mut writer = remote.connect_stream().unwrap().writer;
    complete(&ends, HeadersFrame(trailers()).encode_into(&mut writer)).unwrap();
    // The trailers of the second loan ended the message.
    let mut writer = remote.connect_stream().unwrap().writer;
    assert!(matches!(
        complete(&ends, Data(*b"more").encode_into(&mut writer)),
        Err(WriteRequestStreamError::FrameAfterTrailers)
    ));
    remote.finish().unwrap();
}

#[test]
fn both_sides_receive_the_rejection_after_early_hints() {
    let (client, server) = default_pair();
    let request = request_streams(&client, &server, connect("/pending"));
    let local = Session::declare(request.client).unwrap();
    let remote = Session::declare(request.server).unwrap();
    let remote = crate::common::informational(
        complete(&[&client, &server], remote.write_response(response(103))).unwrap(),
    );
    let local = crate::common::informational(read_response(&client, &server, local, 103));
    let _server = common::rejected(
        complete(&[&client, &server], remote.write_response(response(403))).unwrap(),
        403,
    );
    let _client = common::rejected(read_response(&client, &server, local, 403), 403);
}

#[test]
fn a_data_payload_returns_the_same_connect_loan() {
    let Rejected {
        client,
        _peer,
        stream,
        session,
    } = Rejected::new();
    stream.send.write(&data_frame(b"body"));
    stream.send.end();
    let mut session = session;
    let mut reader = session.connect_stream().unwrap().reader;
    let id = reader.id();
    let Some(RequestStreamFrame::Data(payload)) =
        complete(&[&client], reader.next_frame::<Headers>()).unwrap()
    else {
        panic!("expected a DATA frame")
    };
    let loan: &mut hatate_connection_web_transport::ConnectStreamReader<'_, _, _> =
        payload.into_reader();
    assert_eq!(loan.id(), id);
    assert!(
        complete(&[&client], loan.next_frame::<Headers>())
            .unwrap()
            .is_none()
    );
}
