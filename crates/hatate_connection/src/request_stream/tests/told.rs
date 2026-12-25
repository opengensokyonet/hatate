//! What a protocol part is told of the heads of a request: which ones, how
//! often and in which order.
use alloc::boxed::Box;

use hatate_wire::error_code::ErrorCode;
use iku_semantics::status::StatusCode;
use nitori_codec::EncodeInto as _;

use super::{
    tracked::{Event, Form, Request, attempt, events, request, run},
    *,
};
use crate::{
    Client, Server, WriteRequestStreamError,
    frame::IntoHeaders,
    protocol::StreamSide,
    quic::StopSending as _,
    request_stream::tests::received,
    request_stream::tests::written::{connect, get, response},
};

fn answered(status: u16) -> Event {
    Event::FinalResponse(StreamSide::Send, StatusCode::new(status).unwrap())
}

/// Writes `headers` until the write waits, and drops it.
fn drop_a_write<R: RequestStreamRole>(request: &mut Request<R>, headers: Headers)
where
    Headers: IntoHeaders<Request = crate::RequestPseudoHeaders>,
{
    let mut write = Box::pin(HeadersFrame(headers).encode_into(&mut request.writer));
    assert!(attempt(&mut request.driver, &mut write).is_pending());
}

#[test]
fn a_server_that_reads_a_head_tells_of_it_once() {
    let bytes = [
        received::get(),
        received::data_frame(b"ab"),
        received::trailers(&[("x-t", "v")]),
    ]
    .concat();
    let mut request = request(Server, &bytes, None);
    request.peer.send.end();
    let mut seen = 0;
    while run(&mut request.driver, next(&mut request.reader)).unwrap() != Seen::End {
        seen += 1;
    }
    assert_eq!(seen, 3);
    assert_eq!(
        events(),
        [
            Event::HeadSettled(Form::Ordinary),
            Event::SideClosed(StreamSide::Receive)
        ]
    );
}

#[test]
fn a_client_tells_of_each_head_it_encodes() {
    // The stream takes no octet of the first one.
    let mut request = request(Client, &[], Some(0));
    drop_a_write(&mut request, get(&[]));
    assert_eq!(events(), [Event::HeadSettled(Form::Ordinary)]);
    request.peer.receive.grant_write(64);
    let head = HeadersFrame(connect()).encode_into(&mut request.writer);
    run(&mut request.driver, head).unwrap();
    assert_eq!(events(), [Event::HeadSettled(Form::Connect)]);
    let stream = request.writer.into_send_stream();
    assert!(stream.is_some());
    assert_eq!(events(), []);
}

/// The peer has the first octets of the head, and may answer them.
#[test]
fn a_head_that_the_stream_failed_inside_is_not_given_up_with_the_stream() {
    let mut request = request(Client, &[], Some(3));
    {
        let mut write = Box::pin(HeadersFrame(get(&[])).encode_into(&mut request.writer));
        assert!(attempt(&mut request.driver, &mut write).is_pending());
        request.peer.receive.stop_sending(ErrorCode::H3_NO_ERROR);
        let written = run(&mut request.driver, write);
        assert!(
            matches!(written, Err(WriteRequestStreamError::Stream { .. })),
            "{written:?}"
        );
    }
    assert_eq!(events(), [Event::HeadSettled(Form::Ordinary)]);
    let stream = request.writer.into_send_stream();
    assert!(stream.is_some());
    assert_eq!(events(), []);
}

#[test]
fn a_server_tells_of_each_final_response_it_takes() {
    let mut request = request(Server, &[], Some(0));
    drop_a_write(&mut request, response(103, &[]));
    assert_eq!(events(), []);
    drop_a_write(&mut request, response(200, &[]));
    assert_eq!(events(), [answered(200)]);
    request.peer.receive.grant_write(64);
    let head = HeadersFrame(response(404, &[])).encode_into(&mut request.writer);
    run(&mut request.driver, head).unwrap();
    request.writer.finish().unwrap();
    assert_eq!(
        events(),
        [
            answered(404),
            Event::SideClosed(StreamSide::Send),
            Event::Released(StreamSide::Send)
        ]
    );
}

#[test]
fn a_head_of_which_nothing_was_written_is_given_up_with_the_stream() {
    for (room, given_up) in [(0, true), (1, false)] {
        let mut request = request(Client, &[], Some(room));
        drop_a_write(&mut request, get(&[]));
        assert_eq!(events(), [Event::HeadSettled(Form::Ordinary)]);
        let stream = request.writer.into_send_stream();
        assert!(stream.is_some());
        let told: &[Event] = if given_up {
            &[Event::HeadGivenUp]
        } else {
            // The peer may read the rest of it from the application.
            &[]
        };
        assert_eq!(events(), told, "room for {room}");
    }
}
