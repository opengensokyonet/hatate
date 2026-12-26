//! What a protocol part is told of the heads of a request: which ones, how
//! often and in which order.
use alloc::boxed::Box;

use hatate_wire::error_code::ErrorCode;
use iku_semantics::{method::Method, status::StatusCode};
use nitori_codec::EncodeInto as _;

use super::{
    tracked::{Event, Form, Request, attempt, events, request, run},
    *,
};
use crate::{
    Client, FinishRequestStreamError, Server, WriteRequestStreamError,
    frame::IntoHeaders,
    protocol::StreamSide,
    quic::StopSending as _,
    request_stream::tests::received,
    request_stream::tests::written::{connect, get, response, standard},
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

/// How an end that stays finishes its message.
#[derive(Clone, Copy, Debug)]
enum Finish {
    Whole,
    /// Only an informational response was written.
    Incomplete,
    /// The peer stopped the stream before.
    Stopped,
}

#[test]
fn a_finish_closes_the_side_once_whatever_it_gives() {
    for finish in [Finish::Whole, Finish::Incomplete, Finish::Stopped] {
        let mut request = request(Server, &[], None);
        let status = match finish {
            Finish::Whole | Finish::Stopped => 200,
            Finish::Incomplete => 103,
        };
        let head = HeadersFrame(response(status, &[])).encode_into(&mut request.writer);
        run(&mut request.driver, head).unwrap();
        if let Finish::Stopped = finish {
            request.peer.receive.stop_sending(ErrorCode::H3_NO_ERROR);
        }
        events();
        let mut end = request.writer.into_inner();
        let finished = RequestStreamWriter::new(&mut end).finish();
        let expected = match finish {
            Finish::Whole => matches!(finished, Ok(())),
            Finish::Incomplete => matches!(finished, Err(FinishRequestStreamError::Incomplete)),
            Finish::Stopped => matches!(finished, Err(FinishRequestStreamError::Stream { .. })),
        };
        assert!(expected, "{finish:?} {finished:?}");
        assert_eq!(
            events(),
            [Event::SideClosed(StreamSide::Send)],
            "{finish:?}"
        );
        assert!(RequestStreamWriter::new(&mut end).finish().is_err());
        RequestStreamWriter::new(&mut end).reset(ErrorCode::H3_REQUEST_CANCELLED);
        assert_eq!(events(), [], "{finish:?}");
        drop(end);
        assert_eq!(events(), [Event::Released(StreamSide::Send)], "{finish:?}");
    }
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

/// The application writes another request to the raw stream then, and the
/// response is that of a request the connection does not know.
#[test]
fn a_response_is_not_read_as_one_to_a_head_that_was_given_up() {
    let bytes = [
        received::response("200", &[]),
        received::data_frame(b"ab"),
        received::trailers(&[("x-t", "v")]),
    ]
    .concat();
    // A response to HEAD has no content, and one to CONNECT no trailers.
    for head in [|| standard(Method::HEAD, &[]), connect] {
        let mut tracked = request(Client, &bytes, Some(0));
        tracked.peer.send.end();
        drop_a_write(&mut tracked, head());
        assert!(tracked.record.method().is_some());
        assert!(tracked.writer.into_send_stream().is_some());
        assert_eq!(tracked.peer.receive.read_available(), []);
        assert_eq!(tracked.record.method(), None);
        let mut seen = Vec::new();
        while seen.last() != Some(&Seen::End) {
            seen.push(run(&mut tracked.driver, next(&mut tracked.reader)).unwrap());
        }
        assert_whole(&seen);

        // Also where no part tracks requests.
        let mut rig = Rig::new();
        rig.own.limit_next_write(0);
        let record = RequestRecord::new();
        let (http, _written) = rig.http_send(Client, &record);
        let mut writer = RequestStreamWriter::new(http);
        {
            let mut write = Box::pin(HeadersFrame(head()).encode_into(&mut writer));
            assert!(rig.waits(&mut write));
        }
        assert!(record.method().is_some());
        assert!(writer.into_send_stream().is_some());
        let (http, peer) = rig.http_unread(Client, &bytes, &record);
        peer.end();
        let mut reader = RequestStreamReader::new(http);
        let mut seen = Vec::new();
        while seen.last() != Some(&Seen::End) {
            seen.push(rig.run(next(&mut reader)).unwrap());
        }
        assert_whole(&seen);
        rig.settle();
        assert_eq!(rig.closed_with(), None);
    }
}

fn assert_whole(seen: &[Seen]) {
    let [
        Seen::Headers(_),
        Seen::Data(data),
        Seen::Headers(_),
        Seen::End,
    ] = seen
    else {
        panic!("a head, DATA and trailers: {seen:?}");
    };
    assert_eq!(data, b"ab");
}
