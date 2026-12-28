//! The DATA frames read as one stream, and frame by frame around it.
use alloc::{boxed::Box, vec};
use core::pin::{Pin, pin};
use nitori_codec::EncodeInto as _;

use hatate_wire::error_code::{ErrorCode, ErrorCodeOf as _};
use iku_semantics::method::Method;
use nitori_io::{AtEndHostExt as _, ReadChunkHostExt as _};

use super::{
    tracked::{REASON, request, run},
    *,
};
use crate::{
    Client, PseudoHeaders, ReadRequestStreamError, Server,
    protocol::StreamSide,
    quic::ResetStream as _,
    request_stream::tests::received::{data_frame, frame, request_with, response, trailers},
};

type Stream = Pin<Box<DataStreamReader<Receive<Server>>>>;

/// Reads the bytes of `stream` to their end.
async fn bytes_of(stream: &mut Stream) -> Result<Vec<u8>, ReadError> {
    let mut data = Vec::new();
    while let Some(segment) = stream.as_mut().read_chunk(most()).await? {
        let mut chunk = segment.chunk;
        data.extend(chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(data)
}

/// A stream past the head of a message with the content length 4.
fn stream(rig: &mut Rig, rest: &[u8]) -> (Stream, MemorySendStream) {
    let bytes = [&*request_with(&[("content-length", "4")]), rest].concat();
    let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let reader = composed_receive(http).into_only();

    let mut reader = reader;
    rig.run(next(&mut reader)).unwrap();
    let stream = Box::pin(reader.into_data_stream().unwrap());
    (stream, peer)
}

#[test]
fn the_content_is_read_across_the_frames_up_to_the_trailers() {
    let mut rig = Rig::new();
    let rest = [
        data_frame(b"ab"),
        frame(0x21, b"zz"),
        data_frame(b""),
        data_frame(b"cd"),
        trailers(&[("x-t", "v")]),
    ]
    .concat();

    let bytes = [request_with(&[]), rest].concat();
    let (mut reader, peer) = rig.http_reader_on(Server, &bytes);
    rig.run(next(&mut reader)).unwrap();
    {
        let mut body = pin!(reader.data_stream().unwrap());
        let mut output = Vec::new();
        while let Some(segment) = rig.run(body.as_mut().read_chunk(most())).unwrap() {
            output.extend_from_slice(segment.chunk.as_ref())
        }
        assert_eq!(output, b"abcd");
    }
    peer.end();
    assert!(matches!(
        rig.run(reader.next_frame_infallible::<Headers>()),
        Ok(Some(RequestStreamFrame::Headers(Headers {
            pseudo: PseudoHeaders::Trailers,
            ..
        })))
    ));
    assert_eq!(rig.run(next(&mut reader)).unwrap(), Seen::End);
}
#[test]
fn a_push_promise_among_the_bytes_fails_the_connection() {
    // To a client that allowed no push, and in a tunnel, which has DATA only.
    for (method, code) in [
        (Method::GET, ErrorCode::H3_ID_ERROR),
        (Method::CONNECT, ErrorCode::H3_FRAME_UNEXPECTED),
    ] {
        let mut rig = Rig::new();
        let record = RequestRecord::new();
        record.set(&method);
        let bytes = [response("200", &[]), data_frame(b"ab"), frame(0x05, &[0])].concat();
        let (http, _peer) = rig.http_receive(Client, &bytes, &record);

        let mut http = http;
        rig.run(next(&mut http)).unwrap();
        let mut stream = pin!(http.into_data_stream().unwrap());
        let read = rig.run(stream.as_mut().read_chunk(most())).unwrap();
        assert_eq!(read.unwrap().chunk.as_ref(), b"ab");
        let error = rig.run(stream.as_mut().read_chunk(most())).unwrap_err();
        assert_eq!(error.error_code(), Some(code), "{error:?}");
        rig.settle();
        assert_eq!(rig.closed_with(), Some(code));
    }
}

/// A stream whose bytes were read up to the Type of the frame `ty`, and the
/// read dropped there.
fn inside_a_head(rig: &mut Rig, ty: u8) -> (Stream, MemorySendStream) {
    let (mut stream, peer) = stream(rig, &[data_frame(b"ab"), vec![ty]].concat());
    {
        let mut read = Box::pin(bytes_of(&mut stream));
        assert!(rig.waits(&mut read));
    }
    (stream, peer)
}

#[test]
fn a_dropped_read_of_bytes_goes_on_inside_a_head() {
    let mut rig = Rig::new();
    let (mut stream, peer) = inside_a_head(&mut rig, 0x00);
    peer.write(b"\x02cd");
    peer.end();
    assert_eq!(rig.run(bytes_of(&mut stream)).unwrap(), b"cd");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lost {
    /// The peer finished the stream.
    TooShort,
    /// The peer reset it.
    Reset,
    /// A protocol part aborted the request.
    Aborted,
    /// The application stopped it.
    Stopped,
}

#[test]
fn the_bytes_of_a_failed_message_have_no_end() {
    let losses = [Lost::TooShort, Lost::Reset, Lost::Aborted, Lost::Stopped];
    // At the end of the frame, and inside it.
    for (lost, taken) in losses.into_iter().flat_map(|lost| [(lost, 2), (lost, 1)]) {
        let bytes = [
            &*request_with(&[("content-length", "4")]),
            &data_frame(b"ab"),
        ]
        .concat();
        let mut request = request(Server, &bytes, None);
        let driver = &mut request.driver;
        run(driver, next(&mut request.reader)).unwrap();
        let mut stream = pin!(request.reader.into_data_stream().unwrap());
        let taken = NonZeroUsize::new(taken).unwrap();
        run(driver, stream.as_mut().read_chunk(taken)).unwrap();

        match lost {
            Lost::TooShort => request.peer.send.end(),
            Lost::Reset => request.peer.send.reset(ErrorCode::H3_REQUEST_CANCELLED),
            Lost::Aborted => {
                let abort = request.record.abort_handle();
                abort.abort(StreamSide::Receive, REASON);
            }
            Lost::Stopped => stream.as_mut().stop_sending(ErrorCode::H3_NO_ERROR),
        }
        if lost != Lost::Stopped {
            let error = loop {
                match run(driver, stream.as_mut().read_chunk(most())) {
                    Ok(read) => assert!(read.is_some(), "{lost:?}"),
                    Err(error) => break error,
                }
            };
            let told = match lost {
                Lost::TooShort => matches!(error, ReadRequestStreamError::Malformed { .. }),
                Lost::Reset => matches!(error, ReadRequestStreamError::Stream { .. }),
                _ => error.error_code() == Some(REASON.code()),
            };
            assert!(told, "{lost:?} {error:?}");
        }
        for _ in 0..2 {
            let end = run(driver, stream.as_mut().at_end());
            assert!(
                matches!(end, Err(ReadRequestStreamError::Failed)),
                "{lost:?} after {taken}: {end:?}"
            );
            let read = run(driver, stream.as_mut().read_chunk(most()));
            assert!(
                matches!(read, Err(ReadRequestStreamError::Failed)),
                "{lost:?} after {taken}"
            );
        }
    }
}

/// The question itself finds the abort, and tells its reason once.
#[test]
fn the_end_of_the_bytes_of_an_aborted_message_is_the_abort() {
    let bytes = [request_with(&[]), data_frame(b"ab")].concat();
    let mut request = request(Server, &bytes, None);
    let driver = &mut request.driver;
    run(driver, next(&mut request.reader)).unwrap();
    let mut stream = pin!(request.reader.into_data_stream().unwrap());
    run(driver, stream.as_mut().read_chunk(most())).unwrap();
    let abort = request.record.abort_handle();
    abort.abort(StreamSide::Receive, REASON);
    let error = run(driver, stream.as_mut().at_end()).unwrap_err();
    assert_eq!(error.error_code(), Some(REASON.code()), "{error:?}");
    let error = run(driver, stream.as_mut().at_end()).unwrap_err();
    assert!(matches!(error, ReadRequestStreamError::Failed), "{error:?}");
}

#[test]
fn the_bytes_of_a_whole_message_have_an_end() {
    let mut rig = Rig::new();
    let (mut stream, peer) = stream(&mut rig, &[data_frame(b"ab"), data_frame(b"cd")].concat());
    peer.end();
    assert!(!rig.run(stream.as_mut().at_end()).unwrap());
    assert_eq!(rig.run(bytes_of(&mut stream)).unwrap(), b"abcd");
    assert!(rig.run(stream.as_mut().at_end()).unwrap());

    assert!(rig.run(stream.as_mut().at_end()).unwrap());
}

#[test]
fn a_borrowed_body_resumes_without_losing_unread_bytes() {
    let mut rig = Rig::new();
    let bytes = [request_with(&[]), data_frame(b"abcd"), trailers(&[])].concat();
    let (mut rx, peer) = rig.http_reader_on(Server, &bytes);
    peer.end();
    rig.run(next(&mut rx)).unwrap();
    {
        let mut body = pin!(rx.data_stream().unwrap());
        let chunk = rig
            .run(body.as_mut().read_chunk(NonZeroUsize::MIN))
            .unwrap()
            .unwrap();
        assert_eq!(chunk.chunk.as_ref(), b"a");
    }
    for _ in 0..2 {
        assert!(matches!(
            rig.run(rx.next_frame::<Headers>()),
            Err(ReadRequestStreamError::UnreadDataPayload)
        ));
    }
    {
        let mut body = pin!(rx.data_stream().unwrap());
        let chunk = rig.run(body.as_mut().read_chunk(most())).unwrap().unwrap();
        assert_eq!(chunk.chunk.as_ref(), b"bcd");
        assert!(rig.run(body.as_mut().at_end()).unwrap());
    }
    assert!(matches!(rig.run(next(&mut rx)), Ok(Seen::Headers(_))));
    assert_eq!(rig.run(next(&mut rx)).unwrap(), Seen::End);
}

#[test]
fn a_cancelled_skip_only_loses_content_after_progress() {
    for partial in [false, true] {
        let mut rig = Rig::new();
        let bytes = [request_with(&[]), vec![0, 3]].concat();
        let (mut rx, peer) = rig.http_reader_on(Server, &bytes);
        rig.run(next(&mut rx)).unwrap();
        assert!(matches!(
            rig.run(rx.next_frame::<Headers>()),
            Ok(Some(RequestStreamFrame::Data(_)))
        ));
        if partial {
            peer.write(b"a")
        }
        {
            let mut advance = Box::pin(rx.next_frame::<Headers>());
            assert!(rig.waits(&mut advance));
        }
        if partial {
            assert!(matches!(
                rx.data_stream(),
                Err(ReadRequestStreamError::Interrupted)
            ));
            peer.write(b"bc");
            peer.write(&data_frame(b"more"));
            assert!(matches!(
                rig.run(rx.next_frame::<Headers>()),
                Ok(Some(RequestStreamFrame::Data(_)))
            ));
            assert!(matches!(
                rx.data_stream(),
                Err(ReadRequestStreamError::Interrupted)
            ));
        } else {
            peer.write(b"abc");
            peer.end();
            let mut body = pin!(rx.data_stream().unwrap());
            assert_eq!(
                rig.run(body.as_mut().read_chunk(most()))
                    .unwrap()
                    .unwrap()
                    .chunk
                    .as_ref(),
                b"abc"
            );
        }
    }
}

#[test]
fn response_trailer_rules_agree_for_writes_frames_and_body_reads() {
    use crate::{
        WriteRequestStreamError as WriteError, error::MalformedMessageError,
        request_stream::tests::written,
    };
    for (method, status, forbidden) in [
        (Method::GET, 204, true),
        (Method::GET, 304, true),
        (Method::HEAD, 200, false),
        (Method::GET, 205, false),
        (Method::HEAD, 304, true),
    ] {
        let record = RequestRecord::new();
        record.set(&method);
        let mut rig = Rig::new();
        let (mut tx, peer) = rig.http_send(Server, &record);
        rig.run(HeadersFrame(written::response(status, &[])).encode_into(&mut tx))
            .unwrap();
        rig.run(Data(*b"").encode_into(&mut tx)).unwrap();
        peer.take();
        let result = rig.run(HeadersFrame(written::trailers(&[])).encode_into(&mut tx));
        if forbidden {
            assert!(matches!(result, Err(WriteError::TrailersForbidden)));
            assert!(peer.take().is_empty());
        } else {
            result.unwrap()
        }
        tx.finish().unwrap();

        for body in [false, true] {
            let mut rig = Rig::new();
            let bytes = [
                response(&alloc::format!("{status}"), &[]),
                data_frame(b""),
                trailers(&[]),
            ]
            .concat();
            let (mut rx, peer) = rig.http_receive(Client, &bytes, &record);
            rig.run(next(&mut rx)).unwrap();
            let result = if body {
                let mut data = pin!(rx.data_stream().unwrap());
                rig.run(data.as_mut().at_end())
            } else {
                assert_eq!(rig.run(next(&mut rx)).unwrap(), Seen::Data(vec![]));
                rig.run(next(&mut rx))
                    .map(|frame| matches!(frame, Seen::Headers(_)))
            };
            if forbidden {
                assert!(matches!(
                    result,
                    Err(ReadRequestStreamError::Malformed {
                        source: MalformedMessageError::TrailersForbidden
                    })
                ));
                assert_eq!(peer.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
            } else {
                assert!(result.unwrap());
                assert_eq!(peer.stopped(), None);
            }
            rig.settle();
            assert_eq!(rig.closed_with(), None);
        }
    }
}

#[test]
fn an_informational_response_does_not_start_the_body() {
    let mut rig = Rig::new();
    let (mut rx, _peer) = rig.http_reader_on(
        Client,
        &[response("103", &[]), response("200", &[])].concat(),
    );
    rig.run(next(&mut rx)).unwrap();
    assert!(matches!(
        rx.data_stream(),
        Err(ReadRequestStreamError::HeadPending)
    ));
    rig.run(next(&mut rx)).unwrap();
    assert!(rx.into_data_stream().is_ok());
}

#[test]
fn stopping_an_owned_body_reports_a_pending_abort_once() {
    let bytes = [request_with(&[]), data_frame(b"body")].concat();
    let mut request = request(Server, &bytes, None);
    let driver = &mut request.driver;
    run(driver, next(&mut request.reader)).unwrap();
    let mut body = pin!(request.reader.into_data_stream().unwrap());
    request
        .record
        .abort_handle()
        .abort(StreamSide::Receive, REASON);
    body.as_mut().stop_sending(ErrorCode::H3_NO_ERROR);
    assert_eq!(request.peer.send.stopped(), Some(REASON.code()));
    let error = run(driver, body.as_mut().at_end()).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::RequestAborted { source } if source.reason == REASON)
    );
    assert!(matches!(
        run(driver, body.as_mut().at_end()),
        Err(ReadRequestStreamError::Failed)
    ));
}
