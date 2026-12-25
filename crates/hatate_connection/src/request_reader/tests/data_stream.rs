//! The data stream of a reader: the DATA frames read as one stream, and the
//! frames that `next_frame` gives around it.
use core::pin::pin;

use super::*;
use crate::{DataStreamReader, error::FrameOrderError, head::MalformedMessageError};

type StreamReader = DataStreamReader<Shared, Server>;

fn most() -> NonZeroUsize {
    NonZeroUsize::new(64).unwrap()
}

/// Reads the data stream of `reader` to its end.
async fn read_stream(reader: Pin<&mut StreamReader>) -> Result<Vec<u8>, ReadError> {
    let mut stream = reader.data_stream();
    let mut data = Vec::new();
    while let Some(segment) = stream.read_chunk_unpin(most()).await? {
        let mut chunk = segment.chunk;
        data.extend(chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(data)
}

/// Reads the next frame that `next_frame` gives, a DATA frame to its end.
async fn next(reader: Pin<&mut StreamReader>) -> Result<Seen, ReadError> {
    match reader.next_frame::<RequestStreamFrame<_>>().await? {
        Some(RequestStreamFrame::Headers(headers)) => Ok(Seen::Headers(headers)),
        Some(RequestStreamFrame::Data(Data(mut payload))) => {
            let mut data = Vec::new();
            while let Some(segment) = payload.read_chunk_unpin(most()).await.unwrap() {
                let mut chunk = segment.chunk;
                data.extend(chunk.copy_to_bytes(chunk.remaining()));
            }
            Ok(Seen::Data(data))
        }
        None => Ok(Seen::End),
    }
}

fn connect() -> Vec<u8> {
    headers_frame(&section(&[
        (":method", "CONNECT"),
        (":authority", "example.com:443"),
    ]))
}

fn mismatch(error: &ReadError) -> (u64, u64) {
    match error {
        ReadRequestStreamError::Malformed {
            source:
                MalformedMessageError::ContentLengthMismatch {
                    announced,
                    received,
                },
        } => (*announced, *received),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_data_stream_reads_the_content_across_frames_and_leaves_the_trailers() {
    let mut rig = Rig::new();
    let bytes = [
        request_with(&[("content-length", "4")]),
        data_frame(b"ab"),
        frame(0x21, b"zz"),
        data_frame(b""),
        frame(0x2a, b"unknown"),
        data_frame(b"cd"),
        trailers(&[("x-t", "v")]),
    ]
    .concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    let (method, _) = expect_request(rig.run(next(reader.as_mut())).unwrap());
    assert_eq!(method, Method::GET);
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"abcd");
    // At its end, the data stream stays there.
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"");
    let Seen::Headers(trailers) = rig.run(next(reader.as_mut())).unwrap() else {
        panic!("the trailers");
    };
    assert_eq!(trailers.fields.len(), 1);
    assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"");
    rig.settle();
    assert_eq!(rig.closed_with(), None);
    assert_eq!(raw.stopped(), None);
}

#[test]
fn before_the_head_the_data_stream_is_at_its_end() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"ab")].concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"");
    expect_request(rig.run(next(reader.as_mut())).unwrap());
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"ab");
    assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
}

#[test]
fn a_data_frame_over_the_content_length_stops_the_stream() {
    let mut rig = Rig::new();
    let bytes = [
        request_with(&[("content-length", "3")]),
        data_frame(b"ab"),
        data_frame(b"cd"),
    ]
    .concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    expect_request(rig.run(next(reader.as_mut())).unwrap());
    let error = rig.run(read_stream(reader.as_mut())).unwrap_err();
    assert_eq!(mismatch(&error), (3, 4));
    assert_eq!(error.error_code(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert!(matches!(
        rig.run(read_stream(reader.as_mut())),
        Err(ReadRequestStreamError::Failed)
    ));
    rig.settle();
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn trailers_before_the_content_length_is_reached_make_the_message_malformed() {
    let bytes = [
        request_with(&[("content-length", "4")]),
        data_frame(b"abc"),
        trailers(&[("x-t", "v")]),
    ]
    .concat();
    // Found by the data stream at the head of the trailers.
    let mut rig = Rig::new();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    expect_request(rig.run(next(reader.as_mut())).unwrap());
    let error = rig.run(read_stream(reader.as_mut())).unwrap_err();
    assert_eq!(mismatch(&error), (4, 3));
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert!(matches!(
        rig.run(next(reader.as_mut())),
        Err(ReadRequestStreamError::Failed)
    ));
    // Found by `next_frame` at the trailers.
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    expect_request(rig.run(read_frame(&mut reader)).unwrap());
    assert_eq!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Data(b"abc".to_vec())
    );
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert_eq!(mismatch(&error), (4, 3));
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
}

#[test]
fn the_stream_ending_before_the_content_length_is_reached_fails_the_data_stream() {
    let mut rig = Rig::new();
    let bytes = [request_with(&[("content-length", "4")]), data_frame(b"abc")].concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    expect_request(rig.run(next(reader.as_mut())).unwrap());
    let error = rig.run(read_stream(reader.as_mut())).unwrap_err();
    assert_eq!(mismatch(&error), (4, 3));
}

#[test]
fn the_tunnel_of_a_connect_is_read_as_the_data_stream() {
    let mut rig = Rig::new();
    let bytes = [
        connect(),
        data_frame(b"ab"),
        frame(0x2a, b"x"),
        data_frame(b"cd"),
    ]
    .concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    let Seen::Headers(_) = rig.run(next(reader.as_mut())).unwrap() else {
        panic!("the head");
    };
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"abcd");
    assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
    rig.settle();
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn headers_in_the_tunnel_fail_the_connection_from_the_data_stream() {
    let mut rig = Rig::new();
    let bytes = [connect(), data_frame(b"ab"), trailers(&[("x-t", "v")])].concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    rig.run(next(reader.as_mut())).unwrap();
    match rig.run(read_stream(reader.as_mut())) {
        Err(ReadRequestStreamError::UnexpectedFrame { source }) => {
            assert_eq!(source, FrameOrderError::FrameInTunnel);
        }
        other => panic!("{other:?}"),
    }
    rig.settle();
    assert_eq!(rig.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
}

#[test]
fn a_data_frame_cut_short_fails_the_connection_from_the_data_stream() {
    let mut rig = Rig::new();
    let bytes = [get(), vec![0x00, 0x05, b'a', b'b']].concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    expect_request(rig.run(next(reader.as_mut())).unwrap());
    let error = rig.run(read_stream(reader.as_mut())).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Truncated),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
    rig.settle();
    assert_eq!(rig.closed_with(), Some(ErrorCode::H3_FRAME_ERROR));
}

/// A reader at the head of a request, whose data stream has read `ab` and
/// waits in the middle of the head of the next frame, the first byte of
/// `next` (the type), with the view of the stream dropped.
fn waiting_in_a_head(rig: &mut Rig, next: u8) -> (Pin<Box<StreamReader>>, MemorySendStream) {
    waiting_in_a_head_after(rig, get(), next)
}

/// [`waiting_in_a_head`], after the request `head`.
fn waiting_in_a_head_after(
    rig: &mut Rig,
    head: Vec<u8>,
    next: u8,
) -> (Pin<Box<StreamReader>>, MemorySendStream) {
    let bytes = [head, data_frame(b"ab"), vec![next]].concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    let mut reader = Box::pin(reader.into_data_stream_reader());
    expect_request(rig.run(next_boxed(&mut reader)).unwrap());
    let mut stream = reader.as_mut().data_stream();
    let first = rig.run(stream.read_chunk_unpin(most())).unwrap().unwrap();
    assert_eq!(first.chunk.as_ref(), b"ab");
    let mut read = Box::pin(stream.read_chunk_unpin(most()));
    assert!(rig.waits(&mut read));
    drop(read);
    (reader, raw)
}

async fn next_boxed(reader: &mut Pin<Box<StreamReader>>) -> Result<Seen, ReadError> {
    next(reader.as_mut()).await
}

#[test]
fn a_read_of_the_next_head_goes_on_when_the_data_stream_is_lent_again() {
    let mut rig = Rig::new();
    let (mut reader, raw) = waiting_in_a_head(&mut rig, 0x00);
    raw.write(&[0x02, b'c', b'd']);
    raw.write(&data_frame(b"e"));
    raw.end();
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"cde");
    assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
}

#[test]
fn next_frame_completes_a_read_of_the_data_stream_and_gives_the_frame_it_read() {
    // The read of the data stream was in the middle of the head of a DATA
    // frame: the frame was not given, and is, with all of its payload.
    let mut rig = Rig::new();
    let (mut reader, raw) = waiting_in_a_head(&mut rig, 0x00);
    raw.write(&[0x02, b'c', b'd']);
    raw.write(&data_frame(b"e"));
    raw.end();
    assert_eq!(
        rig.run(next(reader.as_mut())).unwrap(),
        Seen::Data(b"cd".to_vec())
    );
    assert_eq!(
        rig.run(next(reader.as_mut())).unwrap(),
        Seen::Data(b"e".to_vec())
    );
    assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
    // It read the head of the trailers: they are given.
    let mut rig = Rig::new();
    let (mut reader, raw) = waiting_in_a_head(&mut rig, 0x01);
    let trailers = trailers(&[("x-t", "v")]);
    raw.write(&trailers[1..]);
    raw.end();
    let Seen::Headers(trailers) = rig.run(next(reader.as_mut())).unwrap() else {
        panic!("the trailers");
    };
    assert_eq!(trailers.fields.len(), 1);
    assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
}

#[test]
fn a_data_frame_that_next_frame_takes_over_counts_once_against_the_content_length() {
    let mut rig = Rig::new();
    let head = request_with(&[("content-length", "5")]);
    let (mut reader, raw) = waiting_in_a_head_after(&mut rig, head, 0x00);
    raw.write(&[0x02, b'c', b'd']);
    raw.write(&data_frame(b"e"));
    raw.end();
    assert_eq!(
        rig.run(next(reader.as_mut())).unwrap(),
        Seen::Data(b"cd".to_vec())
    );
    assert_eq!(
        rig.run(next(reader.as_mut())).unwrap(),
        Seen::Data(b"e".to_vec())
    );
    assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
    assert_eq!(raw.stopped(), None);
}

#[test]
fn next_frame_gives_the_failure_of_the_read_it_takes_over() {
    let mut rig = Rig::new();
    let (mut reader, raw) = waiting_in_a_head(&mut rig, 0x00);
    // The stream ends in the middle of the head.
    raw.end();
    let error = rig.run(next(reader.as_mut())).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Truncated),
        "{error:?}"
    );
    assert!(matches!(
        rig.run(next(reader.as_mut())),
        Err(ReadRequestStreamError::Failed)
    ));
    rig.settle();
    assert_eq!(rig.closed_with(), Some(ErrorCode::H3_FRAME_ERROR));
}

/// The first bytes of a frame whose type the reader skips, with one byte of its
/// payload to come.
const SKIPPED: [[u8; 3]; 2] = [[0x21, 2, b'z'], [0x17, 2, b'z']];

#[test]
fn the_data_stream_goes_on_after_next_frame_was_dropped_in_a_skipped_frame() {
    for skipped in SKIPPED {
        let mut rig = Rig::new();
        let (mut reader, raw) = rig.reader_on(Server, &get());
        expect_request(rig.run(read_frame(&mut reader)).unwrap());
        raw.write(&skipped);
        {
            let mut read = Box::pin(read_frame(&mut reader));
            assert!(rig.waits(&mut read));
        }
        let mut reader = pin!(reader.into_data_stream_reader());
        {
            let mut read = Box::pin(read_stream(reader.as_mut()));
            assert!(rig.waits(&mut read), "the frame has not ended");
        }
        raw.write(b"z");
        raw.write(&data_frame(b"body"));
        // The same once more, with the read of the reader of the data stream.
        raw.write(&skipped);
        let mut stream = reader.as_mut().data_stream();
        let body = rig.run(stream.read_chunk_unpin(most())).unwrap().unwrap();
        assert_eq!(body.chunk.as_ref(), b"body");
        {
            let mut read = Box::pin(next(reader.as_mut()));
            assert!(rig.waits(&mut read));
        }
        raw.write(b"z");
        raw.write(&data_frame(b"more"));
        raw.end();
        assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"more");
        assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
    }
}

#[test]
fn a_read_of_the_data_stream_dropped_in_a_skipped_frame_goes_on() {
    for skipped in SKIPPED {
        let mut rig = Rig::new();
        let (reader, raw) = rig.reader_on(Server, &[get(), skipped.to_vec()].concat());
        let mut reader = Box::pin(reader.into_data_stream_reader());
        expect_request(rig.run(next_boxed(&mut reader)).unwrap());
        {
            let mut read = Box::pin(read_stream(reader.as_mut()));
            assert!(rig.waits(&mut read));
        }
        raw.write(b"z");
        raw.write(&data_frame(b"body"));
        raw.end();
        assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"body");
    }
}

#[test]
fn the_receiving_end_is_not_taken_in_the_middle_of_a_head() {
    let mut rig = Rig::new();
    let (mut reader, raw) = waiting_in_a_head(&mut rig, 0x00);
    assert!(reader.as_mut().take_stream().is_none());
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_NO_ERROR));
    assert!(matches!(
        rig.run(read_stream(reader.as_mut())),
        Err(ReadRequestStreamError::Failed)
    ));
}

#[test]
fn next_frame_skips_what_the_data_stream_left_of_a_data_frame() {
    let mut rig = Rig::new();
    let bytes = [
        get(),
        data_frame(b"abcde"),
        data_frame(b"xy"),
        trailers(&[("x-t", "v")]),
    ]
    .concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    expect_request(rig.run(next(reader.as_mut())).unwrap());
    {
        let mut stream = reader.as_mut().data_stream();
        let part = rig
            .run(stream.read_chunk_unpin(NonZeroUsize::new(2).unwrap()))
            .unwrap()
            .unwrap();
        assert_eq!(part.chunk.as_ref(), b"ab");
    }
    assert_eq!(
        rig.run(next(reader.as_mut())).unwrap(),
        Seen::Data(b"xy".to_vec())
    );
    let Seen::Headers(_) = rig.run(next(reader.as_mut())).unwrap() else {
        panic!("the trailers");
    };
    assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
}

#[test]
fn the_data_stream_reads_on_from_a_payload_that_next_frame_gave() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"abcde"), data_frame(b"xy")].concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    raw.end();
    let mut reader = pin!(reader.into_data_stream_reader());
    expect_request(rig.run(next(reader.as_mut())).unwrap());
    let frame = rig
        .run(reader.as_mut().next_frame::<RequestStreamFrame<_>>())
        .unwrap();
    let Some(RequestStreamFrame::Data(Data(mut payload))) = frame else {
        panic!("a DATA frame");
    };
    let part = rig
        .run(payload.read_chunk_unpin(NonZeroUsize::new(2).unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(part.chunk.as_ref(), b"ab");
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"cdexy");
    assert_eq!(rig.run(next(reader.as_mut())).unwrap(), Seen::End);
}

#[test]
fn stop_sending_drops_a_read_in_progress_and_stops_the_peer() {
    let mut rig = Rig::new();
    let (mut reader, raw) = waiting_in_a_head(&mut rig, 0x00);
    reader
        .as_mut()
        .stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    assert!(matches!(
        rig.run(read_stream(reader.as_mut())),
        Err(ReadRequestStreamError::Failed)
    ));
    assert!(matches!(
        rig.run(next(reader.as_mut())),
        Err(ReadRequestStreamError::Failed)
    ));
    rig.settle();
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn the_receiving_end_is_taken_at_the_frame_the_reader_is_at() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"ab"), data_frame(b"cd")].concat();
    let (reader, raw) = rig.reader_on(Server, &bytes);
    let mut reader = pin!(reader.into_data_stream_reader());
    let id = reader.id();
    expect_request(rig.run(next(reader.as_mut())).unwrap());
    {
        let mut stream = reader.as_mut().data_stream();
        let part = rig.run(stream.read_chunk_unpin(most())).unwrap().unwrap();
        assert_eq!(part.chunk.as_ref(), b"ab");
    }
    let Some(ReleasedReceiveStream::Frames(mut frames)) = reader.as_mut().take_stream() else {
        panic!("the frames");
    };
    assert_eq!(frames.payload_remaining(), 0);
    let next_frame = rig
        .run(frames.next_frame::<OnReceiver, _>())
        .unwrap()
        .expect("a frame");
    assert_eq!(next_frame.length().get().get(), 2);
    assert_eq!(raw.stopped(), None);
    assert!(matches!(
        rig.run(read_stream(reader.as_mut())),
        Err(ReadRequestStreamError::Failed)
    ));
    assert_eq!(reader.id(), id);
    assert!(reader.as_mut().take_stream().is_none());
}

/// Ambiguous, and so not compiling, for a type that is `Unpin`.
trait AmbiguousIfUnpin<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfUnpin<()> for T {}
impl<T: ?Sized + Unpin> AmbiguousIfUnpin<u8> for T {}

#[test]
fn the_data_stream_reader_is_not_unpin_and_the_reader_is() {
    fn unpin<T: Unpin>() {}
    <StreamReader as AmbiguousIfUnpin<_>>::some_item();
    <DataStreamReader<Shared, Client> as AmbiguousIfUnpin<_>>::some_item();
    unpin::<Reader<Client>>();
    unpin::<Reader<Server>>();
}
