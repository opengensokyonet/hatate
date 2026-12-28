//! The data stream of a reader: the DATA frames read as one stream, and the
//! frames that `next_frame` gives around it.
use core::pin::pin;

use super::*;
use nitori_io::{AtEndHostExt as _, ReadChunkHostExt as _};

type StreamReader = DataStreamReader<Receive<Server>>;

/// Reads the data stream of `reader` to its end.
async fn read_stream(reader: Pin<&mut StreamReader>) -> Result<Vec<u8>, ReadError> {
    let mut stream = reader;
    let mut data = Vec::new();
    while let Some(segment) = stream.as_mut().read_chunk(most()).await? {
        let mut chunk = segment.chunk;
        data.extend(chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(data)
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
fn data_stream_requires_a_complete_head_and_returns_ownership() {
    let mut rig = Rig::new();
    let (mut rx, peer) = rig.http_reader_on(Server, &get());
    assert!(matches!(
        rx.data_stream(),
        Err(ReadRequestStreamError::HeadPending)
    ));
    let Err(IntoDataStreamError {
        mut reader,
        source: ReadRequestStreamError::HeadPending,
    }) = rx.into_data_stream()
    else {
        panic!()
    };
    peer.end();
    expect_request(rig.run(super::next(&mut reader)).unwrap());
    assert!(reader.data_stream().is_ok());
}
/// A read of the head that was dropped inside the head of its frame, or inside
/// its section, loses the message.
#[test]
fn the_data_stream_is_interrupted_with_the_read_of_the_head() {
    let head = get();
    let rest = data_frame(b"ab");
    for cut in 0..head.len() {
        // Of a stream that was not read, and of one whose first frame head the
        // connection read.
        for first_frame_read in [false, true] {
            if first_frame_read && cut < 2 {
                // That head has two octets.
                continue;
            }
            let mut rig = Rig::new();
            let (reader, raw) = if first_frame_read {
                rig.http_reader_on(Server, &head[..cut])
            } else {
                rig.http_unread_reader_on(Server, &head[..cut])
            };

            let mut rx = reader;
            {
                let mut read = Box::pin(super::next(&mut rx));
                assert!(rig.waits(&mut read));
            }
            raw.write(&head[cut..]);
            raw.write(&rest);
            raw.end();
            if cut == 0 {
                assert!(matches!(
                    rx.data_stream(),
                    Err(ReadRequestStreamError::HeadPending)
                ));
                expect_request(rig.run(super::next(&mut rx)).unwrap());
            } else {
                assert!(matches!(
                    rx.data_stream(),
                    Err(ReadRequestStreamError::Interrupted)
                ));
                assert!(matches!(
                    rx.into_stream(),
                    Err(IntoStreamError::Interrupted)
                ));
            }
        }
    }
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
    let (reader, raw) = rig.http_reader_on(Server, &bytes);
    raw.end();
    let mut reader = reader;
    expect_request(rig.run(super::next(&mut reader)).unwrap());
    let mut reader = pin!(reader.into_data_stream().unwrap());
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
    let (reader, raw) = rig.http_reader_on(Server, &bytes);
    raw.end();
    let mut reader = reader;
    expect_request(rig.run(super::next(&mut reader)).unwrap());
    let mut reader = pin!(reader.into_data_stream().unwrap());
    let error = rig.run(read_stream(reader.as_mut())).unwrap_err();
    assert_eq!(mismatch(&error), (4, 3));
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert!(matches!(
        rig.run(read_stream(reader.as_mut())),
        Err(ReadRequestStreamError::Failed)
    ));
    // Found by `next_frame` at the trailers.
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.http_reader_on(Server, &bytes);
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
    let (reader, raw) = rig.http_reader_on(Server, &bytes);
    raw.end();
    let mut reader = reader;
    expect_request(rig.run(super::next(&mut reader)).unwrap());
    let mut reader = pin!(reader.into_data_stream().unwrap());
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
    let (reader, raw) = rig.http_reader_on(Server, &bytes);
    raw.end();
    let mut reader = reader;
    let Seen::Headers(_) = rig.run(super::next(&mut reader)).unwrap() else {
        panic!("the head");
    };
    let mut reader = pin!(reader.into_data_stream().unwrap());
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"abcd");

    rig.settle();
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn headers_in_the_tunnel_fail_the_connection_from_the_data_stream() {
    let mut rig = Rig::new();
    let bytes = [connect(), data_frame(b"ab"), trailers(&[("x-t", "v")])].concat();
    let (reader, raw) = rig.http_reader_on(Server, &bytes);
    raw.end();
    let mut reader = reader;
    rig.run(super::next(&mut reader)).unwrap();
    let mut reader = pin!(reader.into_data_stream().unwrap());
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
    let (reader, raw) = rig.http_reader_on(Server, &bytes);
    raw.end();
    let mut reader = reader;
    expect_request(rig.run(super::next(&mut reader)).unwrap());
    let mut reader = pin!(reader.into_data_stream().unwrap());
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
    let (reader, raw) = rig.http_reader_on(Server, &bytes);
    let mut reader = reader;
    expect_request(rig.run(super::next(&mut reader)).unwrap());
    let mut reader = Box::pin(reader.into_data_stream().unwrap());
    let mut stream = reader.as_mut();
    let first = rig
        .run(stream.as_mut().read_chunk(most()))
        .unwrap()
        .unwrap();
    assert_eq!(first.chunk.as_ref(), b"ab");
    let mut read = Box::pin(stream.as_mut().read_chunk(most()));
    assert!(rig.waits(&mut read));
    drop(read);
    (reader, raw)
}

#[test]
fn the_data_stream_reads_on_from_a_payload_that_next_frame_gave() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"abcde"), data_frame(b"xy")].concat();
    let (reader, raw) = rig.http_reader_on(Server, &bytes);
    raw.end();
    let mut reader = reader;
    expect_request(rig.run(super::next(&mut reader)).unwrap());
    let frame = rig.run(reader.next_frame::<Headers>()).unwrap();
    let Some(RequestStreamFrame::Data(mut payload)) = frame else {
        panic!("a DATA frame");
    };
    let part = rig
        .run(payload.read_chunk(NonZeroUsize::new(2).unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(part.chunk.as_ref(), b"ab");
    let mut reader = pin!(reader.into_data_stream().unwrap());
    assert_eq!(rig.run(read_stream(reader.as_mut())).unwrap(), b"cdexy");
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
        rig.run(reader.as_mut().at_end()),
        Err(ReadRequestStreamError::Failed)
    ));
    rig.settle();
    assert_eq!(rig.closed_with(), None);
}

trait AmbiguousIfUnpin<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfUnpin<()> for T {}
impl<T: ?Sized + Unpin> AmbiguousIfUnpin<u8> for T {}

#[test]
fn the_data_stream_reader_is_not_unpin_and_the_reader_is() {
    fn unpin<T: Unpin>() {}
    <StreamReader as AmbiguousIfUnpin<_>>::some_item();
    <DataStreamReader<Receive<Client>> as AmbiguousIfUnpin<_>>::some_item();
    unpin::<Reader<Client>>();
    unpin::<Reader<Server>>();
}
