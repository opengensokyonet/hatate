//! The DATA frames read as one stream, and frame by frame around it.
use alloc::{boxed::Box, vec};
use core::pin::{Pin, pin};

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

type Stream = Pin<Box<DataStreamReader<ComposedReceive<Server>>>>;

/// Reads the bytes of `stream` to their end.
async fn bytes_of(stream: &mut Stream) -> Result<Vec<u8>, ReadError> {
    let mut data = Vec::new();
    while let Some(segment) = stream.as_mut().read_chunk(most()).await? {
        let mut chunk = segment.chunk;
        data.extend(chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(data)
}

async fn frame_of(stream: &mut Stream) -> Result<Seen, ReadError> {
    next(stream.as_mut().frames().await?).await
}

/// A stream past the head of a message with the content length 4.
fn stream(rig: &mut Rig, rest: &[u8]) -> (Stream, MemorySendStream) {
    let bytes = [&*request_with(&[("content-length", "4")]), rest].concat();
    let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let reader = RequestStreamReader::new(composed_receive(http));
    let mut stream = Box::pin(DataStreamReader::new(reader));
    assert!(matches!(
        rig.run(frame_of(&mut stream)).unwrap(),
        Seen::Headers(_)
    ));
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
    let (mut stream, peer) = stream(&mut rig, &rest);
    peer.end();
    assert_eq!(rig.run(bytes_of(&mut stream)).unwrap(), b"abcd");
    assert_eq!(rig.run(bytes_of(&mut stream)).unwrap(), b"");
    let Seen::Headers(trailers) = rig.run(frame_of(&mut stream)).unwrap() else {
        panic!("the trailers");
    };
    assert_eq!(trailers.pseudo, PseudoHeaders::Trailers);
    assert_eq!(rig.run(frame_of(&mut stream)).unwrap(), Seen::End);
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
        let mut stream = Box::pin(DataStreamReader::new(RequestStreamReader::new(http)));
        rig.run(async { next(stream.as_mut().frames().await?).await })
            .unwrap();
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

#[test]
fn a_read_of_frames_finishes_the_head_and_gives_the_frame_once() {
    let mut rig = Rig::new();
    let (mut stream, peer) = inside_a_head(&mut rig, 0x00);
    {
        // A read of frames that waits for the head and is dropped loses
        // nothing either.
        let mut read = Box::pin(frame_of(&mut stream));
        assert!(rig.waits(&mut read));
    }
    peer.write(b"\x02cd");
    peer.end();
    // Given once, it counts once against the content length.
    assert_eq!(
        rig.run(frame_of(&mut stream)).unwrap(),
        Seen::Data(b"cd".to_vec())
    );
    assert_eq!(rig.run(frame_of(&mut stream)).unwrap(), Seen::End);

    let (mut stream, peer) = inside_a_head(&mut rig, 0x00);
    peer.write(b"\x02cd");
    peer.end();
    // Found for a read of frames that takes no frame, it is not lost: a read
    // of bytes goes on with it, and it counts once.
    rig.run(async { stream.as_mut().frames().await.map(drop) })
        .unwrap();
    assert_eq!(rig.run(bytes_of(&mut stream)).unwrap(), b"cd");
    assert_eq!(rig.run(frame_of(&mut stream)).unwrap(), Seen::End);
}

#[test]
fn bytes_go_on_after_an_empty_frame_that_no_read_of_frames_took() {
    let mut rig = Rig::new();
    let (mut stream, peer) = inside_a_head(&mut rig, 0x00);
    peer.write(b"\x00");
    peer.write(&data_frame(b"cd"));
    peer.write(&trailers(&[("x-t", "v")]));
    peer.end();
    rig.run(async { stream.as_mut().frames().await.map(drop) })
        .unwrap();
    assert_eq!(rig.run(bytes_of(&mut stream)).unwrap(), b"cd");
    // Trailers found for a read of frames are left to one.
    rig.run(async { stream.as_mut().frames().await.map(drop) })
        .unwrap();
    assert_eq!(rig.run(bytes_of(&mut stream)).unwrap(), b"");
    assert!(matches!(
        rig.run(frame_of(&mut stream)).unwrap(),
        Seen::Headers(_)
    ));
    assert_eq!(rig.run(frame_of(&mut stream)).unwrap(), Seen::End);
}

#[test]
fn what_the_bytes_left_of_a_frame_is_skipped_by_a_read_of_frames() {
    let mut rig = Rig::new();
    let (mut stream, peer) = stream(&mut rig, &[data_frame(b"abc"), data_frame(b"d")].concat());
    peer.end();
    let one = NonZeroUsize::new(1).unwrap();
    let read = rig.run(stream.as_mut().read_chunk(one));
    assert_eq!(read.unwrap().unwrap().chunk.chunk(), b"a");
    assert_eq!(
        rig.run(frame_of(&mut stream)).unwrap(),
        Seen::Data(b"d".to_vec())
    );
}

/// How the content of a message with the content length 4 is lost after its
/// one DATA frame of two octets.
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
        let mut stream = pin!(DataStreamReader::new(request.reader));
        run(driver, async {
            next(stream.as_mut().frames().await?).await
        })
        .unwrap();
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
    let mut stream = pin!(DataStreamReader::new(request.reader));
    run(driver, async {
        next(stream.as_mut().frames().await?).await
    })
    .unwrap();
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
    assert_eq!(rig.run(frame_of(&mut stream)).unwrap(), Seen::End);
    assert!(rig.run(stream.as_mut().at_end()).unwrap());
}
