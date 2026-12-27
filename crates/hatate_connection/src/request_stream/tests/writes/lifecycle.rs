//! How a writer ends: finished, reset, dropped, given up, or interrupted;
//! and what it tells the reader of its stream.
use core::future::pending;

use nitori_call::ReceiverAccess;
use nitori_codec::EncodeOn;
use nitori_io::{
    Combine, Write,
    calls::{WriteAllError, WriteAllHostExt as _},
};

use super::*;
use crate::{
    error::StreamWriteError,
    quic::{FinishSending as _, QuicLayer as _, StopSending as _},
};

/// A payload that tells a length of 10 and writes `first` and then waits for
/// ever.
struct Stalls;

impl<'x, S> EncodeOn<&'x mut S> for Stalls
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = WriteAllError<<S::Family as Write<()>>::Error>;
    type EncodingOn = impl Future<Output = Result<(), Self::Error>>;
    fn encode_on(self, sink: &'x mut S) -> Self::EncodingOn {
        async move {
            sink.write_all(&b"abc"[..], ()).await?;
            pending::<()>().await;
            Ok(())
        }
    }
}

/// A payload that tells a length of 10 and writes 3 bytes, or fails after 2.
struct Cut {
    fail: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Failure;

impl<'x, S> EncodeOn<&'x mut S> for Cut
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = Result<WriteAllError<<S::Family as Write<()>>::Error>, Failure>;
    type EncodingOn = impl Future<Output = Result<(), Self::Error>>;
    fn encode_on(self, sink: &'x mut S) -> Self::EncodingOn {
        async move {
            if self.fail {
                sink.write_all(&b"ab"[..], ()).await.map_err(Ok)?;
                return Err(Err(Failure));
            }
            sink.write_all(&b"abc"[..], ()).await.map_err(Ok)?;
            Ok(())
        }
    }
}

/// A payload that cannot tell its length.
struct Unknown;

impl<'x, S> EncodeOn<&'x mut S> for Unknown
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = !;
    type EncodingOn = impl Future<Output = Result<(), !>>;
    fn encode_on(self, _: &'x mut S) -> Self::EncodingOn {
        async move { unreachable!("a frame is not made of it") }
    }
}

#[test]
fn a_message_that_is_not_complete_is_not_finished() {
    let mut rig = Rig::new();
    // A client that wrote no request head.
    let open = rig.http_writer(Client);
    let peer = open.peer_receive;
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Incomplete),
        "{error:?}"
    );
    assert!(!peer.finished());
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    // A server that wrote only informational responses.
    let mut open = rig.http_writer(Server);
    rig.run(HeadersFrame(&response(103, &[])).encode_into(&mut open.writer))
        .unwrap();
    let peer = open.peer_receive;
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Incomplete),
        "{error:?}"
    );
    assert!(!peer.finished());
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    // With the final response, it is.
    let mut open = rig.http_writer(Server);
    rig.run(HeadersFrame(&response(404, &[])).encode_into(&mut open.writer))
        .unwrap();
    open.writer.finish().unwrap();
    assert!(open.peer_receive.finished());
}

#[test]
fn a_finish_that_fails_resets_the_stream_of_an_end_that_stays() {
    // A client that wrote nothing, a server that wrote an informational
    // response only, and a write that was dropped inside its frame.
    let mut rig = Rig::new();
    let (mut http, peer) = rig.http_send(Client, &RequestRecord::new());
    let error = RequestStreamWriter::new(&mut http).finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Incomplete),
        "{error:?}"
    );
    assert_eq!(
        peer.peer.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );

    let (mut http, peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = RequestStreamWriter::new(&mut http);
    rig.run(HeadersFrame(&response(103, &[])).encode_into(&mut writer))
        .unwrap();
    let error = writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Incomplete),
        "{error:?}"
    );
    assert_eq!(
        peer.peer.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    let error = rig
        .run(
            HeadersFrame(&response(200, &[])).encode_into(&mut RequestStreamWriter::new(&mut http)),
        )
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );

    let (mut http, peer) = rig.http_send(Client, &RequestRecord::new());
    let mut writer = RequestStreamWriter::new(&mut http);
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut writer))
        .unwrap();
    {
        let mut write =
            Box::pin(Data(Told::new(Stalls, Ok::<_, !>(10_usize))).encode_into(&mut writer));
        assert!(rig.waits(&mut write), "the payload waits for ever");
    }
    let error = writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Interrupted),
        "{error:?}"
    );
    assert_eq!(
        peer.peer.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
}

#[test]
fn a_writer_dropped_before_it_finished_resets_the_stream() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    assert_eq!(open.peer_receive.reset_code(), None);
    drop(open.writer);
    assert_eq!(
        open.peer_receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    assert!(!open.peer_receive.finished());
}

#[test]
fn the_sending_end_is_given_up_as_it_is_and_the_connection_checks_no_more() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    let id = open.writer.id();
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    let before = open.written();
    assert!(!before.is_empty());
    let Opened {
        writer,
        peer_receive,
        ..
    } = open;
    let mut raw = writer.into_send_stream().expect("the stream is there");
    assert_eq!(raw.stream_id(), id);
    // What is written to it from now on reaches the stream unchecked: a
    // response head on the stream of a request, which the writer refuses.
    let head = [0x01, 0x03, 0x00, 0x00, 0xd9];
    rig.run(async { raw.write_all_unpin(&head[..], ()).await.unwrap() });
    assert_eq!(peer_receive.read_available(), head);
    assert_eq!(peer_receive.reset_code(), None);
    raw.finish().unwrap();
    assert!(peer_receive.finished());
    assert_eq!(peer_receive.reset_code(), None);
}

#[test]
fn a_write_dropped_in_the_middle_abandons_the_writer() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    {
        let mut write =
            Box::pin(Data(Told::new(Stalls, Ok::<_, !>(10_usize))).encode_into(&mut open.writer));
        assert!(rig.waits(&mut write), "the payload waits for ever");
    }
    // The frame head and a part of the payload were written.
    assert_eq!(open.written(), [0x00, 10, b'a', b'b', b'c']);
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
    let error = rig
        .run(HeadersFrame(&trailers(&[])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    let peer = open.peer_receive;
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Interrupted),
        "{error:?}"
    );
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn a_payload_that_ends_short_or_fails_leaves_the_frame_cut_and_the_writer_abandoned() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    let error = rig
        .run(
            Data(Told::new(Cut { fail: false }, Ok::<_, !>(10_usize)))
                .encode_into(&mut open.writer),
        )
        .unwrap_err();
    let WriteRequestStreamError::PayloadLength { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!(
        (source.length().get(), source.missing().get().get()),
        (10, 7)
    );
    assert_eq!(open.written(), [0x00, 10, b'a', b'b', b'c']);
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );

    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    let error = rig
        .run(
            Data(Told::new(Cut { fail: true }, Ok::<_, !>(10_usize))).encode_into(&mut open.writer),
        )
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Payload {
                source: Err(Failure)
            }
        ),
        "{error:?}"
    );
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
}

#[test]
fn a_payload_that_cannot_tell_its_length_writes_nothing() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    let error = rig
        .run(Data(Told::new(Unknown, Err::<usize, _>(Failure))).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::PayloadLengthUnknown { source: Failure }
        ),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    rig.run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap();
}

#[test]
fn a_stream_the_peer_stopped_fails_the_write_and_the_finish() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Server);
    rig.run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap();
    open.peer_receive
        .stop_sending(ErrorCode::H3_REQUEST_REJECTED);
    // The code of the peer's STOP_SENDING is in the source.
    let stopped = MemoryWriteError::Stopped {
        code: ErrorCode::H3_REQUEST_REJECTED,
    };
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                if source == stopped
        ),
        "{error:?}"
    );
    let error = rig
        .run(HeadersFrame(&trailers(&[])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                if source == stopped
        ),
        "{error:?}"
    );
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(
            error,
            FinishRequestStreamError::Stream { source: StreamWriteError { source } }
                if source == stopped
        ),
        "{error:?}"
    );
}

#[test]
fn a_head_written_to_a_stream_the_peer_stopped_fails_with_the_code_of_the_peer() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Server);
    open.peer_receive.stop_sending(ErrorCode::H3_NO_ERROR);
    let error = rig
        .run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Stream {
                source: StreamWriteError {
                    source: MemoryWriteError::Stopped { code }
                }
            } if code == ErrorCode::H3_NO_ERROR
        ),
        "{error:?}"
    );
}

#[test]
fn a_connection_that_ended_is_what_fails_the_write() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Server);
    rig.run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap();
    rig.own.close(ErrorCode::H3_NO_ERROR);
    rig.settle();
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
    let error = rig
        .run(HeadersFrame(&trailers(&[("x-t", "v")])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
    // A second response is invalid here, but the connection has already ended.
    let error = rig
        .run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
}

#[test]
fn the_client_tells_the_reader_of_the_response_the_method_of_its_request() {
    // A response to a HEAD request has the Content-Length of the content it
    // does not carry.
    let response_bytes = {
        let mut head = response(200, &[("content-length", "10")]);
        head.fields = fields(&[("content-length", "10")]);
        let mut bytes = BytesMut::new();
        crate::headers::encode_headers(&head, &mut bytes);
        let mut frame = vec![0x01, u8::try_from(bytes.len()).unwrap()];
        frame.extend(bytes);
        frame
    };
    let mut rig = Rig::new();
    let slot = RequestRecord::new();
    let mut open = rig.http_writer_sharing(Client, slot.clone());
    let (mut reader, peer) = rig.http_reader_on_sharing(Client, &response_bytes, &slot);
    peer.end();
    rig.run(HeadersFrame(&get(&[]).with_method(Method::HEAD)).encode_into(&mut open.writer))
        .unwrap();
    assert!(matches!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Headers(_)
    ));
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);

    // The same response to a GET request is a message that is short of its
    // content, and to one that was not written at all, it is taken for one.
    let slot = RequestRecord::new();
    let mut open = rig.http_writer_sharing(Client, slot.clone());
    let (mut reader, peer) = rig.http_reader_on_sharing(Client, &response_bytes, &slot);
    peer.end();
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    assert!(matches!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Headers(_)
    ));
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Malformed { .. }),
        "{error:?}"
    );
}

/// The peer may answer a request of which it has only a part, and stop it.
#[test]
fn the_reader_keeps_the_method_of_a_head_that_the_stream_failed_inside() {
    let mut rig = Rig::new();
    rig.own.limit_next_write(3);
    let record = RequestRecord::new();
    let mut open = rig.http_writer_sharing(Client, record.clone());
    {
        let mut write =
            Box::pin(HeadersFrame(standard(Method::HEAD, &[])).encode_into(&mut open.writer));
        assert!(rig.waits(&mut write));
        assert_eq!(open.peer_receive.read_available().len(), 3);
        open.peer_receive.stop_sending(ErrorCode::H3_NO_ERROR);
        let written = rig.run(write);
        assert!(
            matches!(written, Err(WriteRequestStreamError::Stream { .. })),
            "{written:?}"
        );
    }
    assert!(open.writer.into_send_stream().is_some());
    let answer = received::response("431", &[("content-length", "10")]);
    let (mut reader, peer) = rig.http_reader_on_sharing(Client, &answer, &record);
    peer.end();
    assert!(matches!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Headers(_)
    ));
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
}

/// A head of a request whose method is `method`.
trait WithMethod {
    fn with_method(self, method: Method) -> Self;
}

impl WithMethod for Headers {
    fn with_method(mut self, new: Method) -> Self {
        if let PseudoHeaders::Request(RequestPseudoHeaders::Standard { method, .. }) =
            &mut self.pseudo
        {
            method.value = new;
        }
        self
    }
}

#[test]
fn a_head_that_is_not_encoded_does_not_tell_the_method() {
    let mut rig = Rig::new();
    let slot = RequestRecord::new();
    let mut open = rig.http_writer_sharing(Client, slot.clone());
    rig.own.close(ErrorCode::H3_NO_ERROR);
    rig.settle();
    let head = get(&[]).with_method(Method::HEAD);
    let error = rig
        .run(HeadersFrame(&head).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
    assert_eq!(slot.method(), None);
}
