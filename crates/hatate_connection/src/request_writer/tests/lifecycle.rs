//! How a writer ends: finished, reset, dropped, given up, or interrupted;
//! and what it tells the reader of its stream.
use core::future::pending;

use nitori_call::ReceiverAccess;
use nitori_codec::EncodeOn;
use nitori_io::{
    Combine, Write,
    calls::{WriteAllError, WriteAllExt as _, WriteAllHostExt as _},
};

use super::*;
use crate::{
    error::StreamWriteError,
    quic::{QuicLayer as _, ReceiveStream as _, SendStream as _},
};

/// A payload that tells a length of 10 and writes `first` and then waits for
/// ever.
struct Stalls;

impl EncodedLen for Stalls {
    type Length = usize;
    type LengthError = !;
    async fn encoded_len(&mut self) -> Result<usize, !> {
        Ok(10)
    }
}

impl<S> EncodeOn<S> for Stalls
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = WriteAllError<<S::Family as Write<()>>::Error>;
    async fn encode_on(self, sink: &mut S) -> Result<(), Self::Error> {
        sink.write_all(&b"abc"[..], ()).await?;
        pending::<()>().await;
        Ok(())
    }
}

/// A payload that tells a length of 10 and writes 3 bytes, or fails after 2.
struct Cut {
    fail: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Failure;

impl EncodedLen for Cut {
    type Length = usize;
    type LengthError = !;
    async fn encoded_len(&mut self) -> Result<usize, !> {
        Ok(10)
    }
}

impl<S> EncodeOn<S> for Cut
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = Result<WriteAllError<<S::Family as Write<()>>::Error>, Failure>;
    async fn encode_on(self, sink: &mut S) -> Result<(), Self::Error> {
        if self.fail {
            sink.write_all(&b"ab"[..], ()).await.map_err(Ok)?;
            return Err(Err(Failure));
        }
        sink.write_all(&b"abc"[..], ()).await.map_err(Ok)?;
        Ok(())
    }
}

/// A payload that cannot tell its length.
struct Unknown;

impl EncodedLen for Unknown {
    type Length = usize;
    type LengthError = Failure;
    async fn encoded_len(&mut self) -> Result<usize, Failure> {
        Err(Failure)
    }
}

impl<S> EncodeOn<S> for Unknown
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = !;
    async fn encode_on(self, _: &mut S) -> Result<(), !> {
        unreachable!("a frame is not made of it")
    }
}

#[test]
fn a_finished_message_ends_the_stream_and_is_not_reset() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.writer.finish().unwrap();
    assert!(open.peer_receive.finished());
    assert_eq!(open.peer_receive.reset_code(), None);
}

#[test]
fn a_message_that_is_not_complete_is_not_finished() {
    let mut rig = Rig::new();
    // A client that wrote no request head.
    let open = rig.writer(Role::Client);
    let peer = open.peer_receive;
    let error = open.writer.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Incomplete),
        "{error:?}"
    );
    assert!(!peer.finished());
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    // A server that wrote only informational responses.
    let mut open = rig.writer(Role::Server);
    rig.run(open.writer.write_headers(&response(103, &[])))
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
    let mut open = rig.writer(Role::Server);
    rig.run(open.writer.write_headers(&response(404, &[])))
        .unwrap();
    open.writer.finish().unwrap();
    assert!(open.peer_receive.finished());
}

#[test]
fn a_writer_dropped_before_it_finished_resets_the_stream() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    assert_eq!(open.peer_receive.reset_code(), None);
    drop(open.writer);
    assert_eq!(
        open.peer_receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
    assert!(!open.peer_receive.finished());
}

#[test]
fn a_writer_is_reset_with_the_code_it_is_given() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Server);
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    open.writer.reset(ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(
        open.peer_receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_REJECTED)
    );
}

#[test]
fn the_sending_end_is_given_up_as_it_is_and_the_connection_checks_no_more() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    let id = open.writer.id();
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    let before = open.written();
    assert!(!before.is_empty());
    let Opened {
        writer,
        peer_receive,
        ..
    } = open;
    let mut raw = writer.into_send_stream();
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
    let mut open = rig.writer(Role::Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.written();
    {
        let mut write = Box::pin(open.writer.write_data(Stalls));
        assert!(rig.waits(&mut write), "the payload waits for ever");
    }
    // The frame head and a part of the payload were written.
    assert_eq!(open.written(), [0x00, 10, b'a', b'b', b'c']);
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
    let error = rig
        .run(open.writer.write_headers(&trailers(&[])))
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
    let mut open = rig.writer(Role::Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.written();
    let error = rig
        .run(open.writer.write_data(Cut { fail: false }))
        .unwrap_err();
    let WriteRequestStreamError::PayloadLength { source } = error else {
        panic!("{error:?}");
    };
    assert_eq!((source.length(), source.missing().get()), (10, 7));
    assert_eq!(open.written(), [0x00, 10, b'a', b'b', b'c']);
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );

    let mut open = rig.writer(Role::Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    let error = rig
        .run(open.writer.write_data(Cut { fail: true }))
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
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
}

#[test]
fn a_payload_that_cannot_tell_its_length_writes_nothing() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.written();
    let error = rig.run(open.writer.write_data(Unknown)).unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::PayloadLengthUnknown { source: Failure }
        ),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    rig.run(open.writer.write_data(data(b"x"))).unwrap();
}

#[test]
fn a_stream_the_peer_stopped_fails_the_write_and_the_finish() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Server);
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    open.peer_receive
        .stop_sending(ErrorCode::H3_REQUEST_REJECTED);
    // The code of the peer's STOP_SENDING is in the source.
    let stopped = MemoryWriteError::Stopped {
        code: ErrorCode::H3_REQUEST_REJECTED,
    };
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                if source == stopped
        ),
        "{error:?}"
    );
    let error = rig
        .run(open.writer.write_headers(&trailers(&[])))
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
    let mut open = rig.writer(Role::Server);
    open.peer_receive.stop_sending(ErrorCode::H3_NO_ERROR);
    let error = rig
        .run(open.writer.write_headers(&response(200, &[])))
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
    let mut open = rig.writer(Role::Server);
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    rig.own.close(ErrorCode::H3_NO_ERROR);
    rig.settle();
    let error = rig.run(open.writer.write_data(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::ConnectionEnded { .. }),
        "{error:?}"
    );
    let error = rig
        .run(open.writer.write_headers(&trailers(&[("x-t", "v")])))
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
    let slot = MethodSlot::new();
    let mut open = rig.writer_sharing(Role::Client, Some(slot.clone()));
    let (mut reader, peer) = rig.reader_on_sharing(Role::Client, &response_bytes, &slot);
    peer.end();
    rig.run(
        open.writer
            .write_headers(&get(&[]).with_method(Method::HEAD)),
    )
    .unwrap();
    assert!(matches!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Headers(_)
    ));
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);

    // The same response to a GET request is a message that is short of its
    // content, and to one that was not written at all, it is taken for one.
    let slot = MethodSlot::new();
    let mut open = rig.writer_sharing(Role::Client, Some(slot.clone()));
    let (mut reader, peer) = rig.reader_on_sharing(Role::Client, &response_bytes, &slot);
    peer.end();
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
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

/// A head of a request whose method is `method`.
trait WithMethod {
    fn with_method(self, method: Method) -> Self;
}

impl WithMethod for Headers {
    fn with_method(mut self, new: Method) -> Self {
        if let PseudoHeaders::Request(RequestPseudoHeaders::Standard { method, .. }) =
            &mut self.pseudo
        {
            *method = new;
        }
        self
    }
}
