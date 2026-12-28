//! A reader that has read nothing of its stream, as the client's is.

use hatate_wire::stream::{FrameStream, FrameStreamParts, kind::RequestStreamKind};
use nitori_codec::Poisonable;

use super::*;
use crate::protocol::WireParts;

#[test]
fn a_stream_that_ends_before_its_first_frame_is_incomplete() {
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.http_unread_reader_on(Client, &[]);
    raw.end();
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Incomplete),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_REQUEST_INCOMPLETE));
    // The reader reads no more; nothing is sent to the peer.
    for _ in 0..2 {
        let error = rig.run(read_frame(&mut reader)).unwrap_err();
        assert!(matches!(error, ReadRequestStreamError::Failed), "{error:?}");
    }
    assert_eq!(raw.stopped(), None);
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_response_stream_that_ends_after_informational_responses_only_is_incomplete() {
    let mut rig = Rig::new();
    let bytes = response("103", &[("link", "</a>")]);
    let (mut reader, raw) = rig.http_unread_reader_on(Client, &bytes);
    raw.end();
    assert!(matches!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Headers(_)
    ));
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Incomplete),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_REQUEST_INCOMPLETE));
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(matches!(error, ReadRequestStreamError::Failed), "{error:?}");
    assert_eq!(raw.stopped(), None);
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_stream_with_only_skipped_frames_before_its_end_is_incomplete() {
    let mut rig = Rig::new();
    // A reserved frame, and the stream ends.
    let (mut reader, raw) = rig.http_unread_reader_on(Client, &[0x21, 0x01, b'a']);
    raw.end();
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Incomplete),
        "{error:?}"
    );
}

#[test]
fn an_unread_reader_that_is_dropped_stops_the_peer_with_the_code_of_a_client() {
    let mut rig = Rig::new();
    let (reader, raw) = rig.http_unread_reader_on(Client, &[]);
    drop(reader);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn an_unread_reader_stopped_stops_the_peer_with_the_code_given() {
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.http_unread_reader_on(Client, &[]);
    reader.stop_in_place(ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
    assert!(matches!(
        rig.run(read_frame(&mut reader)),
        Err(ReadRequestStreamError::Failed)
    ));
}

#[test]
fn an_unread_reader_gives_up_the_raw_stream_without_stopping_the_peer() {
    let mut rig = Rig::new();
    let (reader, raw) = rig.http_unread_reader_on(Client, &response("200", &[]));
    let Ok(ReleasedReceiveStream::Unread(mut receive)) = reader.into_stream() else {
        panic!("the raw stream");
    };
    assert_eq!(raw.stopped(), None);
    // The application reads the frames from the start, on a poison state of its own.
    let mut poisonable = Poisonable::new(&mut receive);
    let state = rig
        .run(FrameStream::<WireParts, RequestStreamKind, _>::read::<
            OnReceiver,
            _,
        >(&mut poisonable, Role::Client))
        .expect("the head is read")
        .expect("a first frame");
    let frames = FrameStream::<WireParts, RequestStreamKind, _>::from_parts(FrameStreamParts {
        io: poisonable,
        state,
    });
    assert_eq!(frames.role(), Role::Client);
}

#[test]
fn an_unread_reader_whose_first_read_was_dropped_inside_the_head_cannot_be_released() {
    let mut rig = Rig::new();
    // The Type of a HEADERS frame, and not its Length.
    let (mut reader, raw) = rig.http_unread_reader_on(Client, &[0x01]);
    {
        let mut next = Box::pin(read_frame(&mut reader));
        assert!(rig.waits(&mut next));
    }
    assert!(matches!(
        reader.into_stream(),
        Err(crate::IntoStreamError::Interrupted)
    ));
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn a_reader_whose_later_read_was_dropped_inside_a_head_cannot_be_released() {
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.http_reader_on(Server, &[get(), vec![0x00]].concat());
    rig.run(read_frame(&mut reader)).unwrap();
    {
        let mut next = Box::pin(read_frame(&mut reader));
        assert!(rig.waits(&mut next));
    }
    assert!(matches!(
        reader.into_stream(),
        Err(crate::IntoStreamError::Interrupted)
    ));
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_NO_ERROR));
}

#[test]
fn a_reader_that_has_nothing_to_give_up_cannot_be_released() {
    let mut rig = Rig::new();
    let (mut reader, _raw) = rig.http_unread_reader_on(Client, &[]);
    reader.stop_in_place(ErrorCode::H3_REQUEST_REJECTED);
    assert!(matches!(
        reader.into_stream(),
        Err(crate::IntoStreamError::Failed)
    ));
}

#[test]
fn a_stream_the_peer_reset_before_its_first_frame_is_a_failure_of_the_stream() {
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.http_unread_reader_on(Client, &[]);
    raw.fail_transport(ErrorCode::H3_INTERNAL_ERROR);
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Stream { .. }),
        "{error:?}"
    );
    assert_eq!(rig.closed_with(), None);
    // The peer reset the stream: it is not stopped (RFC 9000 §3.5).
    assert_eq!(raw.stopped(), None);
}

#[test]
fn a_first_frame_of_a_type_a_response_may_not_start_with_fails_the_connection() {
    // SETTINGS, which only the control stream has.
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.http_unread_reader_on(Client, &[0x04, 0x00]);
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::UnexpectedFrameType { .. }),
        "{error:?}"
    );
    rig.settle();
    assert_eq!(rig.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    // The connection closes, and with it the stream: no STOP_SENDING first.
    assert_eq!(raw.stopped(), None);
}

#[test]
fn the_method_of_the_request_is_taken_from_the_slot_when_the_first_frame_is_read() {
    let mut rig = Rig::new();
    let slot = RequestRecord::new();
    let opened = rig.open(&response("200", &[("content-length", "5")]));
    let id = opened.receive.stream_id();
    let raw = opened.peer_send;
    raw.end();
    let mut reader =
        Receive::<Client>::unread(rig.shared.clone(), id, opened.receive, slot.clone());
    slot.set(&Method::HEAD);
    assert!(matches!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Headers(_)
    ));
    // A response to HEAD has no content, whatever its Content-Length says.
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
}

#[test]
fn a_finished_message_distinguishes_fin_from_a_failed_stream() {
    let mut rig = Rig::new();
    let (mut reader, peer) = rig.http_reader_on(Server, &get());
    peer.end();
    rig.run(read_frame(&mut reader)).unwrap();
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
    assert!(matches!(
        reader.into_stream(),
        Err(crate::IntoStreamError::Ended)
    ));
}
