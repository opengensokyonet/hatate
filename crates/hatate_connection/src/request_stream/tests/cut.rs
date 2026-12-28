//! Frames that the stream took in part, or not at all.
use alloc::boxed::Box;
use core::panic::AssertUnwindSafe;
use std::panic::catch_unwind;

use hatate_wire::error_code::ErrorCode;
use nitori_codec::EncodeInto as _;
use nitori_io::calls::{WriteAllError, WriteAllExt as _};

use super::{
    scripted::{Opening, STOPPED, Script, Scripted, Then, after_head, opening, ready, scripted},
    tracked::{Request, attempt, request, run},
    *,
};
use crate::{
    Client, FinishRequestStreamError, Server, WriteRequestStreamError,
    error::StreamWriteError,
    quic::StopSending as _,
    request_stream::tests::written::{data, get, response, trailers},
    test_support::MemoryWriteError,
};

type WriteError<L = !, E = !> = WriteRequestStreamError<MemoryWriteError, L, E>;

/// The writer is inside a frame, and stays there.
fn assert_abandoned(scripted: Scripted) {
    let Scripted {
        mut writer,
        peer,
        script,
        ..
    } = scripted;
    peer.read_available();
    script.set(Script::ALL);
    let error = ready(HeadersFrame(trailers(&[])).encode_into(&mut writer)).unwrap_err();
    assert!(matches!(error, WriteError::Interrupted), "{error:?}");
    let error = ready(Data(data(b"x")).encode_into(&mut writer)).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
    let error = ready(DataFrameHead { len: 1 }.encode_into(&mut writer)).unwrap_err();
    assert!(matches!(error, WriteError::Interrupted), "{error:?}");
    let error = writer.0.0.finish().unwrap_err();
    assert!(
        matches!(error, FinishRequestStreamError::Interrupted),
        "{error:?}"
    );
    assert_eq!(peer.read_available(), []);
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

/// The writer is where a frame may begin, on a stream that the peer stopped.
fn assert_stopped(mut scripted: Scripted) {
    let writer = &mut scripted.writer;
    let error = ready(Data(data(b"x")).encode_into(&mut *writer)).unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                if source == STOPPED
        ),
        "{error:?}"
    );
    let error = ready(DataFrameHead { len: 1 }.encode_into(&mut *writer)).unwrap_err();
    assert!(matches!(error, WriteError::Stream { .. }), "{error:?}");
    let error = ready(HeadersFrame(trailers(&[])).encode_into(&mut *writer)).unwrap_err();
    assert!(matches!(error, WriteError::Stream { .. }), "{error:?}");
}

#[test]
fn a_frame_of_which_a_write_takes_nothing_is_cut_short() {
    // At the first octet, inside the head and inside the payload.
    for room in [0, 1, 3] {
        let mut scripted = scripted(Script::until(room, Then::TakesNothing));
        let error =
            ready(HeadersFrame(response(200, &[])).encode_into(&mut scripted.writer)).unwrap_err();
        assert!(matches!(error, WriteError::Interrupted), "{room} {error:?}");
        assert_eq!(scripted.peer.read_available().len(), room);
        assert_abandoned(scripted);
    }
    for room in [0, 1] {
        let mut scripted = after_head(Script::until(room, Then::TakesNothing));
        let error = ready(Data(data(b"abc")).encode_into(&mut scripted.writer)).unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::Interrupted),
            "{room} {error:?}"
        );
        assert_abandoned(scripted);

        let mut scripted = after_head(Script::until(room, Then::TakesNothing));
        let error = ready(DataFrameHead { len: 3 }.encode_into(&mut scripted.writer)).unwrap_err();
        assert!(matches!(error, WriteError::Interrupted), "{room} {error:?}");
        assert_abandoned(scripted);
    }
    let mut scripted = after_head(Script::until(3, Then::TakesNothing));
    let error = ready(Data(data(b"abc")).encode_into(&mut scripted.writer)).unwrap_err();
    assert!(
        matches!(
            error,
            WriteRequestStreamError::Payload {
                source: WriteAllError::WriteZero { .. }
            }
        ),
        "{error:?}"
    );
    assert_abandoned(scripted);
}

#[test]
fn a_payload_whose_write_takes_nothing_fails_or_unwinds_is_not_written_on() {
    for then in [Then::TakesNothing, Then::Stopped, Then::Unwinds] {
        let mut scripted = after_head(Script::until(3, then));
        let mut sink = ready(DataFrameHead { len: 4 }.encode_into(&mut scripted.writer)).unwrap();
        let written = catch_unwind(AssertUnwindSafe(|| ready(sink.write_all(&b"abcd"[..], ()))));
        match then {
            Then::TakesNothing => {
                assert!(matches!(written, Ok(Err(WriteAllError::WriteZero { .. }))))
            }
            Then::Stopped => assert!(matches!(
                written,
                Ok(Err(WriteAllError::Receiver {
                    source: WriteDataPayloadError::Writer {
                        source: WriteRequestStreamError::Stream { .. }
                    },
                    ..
                }))
            )),
            Then::Unwinds => assert!(written.is_err()),
        }
        scripted.peer.read_available();
        scripted.script.set(Script::ALL);
        // What the stream took of the last write is not known.
        let error = ready(sink.write_all(&b"d"[..], ())).unwrap_err();
        assert!(
            matches!(
                error,
                WriteAllError::Receiver {
                    source: WriteDataPayloadError::NotInFrame,
                    ..
                }
            ),
            "{then:?} {error:?}"
        );
        assert_eq!(scripted.peer.read_available(), []);
        assert_abandoned(scripted);
    }
}

#[test]
fn a_frame_whose_write_unwinds_is_cut_short() {
    for room in [0, 1] {
        let mut scripted = scripted(Script::until(room, Then::Unwinds));
        let head = HeadersFrame(response(200, &[])).encode_into(&mut scripted.writer);
        assert!(catch_unwind(AssertUnwindSafe(|| ready(head))).is_err());
        assert_abandoned(scripted);

        let mut scripted = after_head(Script::until(room, Then::Unwinds));
        let frame = Data(data(b"abc")).encode_into(&mut scripted.writer);
        assert!(catch_unwind(AssertUnwindSafe(|| ready(frame))).is_err());
        assert_abandoned(scripted);
    }
}

/// The peer has some of the head, and may answer it.
#[test]
fn a_head_whose_write_unwinds_is_not_given_up_with_the_stream() {
    for finishes in [false, true] {
        let Opening {
            shared,
            stream,
            peer,
            ..
        } = opening(Script::until(0, Then::Unwinds));
        let record = RequestRecord::new();
        let mut http = HttpSend::<_, Client>::new(shared, stream, record.clone());
        let mut writer = &mut http;
        let head = HeadersFrame(get(&[])).encode_into(&mut writer);
        assert!(catch_unwind(AssertUnwindSafe(|| ready(head))).is_err());
        assert_ne!(peer.read_available(), []);
        if finishes {
            assert!(writer.0.0.finish().is_err());
        } else {
            writer.0.0.reset(ErrorCode::H3_REQUEST_CANCELLED);
        }
        drop(http.into_stream());
        assert!(record.method().is_some());
    }
}

#[test]
fn a_stream_that_fails_inside_a_data_frame_leaves_the_writer_inside_it() {
    // Nothing of the frame was taken: the next one finds the same failure.
    let mut scripted = after_head(Script::until(0, Then::Stopped));
    let error = ready(Data(data(b"abc")).encode_into(&mut scripted.writer)).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Stream { .. }),
        "{error:?}"
    );
    assert_stopped(scripted);

    let mut scripted = after_head(Script::until(1, Then::Stopped));
    let error = ready(Data(data(b"abc")).encode_into(&mut scripted.writer)).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Stream { .. }),
        "{error:?}"
    );
    assert_abandoned(scripted);

    let mut scripted = after_head(Script::until(1, Then::Stopped));
    let error = ready(DataFrameHead { len: 3 }.encode_into(&mut scripted.writer)).unwrap_err();
    assert!(matches!(error, WriteError::Stream { .. }), "{error:?}");
    assert_abandoned(scripted);
}

#[test]
fn a_stream_that_fails_inside_a_headers_frame_fails_the_writes_after_it() {
    for room in [0, 1, 3] {
        let mut scripted = scripted(Script::until(room, Then::Stopped));
        for _ in 0..2 {
            let error = ready(HeadersFrame(response(200, &[])).encode_into(&mut scripted.writer))
                .unwrap_err();
            assert!(matches!(error, WriteError::Stream { .. }), "{error:?}");
        }
        let error = scripted.writer.finish().unwrap_err();
        assert!(
            matches!(error, FinishRequestStreamError::Incomplete),
            "{error:?}"
        );
    }
}

/// The peer stops the stream inside the trailers. The write and the end of the
/// message fail with the code of the peer.
#[test]
fn a_stream_that_is_stopped_inside_the_trailers_fails_the_finish_too() {
    // The head of the response, and an octet more.
    let Request {
        mut driver,
        mut writer,
        mut peer,
        ..
    } = request(Server, &[], Some(6));
    writer.0.0.request.set(&iku_semantics::method::Method::GET);
    let head = HeadersFrame(response(200, &[])).encode_into(&mut writer);
    run(&mut driver, head).unwrap();
    peer.receive.read_available();
    {
        let trailers = HeadersFrame(trailers(&[("x-t", "v")]));
        let mut write = Box::pin(trailers.encode_into(&mut writer));
        assert!(attempt(&mut driver, &mut write).is_pending());
        assert_eq!(peer.receive.read_available(), [0x01]);
        peer.receive.stop_sending(ErrorCode::H3_REQUEST_REJECTED);
        let error = run(&mut driver, write).unwrap_err();
        assert!(
            matches!(
                error,
                WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                    if source == STOPPED
            ),
            "{error:?}"
        );
    }
    let error = writer.0.0.finish().unwrap_err();
    assert!(
        matches!(
            error,
            FinishRequestStreamError::Stream { source: StreamWriteError { source } }
                if source == STOPPED
        ),
        "{error:?}"
    );
}
