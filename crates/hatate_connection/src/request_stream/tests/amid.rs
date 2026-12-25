//! A stream that is lost amid a read, or inside a frame: what the read reports,
//! and what is known of the frame then.
use alloc::{boxed::Box, rc::Rc};
use core::{cell::Cell, task::Poll};

use hatate_wire::error_code::{ErrorCode, ErrorCodeOf as _};
use nitori_io::{AtEndExt as _, ExactLenExt as _};

use super::{
    tracked::{Event, REASON, Request, abort_end, events, request, run},
    *,
};
use crate::{
    ReadRequestStreamError, Server,
    protocol::StreamSide,
    quic::ResetStream as _,
    request_stream::tests::received::{data_frame, get, poll},
    test_support::Interruption,
};

/// Reads the frames of the request until one read fails.
async fn failure_of(request: &mut Request<Server>) -> ReadError {
    loop {
        match next(&mut request.reader).await {
            Ok(seen) => assert_ne!(seen, Seen::End),
            Err(error) => break error,
        }
    }
}

/// Before each read of the stream in turn, as another thread could do it.
#[test]
fn an_abort_amid_the_read_of_a_frame_head_is_told() {
    // The part leaves the reason and has the connection stop the stream, or it
    // has only left the reason yet.
    for stops in [true, false] {
        let mut before = 0;
        loop {
            let mut request = request(Server, &[get(), data_frame(b"ab")].concat(), None);
            let happened = Rc::new(Cell::new(false));
            let interruption = {
                let (happened, shared) = (happened.clone(), request.shared.clone());
                let (abort, id) = (request.record.abort_handle(), request.id);
                Interruption::after(before, move || {
                    happened.set(true);
                    abort.abort(StreamSide::Receive, REASON);
                    if stops {
                        abort_end(&shared, id, StreamSide::Receive);
                    }
                })
            };
            let error = {
                let mut read = Box::pin(failure_of(&mut request));
                let mut polled = poll(&mut read);
                drop(interruption);
                if !happened.get() {
                    assert!(polled.is_pending());
                    break;
                }
                if !stops && polled.is_pending() {
                    polled = poll(&mut read);
                }
                let Poll::Ready(error) = polled else {
                    panic!("the read before which {before} came goes on");
                };
                error
            };
            assert_eq!(
                error.error_code(),
                Some(REASON.code()),
                "{before}: {error:?}"
            );
            assert_eq!(request.peer.send.stopped(), Some(REASON.code()), "{before}");
            let closed = events()
                .into_iter()
                .filter(|event| *event == Event::SideClosed(StreamSide::Receive));
            assert_eq!(closed.count(), 1, "{before}");
            assert!(matches!(
                poll(&mut Box::pin(next(&mut request.reader))),
                Poll::Ready(Err(ReadRequestStreamError::Failed))
            ));
            before += 1;
        }
        // The Type and the Length of two frames, at least.
        assert!(before >= 4, "{before}");
    }
}

#[test]
fn what_is_left_of_a_frame_is_told_after_its_stream_was_lost() {
    for aborted in [true, false] {
        let bytes = [get(), data_frame(b"abcde")].concat();
        let mut request = request(Server, &bytes, None);
        let Request {
            driver,
            reader,
            record,
            peer,
            ..
        } = &mut request;
        run(driver, next(&mut *reader)).unwrap();
        let frame = run(driver, reader.next_frame::<Headers>()).unwrap();
        let Some(RequestStreamFrame::Data(mut payload)) = frame else {
            panic!("a DATA frame");
        };
        let one = NonZeroUsize::new(1).unwrap();
        run(driver, payload.read_chunk(one)).unwrap();
        if aborted {
            record.abort_handle().abort(StreamSide::Receive, REASON);
        } else {
            peer.send.reset(ErrorCode::H3_REQUEST_CANCELLED);
        }
        let Err(error) = run(driver, payload.read_chunk(most())) else {
            panic!("the stream was lost");
        };
        if aborted {
            assert_eq!(error.error_code(), Some(REASON.code()), "{error:?}");
        } else {
            assert!(
                matches!(error, ReadRequestStreamError::Stream { .. }),
                "{error:?}"
            );
        }
        for _ in 0..2 {
            assert_eq!(run(driver, payload.remaining_len()).unwrap(), 4);
            let end = run(driver, payload.at_end());
            assert!(matches!(end, Err(ReadRequestStreamError::Failed)));
            let read = run(driver, payload.read_chunk(most()));
            assert!(matches!(read, Err(ReadRequestStreamError::Failed)));
        }
    }
}
