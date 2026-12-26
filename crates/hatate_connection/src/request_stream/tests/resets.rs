//! How often the sending end is reset, however the message ended before.
use alloc::{rc::Rc, sync::Arc, task::Wake};
use core::{
    panic::AssertUnwindSafe,
    pin::pin,
    task::{Context, Waker},
};
use std::panic::{catch_unwind, panic_any};

use hatate_wire::error_code::ErrorCode;
use nitori_codec::EncodeInto as _;
use nitori_io::ReadChunkHostExt as _;

use super::{
    scripted::{Script, Scripted, Then, after_head, ready, scripted},
    *,
};
use crate::{
    FinishRequestStreamError,
    quic::StopSending as _,
    request_stream::tests::written::{data, response},
};

/// Why a message cannot be finished.
#[derive(Clone, Copy, Debug)]
enum Fails {
    Incomplete,
    Interrupted,
    Stream,
}

impl Fails {
    fn scripted(self) -> Scripted {
        match self {
            Self::Incomplete => {
                let mut scripted = scripted(Script::ALL);
                let head = HeadersFrame(response(103, &[])).encode_into(&mut scripted.writer);
                ready(head).unwrap();
                scripted
            }
            Self::Interrupted => {
                let mut scripted = after_head(Script::until(1, Then::TakesNothing));
                let frame = Data(data(b"abc")).encode_into(&mut scripted.writer);
                assert!(ready(frame).is_err());
                scripted
            }
            Self::Stream => {
                let mut scripted = after_head(Script::ALL);
                scripted.peer.stop_sending(ErrorCode::H3_NO_ERROR);
                scripted
            }
        }
    }
}

/// What the application does with the end after that.
#[derive(Clone, Copy, Debug)]
enum After {
    Drops,
    /// Finishes and resets it again.
    GoesOn,
    TakesTheStream,
}

#[test]
fn a_finish_that_fails_resets_the_stream_once() {
    for fails in [Fails::Incomplete, Fails::Interrupted, Fails::Stream] {
        for after in [After::Drops, After::GoesOn, After::TakesTheStream] {
            let Scripted { writer, resets, .. } = fails.scripted();
            let mut http = writer.into_inner();
            assert_eq!(resets.get(), 0, "{fails:?}");
            let finished = RequestStreamWriter::new(&mut http).finish();
            let expected = match fails {
                Fails::Incomplete => matches!(finished, Err(FinishRequestStreamError::Incomplete)),
                Fails::Interrupted => {
                    matches!(finished, Err(FinishRequestStreamError::Interrupted))
                }
                Fails::Stream => matches!(finished, Err(FinishRequestStreamError::Stream { .. })),
            };
            assert!(expected, "{fails:?}: {finished:?}");
            assert_eq!(resets.get(), 1, "{fails:?}");
            match after {
                After::Drops => drop(http),
                After::GoesOn => {
                    assert!(RequestStreamWriter::new(&mut http).finish().is_err());
                    RequestStreamWriter::new(&mut http).reset(ErrorCode::H3_REQUEST_REJECTED);
                    drop(http);
                }
                After::TakesTheStream => {
                    let stream = RequestStreamWriter::new(http).into_send_stream();
                    assert!(stream.is_some());
                }
            }
            assert_eq!(resets.get(), 1, "{fails:?}, {after:?}");
        }
    }
}

/// A task that panics as it is woken.
struct Panics;

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        panic_any("woken");
    }
}

#[test]
fn a_message_that_ended_is_not_reset_after_a_task_panicked() {
    let Scripted {
        writer,
        mut peer,
        resets,
        ..
    } = after_head(Script::ALL);
    let mut http = writer.into_inner();
    {
        let waker = Waker::from(Arc::new(Panics));
        let mut read = pin!(peer.read_chunk_unpin(most()));
        let read = read.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(read.is_pending());
    }
    let finish = AssertUnwindSafe(|| RequestStreamWriter::new(&mut http).finish());
    assert!(catch_unwind(finish).is_err());
    assert!(peer.finished());
    RequestStreamWriter::new(&mut http).reset(ErrorCode::H3_REQUEST_REJECTED);
    drop(http);
    assert_eq!(Rc::strong_count(&resets), 1, "the stream is dropped");
    assert_eq!(resets.get(), 0);
    assert!(peer.finished());
}
