//! A component that keeps the stream a read gave up, and stops the peer as it
//! lets go of it.
use alloc::{boxed::Box, sync::Arc, task::Wake};
use core::{
    cell::RefCell,
    pin::{Pin, pin},
    task::{Context, Waker},
};
use std::thread_local;

use hatate_wire::error_code::{ErrorCode, ErrorCodeOf as _};
use nitori_call::Receiver as _;
use nitori_io::Write as _;

use super::{
    let_go::{Case, Receives, panic_of},
    scripted::ready,
    tracked::{Event, REASON, Tracked, events, panic_at},
    *,
};
use crate::{
    ReadRequestStreamError,
    protocol::StreamSide,
    quic::ResetStream as _,
    request_stream::tests::received::{poll, trailers},
};

thread_local! {
    static UNWINDING: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
}

/// Notes, each time it is woken, whether this thread unwinds then.
struct Watch;

impl Wake for Watch {
    fn wake(self: Arc<Self>) {
        UNWINDING.with_borrow_mut(|woken| woken.push(std::thread::panicking()));
    }
}

/// A task of the peer waits to write, which a stop of the peer wakes.
fn wait_to_write(peer: &mut MemorySendStream) {
    UNWINDING.take();
    let written = MemorySendStream::poll_write(
        pin!(Pin::new(peer).view()),
        &mut Context::from_waker(&Waker::from(Arc::new(Watch))),
        &mut &b"x"[..],
        &(),
    );
    assert!(written.is_pending());
}

/// Why a read gives the stream up.
#[derive(Clone, Copy, Debug)]
enum Cause {
    Aborted,
    Malformed,
    /// The application stopped the peer.
    Stopped,
    /// An earlier read was dropped inside a frame head.
    Interrupted,
}

impl Cause {
    /// Has the component give its stream up, and gives the code that the peer
    /// is to be stopped with.
    fn gives_up(self, case: &mut Case<Tracked>) -> ErrorCode {
        let reader = &mut case.receive;
        let (code, reads) = match self {
            Self::Aborted => {
                let abort = case.record.abort_handle();
                abort.abort(StreamSide::Receive, REASON);
                (REASON.code(), true)
            }
            Self::Malformed => {
                case.peer.send.write(&trailers(&[(":path", "/")]));
                (ErrorCode::H3_MESSAGE_ERROR, true)
            }
            Self::Stopped => {
                reader.stop_in_place(ErrorCode::H3_EXCESSIVE_LOAD);
                (ErrorCode::H3_EXCESSIVE_LOAD, false)
            }
            Self::Interrupted => {
                case.peer.send.write(&[0x00]);
                assert!(poll(&mut Box::pin(next(reader))).is_pending());
                (ErrorCode::H3_NO_ERROR, true)
            }
        };
        if reads {
            let error = ready(next(reader)).unwrap_err();
            let told = match self {
                Self::Interrupted => matches!(error, ReadRequestStreamError::Interrupted),
                _ => error.error_code() == Some(code),
            };
            assert!(told, "{self:?}: {error:?}");
        }
        code
    }
}

/// The component keeps the streams it gives up, and has read the head.
fn deferring() -> Case<Tracked> {
    let mut case = Case::<Tracked>::new();
    case.receive.defer_stops();
    let head = ready(next(&mut case.receive));
    assert!(matches!(head, Ok(Seen::Headers(_))), "{head:?}");
    events();
    case
}

fn let_go(receive: Receives<Tracked>, composed: bool) {
    if composed {
        drop(ReceiveEnd::<_, crate::Server, _>::from_parts(
            nitori_driver::nitori_hetero::list::list![receive],
        ));
    } else {
        drop(receive);
    }
}

const CLOSED: Event = Event::SideClosed(StreamSide::Receive);
const RELEASED: Event = Event::Released(StreamSide::Receive);

#[test]
fn a_deferred_stop_reaches_the_peer_once_with_the_code_of_the_read() {
    let causes = [
        Cause::Aborted,
        Cause::Malformed,
        Cause::Stopped,
        Cause::Interrupted,
    ];
    for (cause, composed) in causes
        .into_iter()
        .flat_map(|cause| [(cause, false), (cause, true)])
    {
        let mut case = deferring();
        wait_to_write(&mut case.peer.send);
        let code = cause.gives_up(&mut case);
        // The connection knows that the side closed. The peer was not stopped.
        assert_eq!(events(), [CLOSED], "{cause:?}");
        assert_eq!(case.peer.send.stopped(), None, "{cause:?}");
        assert_eq!(UNWINDING.take(), [], "{cause:?}");

        // An abort that comes only now is too late.
        case.record
            .abort_handle()
            .abort(StreamSide::Receive, REASON);
        let_go(case.receive, composed);
        assert_eq!(case.peer.send.stopped(), Some(code), "{cause:?}");
        assert_eq!(UNWINDING.take(), [false], "{cause:?}");
        assert_eq!(events(), [RELEASED], "{cause:?}");
    }
}

#[test]
fn a_deferred_stream_that_failed_does_not_stop_the_peer() {
    // The peer reset the stream, or ended it inside a frame.
    for (reset, composed) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut case = deferring();
        case.peer.send.write(&[0x00, 0x02, b'a']);
        if reset {
            case.peer.send.reset(ErrorCode::H3_REQUEST_CANCELLED);
        } else {
            case.peer.send.end();
        }
        let error = ready(next(&mut case.receive)).unwrap_err();
        let told = match error {
            ReadRequestStreamError::Stream { .. } => reset,
            ReadRequestStreamError::Truncated => !reset,
            _ => false,
        };
        assert!(told, "{error:?}");
        // A frame cut short fails the connection, and no side closes then.
        let closed: &[Event] = if reset { &[CLOSED] } else { &[] };
        assert_eq!(events(), closed);
        case.record
            .abort_handle()
            .abort(StreamSide::Receive, REASON);
        let_go(case.receive, composed);
        assert_eq!(case.peer.send.stopped(), None);
        assert_eq!(events(), [RELEASED]);
    }
}

#[test]
fn a_deferred_stream_is_stopped_before_the_panic_of_a_part_goes_on() {
    for composed in [false, true] {
        let mut case = deferring();
        wait_to_write(&mut case.peer.send);
        let code = Cause::Stopped.gives_up(&mut case);
        panic_at(RELEASED);
        let told = if composed {
            panic_of(ReceiveEnd::<_, crate::Server, _>::from_parts(
                nitori_driver::nitori_hetero::list::list![case.receive],
            ))
        } else {
            panic_of(case.receive)
        };
        assert_eq!(told, "told");
        assert_eq!(case.peer.send.stopped(), Some(code));
        // The task of the peer was woken while nothing unwound.
        assert_eq!(UNWINDING.take(), [false]);
        events();
    }
}
