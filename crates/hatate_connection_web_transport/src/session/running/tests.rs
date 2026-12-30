//! The driver of a session reads the CONNECT stream while it borrows the state
//! of the session. What a read has the QUIC layer or the connection wake is
//! woken once nothing borrows that state: the tasks use the session.
extern crate std;

use alloc::{rc::Rc, sync::Arc, task::Wake, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use std::thread_local;

use hatate_connection::{
    ConnectionConfig, ConnectionDriver, ConnectionHandle, Http, LayerChoices, PseudoHeaders,
    RequestStreamFrame, Server, SharedConnectionDriver,
    protocol::{RequestAbort, RequestAbortHandle, StreamSide},
    quic::ResetStream as _,
    test_support::{
        MemoryBidirectionalStream, MemoryLayer, MemoryReceiveStream, MemorySendStream,
        memory_layers,
    },
};
use hatate_connection_extended_connect::Headers;
use hatate_wire::Role;
use hatate_wire_web_transport::WT_FLOW_CONTROL_ERROR;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    status::StatusCode,
};
use nitori_call::Receiver as _;
use nitori_driver::nitori_hetero::list::list;
use nitori_io::Write as _;
use nitori_sync::{LocalShare, SharedState};

use super::*;
use crate::{WebTransportAuthority, WebTransportSessionsRemains};

mod flow_control;

struct Host;
hatate_connection::composition!(
    impl for Host: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        crate::Part,
    ]
);

type Connection = Rc<RefCell<ConnectionDriver<Host>>>;

const DRIVING: usize = 0;
const READING: usize = 1;
/// A task at the peer that waits to write on the CONNECT stream.
const PEER: usize = 2;
const WRITING: usize = 3;

thread_local! {
    /// Whether the state of the session is borrowed.
    static BORROWED: Cell<bool> = const { Cell::new(false) };
    /// How often each task was woken.
    static WOKEN: Cell<[usize; 4]> = const { Cell::new([0; 4]) };
}

/// Notes while the state of a session is borrowed.
enum Noting {}

impl Synchronization for Noting {
    type SharedState<T> = Noted<T>;
    type DefaultShare = LocalShare;

    fn share<T>(state: T) -> Noted<T> {
        Noted(Rc::new(RefCell::new(state)))
    }
}

struct Noted<T>(Rc<RefCell<T>>);

impl<T> Clone for Noted<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> SharedState for Noted<T> {
    type State = T;

    fn with<R>(&self, op: impl FnOnce(&mut T) -> R) -> R {
        let mut state = self.0.borrow_mut();
        BORROWED.set(true);
        let output = op(&mut state);
        BORROWED.set(false);
        output
    }
}

/// The waker of a task that uses the session, by its index in [`WOKEN`].
struct Probe(usize);

impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        assert!(!BORROWED.get(), "the state of the session is borrowed");
        let mut woken = WOKEN.get();
        woken[self.0] += 1;
        WOKEN.set(woken);
    }
}

fn probe(task: usize) -> Waker {
    Waker::from(Arc::new(Probe(task)))
}

/// A HEADERS frame of the literal `lines`, which needs no dynamic table.
fn headers_frame(lines: &[(&str, &str)]) -> Vec<u8> {
    let mut section = vec![0x00, 0x00];
    for (name, value) in lines {
        let name_len = u8::try_from(name.len()).unwrap();
        if name_len < 7 {
            section.push(0x20 | name_len);
        } else {
            section.extend([0x27, name_len - 7]);
        }
        section.extend(name.as_bytes());
        section.push(u8::try_from(value.len()).unwrap());
        section.extend(value.as_bytes());
    }
    let mut frame = vec![0x01, 0x40, u8::try_from(section.len()).unwrap()];
    frame.extend(section);
    frame
}

/// An established session of a server, whose peer writes the bytes of the
/// CONNECT stream itself.
struct Case {
    connection: SharedConnectionDriver<Connection>,
    peer: MemorySendStream,
    session: RunningSession<Connection, Server, Noting>,
    abort: RequestAbortHandle,
    handle: ConnectionHandle<Connection>,
    /// What the peer reads on the CONNECT stream.
    received: MemoryReceiveStream,
    _control: MemorySendStream,
}

impl Case {
    /// The peer has no room to write on the CONNECT stream, but for what the
    /// test writes.
    fn new() -> Self {
        let (client, server) = memory_layers();
        let shared = Rc::new(RefCell::new(
            ConnectionDriver::<Host>::with_settings(
                server,
                Role::Server,
                ConnectionConfig::default(),
                hatate_connection::protocol::PartLocals(list![
                    (),
                    hatate_connection_extended_connect::Settings::enabled(),
                    hatate_connection_datagram::Config::enabled(),
                    crate::Config::enabled(),
                ]),
            )
            .unwrap(),
        ));
        let mut connection = SharedConnectionDriver::new(shared.clone());
        // SETTINGS_H3_DATAGRAM and SETTINGS_WT_ENABLED with the value 1.
        let control = client.open_unidirectional();
        control.write(&[0x00, 0x04, 0x07, 0x33, 0x01, 0xa0, 0xb8, 0x93, 0x3b, 0x01]);
        let request = headers_frame(&[
            (":method", "CONNECT"),
            (":protocol", "webtransport-h3"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "example.com"),
        ]);
        client.limit_next_write(0);
        let MemoryBidirectionalStream { receive, send } = client.open_bidirectional();
        send.write(&request);

        let handle = ConnectionHandle::new(shared);
        let mut accepted = complete(&mut connection, handle.accept_request()).unwrap();
        let head = complete(
            &mut connection,
            accepted
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
        let abort = accepted
            .receive
            .part::<hatate_connection::Http>()
            .request_abort_handle::<WebTransportSessionsRemains>(WebTransportAuthority::grant());
        let session = Session::declare(accepted).unwrap();
        let accepts = Headers {
            pseudo: PseudoHeaders::Response(WithIndexing {
                value: StatusCode::new(200).unwrap(),
                indexing: FieldIndexing::Allow,
            }),
            fields: FieldSection::new(),
        };
        let crate::Handshake::Established(session) = complete(
            &mut connection,
            session.write_response_with::<Noting, _>(accepts),
        )
        .unwrap() else {
            panic!("expected establishment")
        };
        Self {
            connection,
            peer: send,
            session,
            abort,
            handle,
            received: receive,
            _control: control,
        }
    }
}

/// Polls `future` until it completes, with the connection in between.
fn complete<F: Future>(
    connection: &mut SharedConnectionDriver<Connection>,
    future: F,
) -> F::Output {
    let mut future = pin!(future);
    let cx = &mut Context::from_waker(Waker::noop());
    for _ in 0..50 {
        if let Poll::Ready(output) = future.as_mut().poll(cx) {
            return output;
        }
        assert!(Pin::new(&mut *connection).poll(cx).is_pending());
    }
    panic!("the operation did not complete");
}

/// What a read of the driver meets on the CONNECT stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Meets {
    /// A protocol part aborted the request, which stops the peer.
    Abort,
    /// The peer reset the stream.
    Reset,
    /// The peer finished the stream.
    Fin,
    /// A frame that a tunnel does not take, which fails the connection.
    Frame,
    /// A capsule that the session does not take, which stops the peer.
    Capsule,
}

/// The driver waits for the next capsule, the reader for an event and a task of
/// the peer for room to write, and then the driver reads what `meets` says.
fn assert_wakes_outside_the_state(meets: Meets) {
    let Case {
        mut connection,
        mut peer,
        session,
        abort,
        received: _received,
        _control,
        ..
    } = Case::new();
    let RunningSession {
        session: _shared,
        mut driver,
        mut reader,
        writer: _writer,
    } = session;
    let driving = probe(DRIVING);
    let mut reading = pin!(reader.next_event());
    assert!(
        Pin::new(&mut driver)
            .poll(&mut Context::from_waker(&driving))
            .is_pending()
    );
    assert!(
        reading
            .as_mut()
            .poll(&mut Context::from_waker(&probe(READING)))
            .is_pending()
    );
    let written = MemorySendStream::poll_write(
        Pin::new(&mut Pin::new(&mut peer).view()),
        &mut Context::from_waker(&probe(PEER)),
        &mut &b"more"[..],
        &(),
    );
    assert!(written.is_pending());

    match meets {
        Meets::Abort => {
            abort.abort(StreamSide::Receive, RequestAbort::WtFlowControl);
            // The Type of a frame has the driver read.
            peer.write(&[0x00]);
        }
        Meets::Reset => peer.reset(ErrorCode::H3_REQUEST_CANCELLED),
        Meets::Fin => peer.end(),
        Meets::Frame => peer.write(&headers_frame(&[("x-t", "v")])),
        // WT_MAX_STREAM_DATA with an empty value, in a DATA frame.
        Meets::Capsule => peer.write(&[0x00, 0x05, 0x99, 0x0b, 0x4d, 0x3e, 0x00]),
    }
    WOKEN.set([0; 4]);
    let ended = Pin::new(&mut driver).poll(&mut Context::from_waker(&driving));
    let end = match meets {
        Meets::Fin => SessionEnd::PeerClosed,
        _ => SessionEnd::ReadFailed,
    };
    assert_eq!(ended, Poll::Ready(end), "{meets:?}");
    // The code of the read is the one the peer gets.
    let stopped = match meets {
        Meets::Abort => Some(WT_FLOW_CONTROL_ERROR),
        Meets::Capsule => Some(ErrorCode::H3_MESSAGE_ERROR),
        Meets::Reset | Meets::Fin | Meets::Frame => None,
    };
    assert_eq!(peer.stopped(), stopped, "{meets:?}");
    let [driving, reading_woken, writing, _] = WOKEN.get();
    assert_eq!((driving, reading_woken), (0, 1), "{meets:?}");
    assert_eq!(writing, usize::from(stopped.is_some()), "{meets:?}");
    let event = reading
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    assert_eq!(
        matches!(
            event,
            Poll::Ready(Ok(super::super::SessionEvent::Closed(_)))
        ),
        meets == Meets::Fin,
        "{meets:?}"
    );
    assert!(event.is_ready(), "{meets:?}");
    let connection = Pin::new(&mut connection).poll(&mut Context::from_waker(Waker::noop()));
    assert_eq!(connection.is_ready(), meets == Meets::Frame, "{meets:?}");
}

#[test]
fn what_a_read_of_the_driver_wakes_is_woken_outside_the_state_of_the_session() {
    for meets in [
        Meets::Abort,
        Meets::Reset,
        Meets::Fin,
        Meets::Frame,
        Meets::Capsule,
    ] {
        assert_wakes_outside_the_state(meets);
    }
}

/// What becomes of the CONNECT stream after this endpoint finished the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leaves {
    /// The driver is dropped before it took the stream.
    Untaken,
    /// The driver is dropped while it waits for the peer.
    Waiting,
    /// A protocol part aborts the request before the driver took the stream.
    Aborted,
    /// The peer finishes the stream.
    Ended,
}

fn assert_leaves_outside_the_state(leaves: Leaves) {
    let Case {
        connection: _connection,
        mut peer,
        session,
        abort,
        received: _received,
        _control,
        ..
    } = Case::new();
    let RunningSession {
        session: _shared,
        mut driver,
        reader: _reader,
        mut writer,
    } = session;
    let driving = probe(DRIVING);
    let cx = &mut Context::from_waker(&driving);
    assert!(Pin::new(&mut driver).poll(cx).is_pending());
    let written = MemorySendStream::poll_write(
        Pin::new(&mut Pin::new(&mut peer).view()),
        &mut Context::from_waker(&probe(PEER)),
        &mut &b"more"[..],
        &(),
    );
    assert!(written.is_pending());
    WOKEN.set([0; 4]);
    writer.finish().unwrap();
    assert_eq!(WOKEN.get(), [1, 0, 0, 0], "{leaves:?}");
    assert_eq!(peer.stopped(), None, "{leaves:?}");

    match leaves {
        Leaves::Untaken => {}
        Leaves::Waiting | Leaves::Ended => {
            assert!(Pin::new(&mut driver).poll(cx).is_pending());
            assert_eq!(peer.stopped(), None, "{leaves:?}");
        }
        Leaves::Aborted => abort.abort(StreamSide::Receive, RequestAbort::WtFlowControl),
    }
    if let Leaves::Ended = leaves {
        peer.end();
    }
    if let Leaves::Aborted | Leaves::Ended = leaves {
        let ended = Pin::new(&mut driver).poll(cx);
        assert_eq!(ended, Poll::Ready(SessionEnd::LocallyClosed), "{leaves:?}");
    }
    drop(driver);
    let stopped = match leaves {
        Leaves::Untaken | Leaves::Waiting => Some(WT_SESSION_GONE),
        Leaves::Aborted => Some(WT_FLOW_CONTROL_ERROR),
        Leaves::Ended => None,
    };
    assert_eq!(peer.stopped(), stopped, "{leaves:?}");
    let [_, _, writing, _] = WOKEN.get();
    if stopped.is_some() {
        assert_eq!(writing, 1, "{leaves:?}");
    }
}

#[test]
fn the_stream_of_a_closed_session_is_let_go_of_outside_the_state_of_the_session() {
    for leaves in [
        Leaves::Untaken,
        Leaves::Waiting,
        Leaves::Aborted,
        Leaves::Ended,
    ] {
        assert_leaves_outside_the_state(leaves);
    }
}
