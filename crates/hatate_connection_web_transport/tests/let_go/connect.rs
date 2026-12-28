//! The same for the tasks that wait in the QUIC layer on the CONNECT stream:
//! the layer wakes them from the very call that ends the stream, which comes
//! after the borrow of the state of the session.
use std::{
    cell::RefCell,
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
    rc::Rc,
    sync::Arc,
    task::Poll,
};

use hatate_connection::{
    Client, ConnectionHandle, Data, HeadersFrame, RequestStreamFrame, Server, SharedConnection,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    ResponseHeaders, RunningSession, Session, SessionEnd, SessionEvent,
};
use hatate_wire::error_code::ErrorCode;
use iku_web_transport::{ApplicationErrorMessage, CloseSession};
use nitori_call::DirectAccess;
use nitori_codec::EncodeInto as _;
use nitori_io::{ReadChunkHostExt as _, prelude::*};

use super::{
    BORROW, GONE, Owner, Probe, TASK, WOKEN,
    common::{
        self, End, Request, Wt, capsule, complete, connect, default_pair, poll, response, settle,
    },
    reset, run,
    session::{BORROWED, Connection, DRIVING, Noting, READING},
    wait,
};

const WRITING: usize = 2;

/// A session of a client whose side of the CONNECT stream takes few bytes.
/// The peer writes the bytes of its side itself.
struct Case {
    client: End<Wt>,
    server: End<Wt>,
    request: Request<Wt, Server>,
    session: RunningSession<Connection, Client, Noting>,
}

impl Case {
    fn new() -> Self {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        // The peer resets its side as soon as it is asked to stop.
        server.layer.enable_reliable_replies();
        settle(&client, &server);
        client.layer.limit_next_write(200);
        let handle = ConnectionHandle::new(Connection(client.shared.clone()));
        let mut request = complete(&ends, handle.open_request()).unwrap();
        complete(
            &ends,
            HeadersFrame(connect("/session"))
                .encode_into(request.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let mut accepted = complete(&ends, server.handle.accept_request()).unwrap();
        let head = complete(
            &ends,
            accepted
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        assert!(matches!(head, Ok(Some(RequestStreamFrame::Headers(_)))));
        complete(
            &ends,
            HeadersFrame(response(200))
                .encode_into(accepted.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let session = Session::declare(request).unwrap();
        let session = crate::common::running(
            complete(&ends, session.read_response_with::<ResponseHeaders, _>())
                .unwrap()
                .handshake,
        );
        let shared = client.shared.clone();
        BORROW.set(Some(Rc::new(move || {
            assert!(!BORROWED.get(), "the state of the session is borrowed");
            SharedConnection::with(&shared, |_| ());
        })));
        Self {
            session,
            client,
            server,
            request: accepted,
        }
    }
}

/// What ends the session while a task waits to write.
#[derive(Clone, Copy, Debug)]
enum Ends {
    /// The peer finishes its side.
    Finish,
    /// The peer resets its side.
    Reset,
    /// The application drops the driver.
    Driver,
    /// The application gives up the write.
    Write,
}

#[test]
fn the_end_of_a_session_wakes_a_blocked_capsule_outside_its_state() {
    for ends in [Ends::Finish, Ends::Reset, Ends::Driver, Ends::Write] {
        let Case {
            client,
            server,
            request,
            session,
        } = Case::new();
        let RunningSession {
            mut driver,
            mut writer,
            ..
        } = session;
        let mut writing = Box::pin(async move { while writer.request_drain().await.is_ok() {} });
        wait(WRITING, writing.as_mut());
        // The task is woken from below the session.
        reset();
        match ends {
            Ends::Finish | Ends::Reset => {
                if let Ends::Finish = ends {
                    request
                        .send
                        .take::<hatate_connection::Http>()
                        .value
                        .finish()
                        .unwrap();
                } else {
                    request
                        .send
                        .take::<hatate_connection::Http>()
                        .value
                        .reset(ErrorCode::H3_REQUEST_CANCELLED);
                }
                settle(&client, &server);
                assert!(poll(pin!(&mut driver)).is_ready());
            }
            Ends::Driver => drop(driver),
            Ends::Write => drop(writing),
        }
        let woken = WOKEN.get()[WRITING];
        assert_ne!(woken, 0, "{ends:?}");
        if let Ends::Write = ends {
            // By the layer and the connection, and not by the session.
            assert_eq!(woken, 2);
        }
    }
}

#[test]
fn stopping_the_connect_stream_wakes_a_read_outside_the_state_of_the_session() {
    let Case {
        client,
        server,
        mut request,
        mut session,
    } = Case::new();
    let ends = [&client, &server];
    let wire = capsule(5, b"abc");
    let (first, _) = wire.split_at(wire.len() - 2);
    // A DATA frame that is longer than what came of it.
    complete(
        &ends,
        Data(DirectAccess(first)).encode_into(request.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert!(poll(pin!(&mut session.driver)).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut value))) =
        poll(pin!(session.reader.next_event()))
    else {
        panic!("the capsule arrived");
    };
    complete(&ends, value.payload.read_chunk_unpin(NonZeroUsize::MIN)).unwrap();
    let mut reading = pin!(value.payload.read_chunk_unpin(NonZeroUsize::MIN));
    wait(READING, reading.as_mut());
    wait(DRIVING, pin!(&mut session.driver));
    reset();
    session
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_ne!(WOKEN.get()[READING], 0);
    assert_eq!(
        poll(pin!(&mut session.driver)),
        Poll::Ready(SessionEnd::Aborted {
            code: ErrorCode::H3_REQUEST_CANCELLED
        })
    );
}

#[test]
fn an_abort_wakes_a_blocked_data_stream_outside_the_state_of_the_session() {
    let Case {
        client, session, ..
    } = &mut Case::new();
    client.layer.limit_next_write(3);
    let Poll::Ready(Ok(mut stream)) = poll(pin!(session.session.open_unidirectional())) else {
        panic!("the peer allows the stream");
    };
    let mut writing = pin!(Pin::new(&mut stream).write_all(b"data".as_slice(), ()));
    wait(WRITING, writing.as_mut());
    reset();
    session
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_ne!(WOKEN.get()[WRITING], 0);
}

/// Reads what the session writes on the CONNECT stream, until it ends.
async fn read_to_end(receive: &mut common::Reader<Wt, Server>) -> Result<(), ()> {
    loop {
        let frame = receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await;
        let Some(frame) = frame.map_err(drop)? else {
            return Ok(());
        };
        let RequestStreamFrame::Data(mut payload) = frame else {
            panic!("the session writes DATA");
        };
        let mut body = Vec::new();
        let read = Pin::new(&mut payload).read_to_end(&mut body).await;
        read.map_err(drop)?;
    }
}

/// How the application ends the session.
#[derive(Clone, Copy, Debug)]
enum Closes {
    Finish,
    Close,
}

/// Has a task of this thread read the side of the peer to its end. It runs in
/// each wake, there and then: `first` each time, and `last` at the end.
fn read_there_and_then(
    request: Request<Wt, Server>,
    first: impl Fn() + 'static,
    last: impl FnOnce() + 'static,
) {
    let mut receive = request.receive;
    let mut reading = Box::pin(async move {
        read_to_end(&mut receive).await.unwrap();
        last();
    });
    GONE.set(false);
    TASK.set(Some(Box::pin(std::future::poll_fn(move |cx| {
        first();
        reading.as_mut().poll(cx)
    }))));
    run(Arc::new(Owner { runs: true }));
    assert!(!GONE.get(), "the peer reads");
}

#[test]
fn the_end_of_the_connect_stream_wakes_a_task_outside_the_state_of_the_session() {
    for closes in [Closes::Finish, Closes::Close] {
        let Case {
            client: _client,
            server: _server,
            request,
            mut session,
        } = Case::new();
        read_there_and_then(request, Probe::borrow, || ());
        match closes {
            Closes::Finish => session.writer.finish().unwrap(),
            Closes::Close => {
                let close = CloseSession::new(7, ApplicationErrorMessage::default());
                let closed = poll(pin!(session.writer.close(&close)));
                assert!(matches!(closed, Poll::Ready(Ok(()))));
            }
        }
        assert!(GONE.get(), "{closes:?}: the peer read the end");
        assert_eq!(
            poll(pin!(&mut session.driver)),
            Poll::Ready(SessionEnd::LocallyClosed)
        );
    }
}

#[test]
fn a_driver_that_is_dropped_while_the_connect_stream_finishes_does_not_reset_it() {
    for closes in [Closes::Finish, Closes::Close] {
        let Case {
            client: _client,
            server: _server,
            request,
            session,
        } = Case::new();
        let RunningSession {
            driver,
            mut reader,
            mut writer,
            ..
        } = session;
        BORROW.set(None);
        let reading = Rc::new(RefCell::new(Box::pin(async move {
            let ended = reader.next_event().await;
            assert!(ended.is_err());
        })));
        let waiting = reading.clone();
        read_there_and_then(
            request,
            || (),
            move || {
                drop(driver);
                // The stream is still being finished.
                wait(READING, waiting.borrow_mut().as_mut());
                reset();
            },
        );
        match closes {
            Closes::Finish => writer.finish().unwrap(),
            Closes::Close => {
                let close = CloseSession::new(7, ApplicationErrorMessage::default());
                let closed = poll(pin!(writer.close(&close)));
                assert!(matches!(closed, Poll::Ready(Ok(()))));
            }
        }
        assert!(GONE.get(), "{closes:?}: the peer read the end");
        assert_eq!(WOKEN.get()[READING], 1, "{closes:?}");
        assert!(poll(reading.borrow_mut().as_mut()).is_ready());
        let ended = writer.abort(ErrorCode::H3_NO_ERROR).unwrap_err();
        assert_eq!(ended.end, SessionEnd::DriverDropped, "{closes:?}");
    }
}

#[test]
fn a_task_that_panics_while_the_connect_stream_finishes_leaves_the_session_ended() {
    let Case {
        client: _client,
        server: _server,
        request,
        mut session,
    } = Case::new();
    BORROW.set(None);
    read_there_and_then(request, || (), || panic!("the task panics"));
    let mut reading = pin!(session.reader.next_event());
    wait(READING, reading.as_mut());
    reset();
    let writer = &mut session.writer;
    let finished = catch_unwind(AssertUnwindSafe(|| writer.finish()));
    assert!(finished.is_err(), "the panic goes on to the caller");
    assert_eq!(WOKEN.get()[READING], 1);
    assert_eq!(
        poll(pin!(&mut session.driver)),
        Poll::Ready(SessionEnd::WriteFailed)
    );
}
