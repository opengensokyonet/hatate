//! A declared session whose final response can no longer be written or read:
//! what waits for its establishment ends at once, and the application still
//! ends the session.
use super::super::{Rig, SUCCESS, grant};
use crate::common::{
    End, Locals, SERVER_CONTROL, Wt, WtSession, complete, connect, poll, receive, response, send,
};
use bytes::Bytes;
use hatate_connection::{
    Client, HeadersFrame, ReadRequestStreamError, WriteRequestStreamError,
    quic::{DatagramLayer as _, StopSending as _},
    test_support::{MemoryBidirectionalStream, MemoryWriteError, memory_layers},
};
use hatate_connection_datagram::SendHttpDatagramError;
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    ReadResponseError, ResponseHeaders, Session, SessionState, SharedSession, StreamError,
    StreamsEndedError, WebTransportConnection, WriteResponseError,
};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_web_transport::WT_SESSION_GONE;
use nitori_codec::EncodeInto as _;
use nitori_io::prelude::*;
use std::{
    cell::RefCell,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

const CODE: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;

thread_local! {
    /// Whether nothing borrows the connection under test.
    static FREE: RefCell<Option<Box<dyn Fn() -> bool>>> = const { RefCell::new(None) };
}

/// The waker of a task that uses the connection as soon as it is woken.
#[derive(Default)]
struct AtOnce(AtomicBool);

impl Wake for AtOnce {
    fn wake(self: Arc<Self>) {
        FREE.with_borrow(|free| assert!(free.as_ref().expect("a connection")()));
        self.0.store(true, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Early {
    /// Every task that waits for the session was woken and told that it ended.
    Ended,
    /// None was woken.
    Waits,
}

/// What `act` makes of the tasks that wait for the session of `streams`:
/// for a datagram, for a stream of either kind and for a reply. `drive` polls
/// the driver of the connection, and is not called after `act`.
fn early<S: WebTransportConnection>(
    streams: &SharedSession<S>,
    drive: impl Fn(),
    act: impl FnOnce(),
) -> Early {
    let mut opened = {
        let mut open = pin!(streams.open_bidirectional());
        let Poll::Ready(opened) = poll(open.as_mut()) else {
            panic!("the peer gives credit for streams")
        };
        opened.unwrap()
    };
    drive();
    let signals: [Arc<AtOnce>; 4] = Default::default();
    let wakers = signals.each_ref().map(|signal| Waker::from(signal.clone()));
    let [mut one, mut two, mut three, mut four] = wakers.each_ref().map(Context::from_waker);
    let mut receiver = streams.datagram_receiver().clone();
    let mut datagram = pin!(receive(&mut receiver));
    let mut uni = pin!(streams.accept_unidirectional());
    let mut bi = pin!(streams.accept_bidirectional());
    let mut buffer = Vec::new();
    let mut reply = pin!(opened.receive.read_unpin(&mut buffer));
    assert!(datagram.as_mut().poll(&mut one).is_pending());
    assert!(uni.as_mut().poll(&mut two).is_pending());
    assert!(bi.as_mut().poll(&mut three).is_pending());
    assert!(reply.as_mut().poll(&mut four).is_pending());
    act();
    let woken = signals
        .each_ref()
        .map(|signal| signal.0.load(Ordering::Relaxed));
    if woken == [false; 4] {
        assert!(poll(datagram).is_pending());
        assert!(poll(uni).is_pending());
        assert!(poll(bi).is_pending());
        assert!(poll(reply).is_pending());
        return Early::Waits;
    }
    assert_eq!(woken, [true; 4], "datagram, uni, bi, reply");
    assert_eq!(poll(datagram), Poll::Ready(Ok(None)));
    assert!(matches!(poll(uni), Poll::Ready(Err(StreamsEndedError))));
    assert!(matches!(poll(bi), Poll::Ready(Err(StreamsEndedError))));
    assert!(matches!(
        poll(reply),
        Poll::Ready(Err(StreamError::Ended { .. }))
    ));
    let sent = send(&mut streams.datagram_sender().clone(), Bytes::new());
    assert!(matches!(sent, Err(SendHttpDatagramError::SendSideClosed)));
    Early::Ended
}

fn at_server(rig: &mut Rig, act: impl FnOnce(&mut Rig)) -> Early {
    let driver = rig.driver.clone();
    let observed = driver.clone();
    FREE.set(Some(Box::new(move || observed.try_borrow_mut().is_ok())));
    rig.peer
        .send_datagram(Bytes::from_static(b"\x00early"))
        .unwrap();
    let streams = rig.session.share();
    early(
        &streams,
        || assert!(poll(Pin::new(&mut *driver.borrow_mut())).is_pending()),
        || act(rig),
    )
}

/// A client that sent its request to a bare server.
struct AtClient {
    client: End<Wt>,
    session: WtSession<Client>,
    stream: MemoryBidirectionalStream,
}

impl AtClient {
    /// The server has written `response`, and the application read as much of
    /// it as there was, before the declaration.
    fn declared(response: &[u8]) -> Self {
        let (layer, peer) = memory_layers();
        let client = End::<Wt>::new(layer, Role::Client, Locals::default().list());
        let observed = client.shared.clone();
        FREE.set(Some(Box::new(move || observed.try_borrow_mut().is_ok())));
        peer.open_unidirectional().write(&SERVER_CONTROL);
        complete(&[&client], client.handle.peer_settings(|_| ())).unwrap();
        let mut request = complete(&[&client], client.handle.open_request()).unwrap();
        complete(
            &[&client],
            HeadersFrame(connect("/session"))
                .encode_into(request.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let stream = peer.accept_bidirectional().unwrap();
        stream.send.write(response);
        assert!(
            poll(pin!(
                request
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
            ))
            .is_pending()
        );
        peer.send_datagram(Bytes::from_static(b"\x00early"))
            .unwrap();
        Self {
            client,
            session: Session::declare(request).unwrap(),
            stream,
        }
    }

    fn early(
        &mut self,
        act: impl FnOnce(&mut WtSession<Client>, &MemoryBidirectionalStream),
    ) -> Early {
        let Self {
            client,
            session,
            stream,
        } = self;
        let streams = session.share();
        early(&streams, || client.poll_driver(), || act(session, stream))
    }
}

/// When the peer stops the stream of a head.
#[derive(Clone, Copy, Debug)]
enum Stopped {
    BeforeTheWrite,
    After(usize),
}

#[test]
fn a_head_that_the_peer_stopped_ends_the_early_waits() {
    fn assert_stopped<T>(written: Poll<Result<T, WriteResponseError<MemoryWriteError>>>) {
        let Poll::Ready(Err(WriteResponseError::Write {
            source: WriteRequestStreamError::Stream { source },
        })) = written
        else {
            panic!("the peer stopped the response")
        };
        assert_eq!(source.source, MemoryWriteError::Stopped { code: CODE });
    }

    for status in [103, 200] {
        for stopped in [
            Stopped::BeforeTheWrite,
            Stopped::After(0),
            Stopped::After(2),
        ] {
            let mut rig = Rig::declared();
            let ended = at_server(&mut rig, |rig| match stopped {
                Stopped::BeforeTheWrite => {
                    rig.window.borrow_mut().remaining = SUCCESS.len();
                    rig.received.stop_sending(CODE);
                    assert_stopped(poll(pin!(rig.session.write_response(response(status)))));
                }
                Stopped::After(accepted) => {
                    rig.window.borrow_mut().remaining = accepted;
                    let mut write = pin!(rig.session.write_response(response(status)));
                    assert!(poll(write.as_mut()).is_pending());
                    rig.received.stop_sending(CODE);
                    grant(&rig.window, SUCCESS.len());
                    assert_stopped(poll(write.as_mut()));
                }
            });
            assert_eq!(ended, Early::Ended, "{status} {stopped:?}");
            assert_eq!(rig.session.state(), SessionState::Declared);
            // Later writes tell the same, and the application ends the session.
            assert_stopped(poll(pin!(rig.session.write_response(response(200)))));
            assert_eq!(rig.session.state(), SessionState::Declared);
            pin!(rig.session).abort(CODE).unwrap();
        }
    }
}

#[test]
fn a_head_that_is_dropped_inside_its_frame_ends_the_early_waits() {
    for status in [103, 200] {
        let mut rig = Rig::declared();
        let ended = at_server(&mut rig, |rig| {
            rig.window.borrow_mut().remaining = 2;
            assert!(poll(pin!(rig.session.write_response(response(status)))).is_pending());
        });
        assert_eq!(ended, Early::Ended, "{status}");
        assert_eq!(rig.session.state(), SessionState::Declared);
        // What comes for the session now is not kept.
        let late = rig.peer.open_unidirectional();
        late.write(&[0x40, 0x54, 0, b'u']);
        assert!(poll(Pin::new(&mut *rig.driver.borrow_mut())).is_pending());
        assert_eq!(late.stopped(), Some(WT_SESSION_GONE));
        assert!(matches!(
            poll(pin!(rig.session.write_response(response(200)))),
            Poll::Ready(Err(WriteResponseError::Write {
                source: WriteRequestStreamError::Interrupted
            }))
        ));
        assert_eq!(rig.session.state(), SessionState::Declared);
        pin!(rig.session).abort(CODE).unwrap();
        assert_eq!(rig.received.reset_code(), Some(CODE));
    }
}

#[test]
fn a_head_that_is_dropped_before_its_first_octet_can_be_followed_by_another() {
    for status in [103, 200] {
        let mut rig = Rig::declared();
        let waits = at_server(&mut rig, |rig| {
            assert!(poll(pin!(rig.session.write_response(response(status)))).is_pending());
        });
        assert_eq!(waits, Early::Waits, "{status}");
        rig.window.borrow_mut().remaining = SUCCESS.len();
        assert!(matches!(
            poll(pin!(rig.session.write_response(response(200)))),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rig.session.state(), SessionState::Established);
        assert_eq!(
            poll(pin!(receive(&mut rig.session.datagram_receiver().clone()))),
            Poll::Ready(Ok(Some(Bytes::from_static(b"early"))))
        );
    }
}

#[test]
fn a_read_that_is_dropped_inside_a_response_ends_the_early_waits() {
    // Inside the head of the frame, before and after the section prefix.
    for begun in 1..SUCCESS.len() {
        let mut at = AtClient::declared(&[]);
        let ended = at.early(|session, stream| {
            stream.send.write(&SUCCESS[..begun]);
            assert!(poll(pin!(session.read_response::<ResponseHeaders>())).is_pending());
        });
        assert_eq!(ended, Early::Ended, "{begun}");
        assert_eq!(at.session.state(), SessionState::Declared);
        at.stream.send.write(&SUCCESS[begun..]);
        assert!(matches!(
            poll(pin!(at.session.read_response::<ResponseHeaders>())),
            Poll::Ready(Err(ReadResponseError::Read {
                source: ReadRequestStreamError::Interrupted
            }))
        ));
    }
}

#[test]
fn a_read_that_is_dropped_before_a_response_loses_nothing() {
    let mut at = AtClient::declared(&[]);
    let waits = at.early(|session, _| {
        assert!(poll(pin!(session.read_response::<ResponseHeaders>())).is_pending());
    });
    assert_eq!(waits, Early::Waits);
    at.stream.send.write(SUCCESS);
    let head = poll(pin!(at.session.read_response::<ResponseHeaders>()));
    assert!(matches!(head, Poll::Ready(Ok(_))));
    assert_eq!(at.session.state(), SessionState::Established);
    assert_eq!(
        poll(pin!(receive(&mut at.session.datagram_receiver().clone()))),
        Poll::Ready(Ok(Some(Bytes::from_static(b"early"))))
    );
}

#[test]
fn a_session_declared_after_a_head_was_cut_waits_for_nothing() {
    for begun in 0..SUCCESS.len() {
        let at = AtClient::declared(&SUCCESS[..begun]);
        assert_eq!(at.session.state(), SessionState::Declared);
        at.client.poll_driver();
        let mut receiver = at.session.datagram_receiver().clone();
        let datagram = poll(pin!(receive(&mut receiver)));
        let stream = poll(pin!(at.session.accept_unidirectional()));
        if begun == 0 {
            assert!(datagram.is_pending() && stream.is_pending());
        } else {
            assert_eq!(datagram, Poll::Ready(Ok(None)));
            assert!(matches!(stream, Poll::Ready(Err(StreamsEndedError))));
        }
    }
}
