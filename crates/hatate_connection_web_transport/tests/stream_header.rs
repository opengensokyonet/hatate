//! The stream header while the transport has room for none or a part of it:
//! what the application and the peer ask of the stream comes after it.
mod common;
use common::{EstablishedPair, Signal, complete, poll};
use hatate_connection::{
    quic::{QuicLayer as _, StopSending as _},
    test_support::{MemoryReceiveStream, MemoryWriteError},
};
use hatate_connection_web_transport::{
    AwaitCommitError, Commitment, ResetError, Send, StreamError,
};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_call::Receiver as _;
use nitori_io::{Write, calls::WriteAllError, prelude::*};
use sakuya_var_int::VarInt;
use std::{
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, Waker},
};

const HEADER: [u8; 3] = [0x40, 0x54, 0];
const HEADER_SIZE: VarInt = VarInt::from_u32(3);

type Writer = Send<common::Shared<common::Wt>>;

/// A stream of the client whose transport took `taken` bytes of the header.
struct Opened {
    pair: EstablishedPair,
    send: Writer,
    peer: MemoryReceiveStream,
    seen: Vec<u8>,
}

impl Opened {
    fn new(taken: usize) -> Self {
        let pair = EstablishedPair::new();
        pair.client.layer.limit_next_write(taken);
        let handle = pair.client_session.session.clone();
        let Poll::Ready(Ok(send)) = poll(pin!(handle.open_unidirectional())) else {
            panic!("only stream credit delays an open")
        };
        let peer = pair.server.layer.accept_unidirectional().unwrap();
        let mut opened = Self {
            pair,
            send,
            peer,
            seen: Vec::new(),
        };
        opened.read();
        assert_eq!(opened.seen, HEADER[..taken]);
        opened
    }

    fn read(&mut self) {
        self.seen.extend(self.peer.read_available());
    }

    /// Lets the transport take the rest of the header, a byte at a time.
    fn complete_header(&mut self) {
        while self.seen.len() < HEADER.len() {
            assert_eq!(self.peer.reset_code(), None);
            assert!(!self.peer.finished());
            self.peer.grant_write(1);
            self.pair.client.poll_driver();
            self.read();
        }
        assert_eq!(self.seen, HEADER);
    }

    fn assert_reset(&self, code: ErrorCode) {
        assert_eq!(self.peer.reset_code(), Some(code));
        assert_eq!(self.peer.reliable_size(), Some(HEADER_SIZE));
        assert_eq!(self.peer.final_size(), Some(HEADER_SIZE));
    }
}

fn app_code(value: u32) -> StreamErrorCode {
    StreamErrorCode::new(value)
}

#[test]
fn a_write_waits_for_the_header_and_is_woken_after_it() {
    for taken in 0..3 {
        let mut opened = Opened::new(taken);
        let signal = Arc::new(Signal::default());
        {
            let mut write = pin!(Pin::new(&mut opened.send).write_all(b"data".as_slice(), ()));
            assert!(signal.poll(write.as_mut()).is_pending());
            // Room for more than the header: the data must not take it.
            opened.peer.grant_write(HEADER.len() - taken + 2);
            assert!(signal.poll(write.as_mut()).is_pending());
            assert!(opened.peer.read_available().is_empty());
            signal.take();
            opened.pair.client.poll_driver();
            assert!(signal.take());
            assert!(signal.poll(write.as_mut()).is_pending());
            opened.peer.grant_write(2);
            assert!(signal.take());
            assert!(matches!(signal.poll(write), Poll::Ready(Ok(()))));
        }
        opened.read();
        assert_eq!(opened.seen, [&HEADER[..], b"data"].concat());
    }
}

#[test]
fn an_empty_write_does_not_wait_for_the_header() {
    let mut opened = Opened::new(1);
    let view = Pin::new(&mut opened.send).view();
    let written = <Writer as Write<()>>::poll_write(
        pin!(view),
        &mut Context::from_waker(Waker::noop()),
        &mut b"".as_slice(),
        &(),
    );
    assert!(matches!(written, Poll::Ready(Ok(None))));
    opened.complete_header();
}

#[test]
fn a_finish_follows_the_header() {
    for taken in 0..3 {
        for held in [true, false] {
            let mut opened = Opened::new(taken);
            opened.send.finish().unwrap();
            opened.send.finish().unwrap();
            if held {
                let signal = Arc::new(Signal::default());
                let mut peer = opened.peer.clone();
                let pair = &opened.pair;
                {
                    let mut commit = pin!(opened.send.all_data_committed());
                    assert!(signal.poll(commit.as_mut()).is_pending());
                    peer.grant_write(HEADER.len());
                    pair.client.poll_driver();
                    assert!(peer.finished());
                    assert!(signal.poll(commit.as_mut()).is_pending());
                    signal.take();
                    assert!(peer.acknowledge_fin());
                    assert!(signal.take());
                    assert!(matches!(
                        signal.poll(commit),
                        Poll::Ready(Ok(Commitment::Fin))
                    ));
                }
                peer.stop_sending(ErrorCode::H3_NO_ERROR);
                opened.read();
                assert_eq!(opened.seen, HEADER);
            } else {
                let Opened {
                    pair,
                    send,
                    peer,
                    mut seen,
                } = opened;
                drop(send);
                pair.client.poll_driver();
                assert_eq!(peer.sending_handles(), 1);
                peer.grant_write(HEADER.len());
                pair.client.poll_driver();
                seen.extend(peer.read_available());
                assert_eq!(seen, HEADER);
                assert!(peer.finished());
                // The driver observes the FIN like any other.
                assert_eq!(peer.sending_handles(), 1);
                assert!(peer.acknowledge_fin());
                pair.client.poll_driver();
                assert_eq!(peer.sending_handles(), 0);
            }
        }
    }
}

#[test]
fn a_reset_follows_the_header_and_cannot_keep_data_that_was_not_written() {
    for taken in 0..3 {
        for finish_first in [false, true] {
            let mut opened = Opened::new(taken);
            if finish_first {
                opened.send.finish().unwrap();
            }
            assert!(matches!(
                opened.send.reset_at(app_code(7), VarInt::from_u32(1)),
                Err(ResetError::Unwritten)
            ));
            opened.send.reset_at(app_code(8), VarInt::ZERO).unwrap();
            opened.send.reset_at(app_code(9), VarInt::ZERO).unwrap();
            // The reset is final: a finish does not replace it.
            opened.send.finish().unwrap();
            let signal = Arc::new(Signal::default());
            let peer = opened.peer.clone();
            {
                let mut commit = pin!(opened.send.all_data_committed());
                assert!(signal.poll(commit.as_mut()).is_pending());
                peer.grant_write(HEADER.len());
                opened.pair.client.poll_driver();
                assert!(signal.poll(commit.as_mut()).is_pending());
                signal.take();
                assert!(peer.acknowledge_reset(HEADER_SIZE));
                assert!(signal.take());
                let Poll::Ready(Ok(Commitment::Reset { code, offset })) = signal.poll(commit)
                else {
                    panic!("the reset was acknowledged")
                };
                assert_eq!((code, offset), (app_code(9), VarInt::ZERO));
            }
            opened.read();
            assert_eq!(opened.seen, HEADER);
            opened.assert_reset(app_code(9).http_code());
            drop(opened.send);
            assert_eq!(peer.sending_handles(), 0);
        }
    }
}

#[test]
fn letting_go_of_the_writer_resets_after_the_header() {
    for taken in 0..3 {
        let Opened {
            pair,
            send,
            peer,
            mut seen,
        } = Opened::new(taken);
        drop(send);
        pair.client.poll_driver();
        assert_eq!(peer.reset_code(), None);
        assert_eq!(peer.sending_handles(), 1);
        peer.grant_write(HEADER.len());
        pair.client.poll_driver();
        seen.extend(peer.read_available());
        assert_eq!(seen, HEADER);
        assert_eq!(peer.reset_code(), Some(app_code(0).http_code()));
        assert_eq!(peer.reliable_size(), Some(HEADER_SIZE));
        assert_eq!(peer.sending_handles(), 0);
    }
}

#[test]
fn a_writer_that_is_dropped_after_its_reset_leaves_nothing_of_the_stream() {
    let mut opened = Opened::new(1);
    opened.send.reset_at(app_code(8), VarInt::ZERO).unwrap();
    opened.complete_header();
    opened.assert_reset(app_code(8).http_code());
    // The session needs its handle no more.
    assert_eq!(opened.peer.sending_handles(), 1);
    drop(opened.send);
    assert_eq!(opened.peer.sending_handles(), 0);
}

#[test]
fn a_reset_before_the_header_lets_go_of_a_write_that_was_given_up() {
    let mut opened = Opened::new(1);
    let signal = Arc::new(Signal::default());
    {
        let mut write = pin!(Pin::new(&mut opened.send).write_all(b"data".as_slice(), ()));
        assert!(signal.poll(write.as_mut()).is_pending());
    }
    opened.send.reset_at(app_code(8), VarInt::ZERO).unwrap();
    assert_eq!(Arc::strong_count(&signal), 1);
    opened.complete_header();
    assert!(!signal.take());
}

#[test]
fn a_wait_that_ends_with_the_session_leaves_no_waker_to_the_transport() {
    for (taken, waited) in [(1, false), (3, false), (3, true)] {
        let mut opened = Opened::new(taken);
        opened.send.finish().unwrap();
        let signal = Arc::new(Signal::default());
        let mut commit = pin!(opened.send.all_data_committed());
        if waited {
            assert!(signal.poll(commit.as_mut()).is_pending());
        }
        pin!(opened.pair.client_session)
            .writer
            .abort(ErrorCode::H3_REQUEST_CANCELLED)
            .unwrap();
        signal.take();
        assert!(matches!(
            signal.poll(commit.as_mut()),
            Poll::Ready(Err(AwaitCommitError::Ended { .. }))
        ));
        assert_eq!(Arc::strong_count(&signal), 1, "{taken} {waited}");
    }
}

#[test]
fn a_stop_is_answered_after_the_header_and_only_then_seen() {
    enum Asked {
        Nothing,
        Finish,
        Reset,
    }
    for taken in 0..3 {
        for asked in [Asked::Nothing, Asked::Finish, Asked::Reset] {
            let mut opened = Opened::new(taken);
            let stop = app_code(94);
            opened.peer.stop_sending(stop.http_code());
            opened.pair.client.poll_driver();
            match asked {
                Asked::Nothing => {
                    let signal = Arc::new(Signal::default());
                    let mut write =
                        pin!(Pin::new(&mut opened.send).write_all(b"data".as_slice(), ()));
                    assert!(signal.poll(write.as_mut()).is_pending());
                    opened.peer.grant_write(HEADER.len());
                    signal.take();
                    opened.pair.client.poll_driver();
                    assert!(signal.take());
                    let Poll::Ready(Err(error)) = signal.poll(write) else {
                        panic!("the peer stopped the stream")
                    };
                    let WriteAllError::Receiver { source, .. } = error else {
                        panic!("the write itself fails")
                    };
                    assert_eq!(source.application_code(), Some(stop));
                }
                Asked::Finish | Asked::Reset => {
                    if let Asked::Finish = asked {
                        opened.send.finish().unwrap();
                    } else {
                        opened.send.reset_at(app_code(1), VarInt::ZERO).unwrap();
                    }
                    opened.peer.grant_write(HEADER.len());
                    opened.pair.client.poll_driver();
                    assert!(opened.peer.acknowledge_reset(HEADER_SIZE));
                    let end = complete(&[&opened.pair.client], opened.send.all_data_committed());
                    match asked {
                        Asked::Finish => {
                            assert!(matches!(end, Err(AwaitCommitError::Replaced { .. })));
                        }
                        // The transport reset first, with the code of the stop.
                        _ => assert!(matches!(
                            end,
                            Ok(Commitment::Reset { code, .. }) if code == stop
                        )),
                    }
                }
            }
            opened.read();
            assert_eq!(opened.seen, HEADER);
            opened.assert_reset(stop.http_code());
        }
    }
}

#[test]
fn the_end_of_the_session_resets_after_the_header_whatever_was_asked_for() {
    enum Asked {
        Write,
        Commit,
        Reset,
        LetGo,
    }
    for asked in [Asked::Write, Asked::Commit, Asked::Reset, Asked::LetGo] {
        let Opened {
            pair,
            send,
            peer,
            mut seen,
        } = Opened::new(1);
        let EstablishedPair {
            client,
            client_session,
            server: _server,
            server_session: _server_session,
        } = pair;
        let end_session = || {
            pin!(client_session)
                .writer
                .abort(ErrorCode::H3_REQUEST_CANCELLED)
                .unwrap();
        };
        let signal = Arc::new(Signal::default());
        let mut send = Some(send);
        match asked {
            Asked::Write => {
                let send = send.as_mut().unwrap();
                let mut write = pin!(Pin::new(send).write_all(b"data".as_slice(), ()));
                assert!(signal.poll(write.as_mut()).is_pending());
                end_session();
                assert!(signal.take());
                assert!(matches!(
                    signal.poll(write),
                    Poll::Ready(Err(WriteAllError::Receiver {
                        source: StreamError::Ended { .. },
                        ..
                    }))
                ));
            }
            Asked::Commit => {
                let send = send.as_mut().unwrap();
                send.finish().unwrap();
                let mut commit = pin!(send.all_data_committed());
                assert!(signal.poll(commit.as_mut()).is_pending());
                end_session();
                assert!(signal.take());
                assert!(matches!(
                    signal.poll(commit),
                    Poll::Ready(Err(AwaitCommitError::Ended { .. }))
                ));
            }
            Asked::Reset => {
                send.as_mut()
                    .unwrap()
                    .reset_at(app_code(5), VarInt::ZERO)
                    .unwrap();
                end_session();
            }
            Asked::LetGo => {
                send = None;
                end_session();
            }
        }
        assert_eq!(peer.reset_code(), None);
        // The rest does not need the session, nor the application.
        drop(send);
        client.poll_driver();
        assert_eq!(peer.sending_handles(), 1);
        peer.grant_write(HEADER.len());
        client.poll_driver();
        seen.extend(peer.read_available());
        assert_eq!(seen, HEADER);
        assert_eq!(peer.reset_code(), Some(WT_SESSION_GONE));
        assert_eq!(peer.reliable_size(), Some(HEADER_SIZE));
        assert_eq!(peer.sending_handles(), 0);
    }
}

#[test]
fn the_end_of_the_layer_lets_go_of_the_header_and_wakes_the_application() {
    for reject in [false, true] {
        let mut opened = Opened::new(1);
        let signal = Arc::new(Signal::default());
        {
            let mut write = pin!(Pin::new(&mut opened.send).write_all(b"data".as_slice(), ()));
            assert!(signal.poll(write.as_mut()).is_pending());
            if reject {
                opened.pair.client.layer.reject_zero_rtt();
            } else {
                opened.pair.server.layer.close(ErrorCode::H3_NO_ERROR);
            }
            opened.pair.client.poll_driver();
            assert!(signal.take());
            let Poll::Ready(Err(WriteAllError::Receiver { source, .. })) = signal.poll(write)
            else {
                panic!("the layer ended")
            };
            assert!(matches!(
                source,
                StreamError::Ended { .. }
                    | StreamError::Stream {
                        source: MemoryWriteError::LayerClosed
                    }
            ));
        }
        drop(opened.send);
        assert_eq!(opened.peer.sending_handles(), 0);
    }
}

#[test]
fn several_headers_wait_at_once_and_each_wake_reaches_its_own() {
    let pair = EstablishedPair::new();
    let handle = pair.client_session.session.clone();
    let mut streams = Vec::new();
    for taken in 0..3 {
        pair.client.layer.limit_next_write(taken);
        let send = complete(&[&pair.client], handle.open_unidirectional()).unwrap();
        streams.push((send, pair.server.layer.accept_unidirectional().unwrap()));
    }
    pair.client.poll_driver();
    for index in [1, 2, 0] {
        let (_, peer) = &streams[index];
        peer.grant_write(HEADER.len());
        pair.client.poll_driver();
        assert_eq!(peer.read_available(), HEADER);
    }
    for (send, _) in &mut streams {
        send.finish().unwrap();
    }
    assert!(streams.iter().all(|(_, peer)| peer.finished()));
}

#[test]
fn the_driver_goes_on_with_a_header_when_the_transport_wakes_it() {
    for change_waker in [false, true] {
        let pair = EstablishedPair::new();
        let handle = pair.client_session.session.clone();
        let drive = |signal: &Arc<Signal>| {
            let mut driver = pair.client.shared.borrow_mut();
            assert!(signal.poll(Pin::new(&mut *driver)).is_pending());
        };
        let first = Arc::new(Signal::default());
        drive(&first);
        first.take();
        pair.client.layer.limit_next_write(1);
        let _send = {
            let Poll::Ready(Ok(send)) = poll(pin!(handle.open_unidirectional())) else {
                panic!("only stream credit delays an open")
            };
            send
        };
        let peer = pair.server.layer.accept_unidirectional().unwrap();
        // The driver learns of the header though it did not write yet.
        assert!(first.take());
        drive(&first);
        assert!(!first.take());
        let current = if change_waker {
            let second = Arc::new(Signal::default());
            drive(&second);
            second
        } else {
            first
        };
        for expected in [&HEADER[..2], &HEADER[2..]] {
            peer.grant_write(1);
            assert!(current.take());
            drive(&current);
            assert!(!current.take());
            assert!(expected.ends_with(&peer.read_available()));
        }
        assert_eq!(peer.reset_code(), None);
    }
}

#[test]
fn the_driver_writes_a_header_that_joins_one_that_waits() {
    let pair = EstablishedPair::new();
    let handle = pair.client_session.session.clone();
    let signal = Arc::new(Signal::default());
    let drive = || {
        let mut driver = pair.client.shared.borrow_mut();
        assert!(signal.poll(Pin::new(&mut *driver)).is_pending());
    };
    let open = || {
        pair.client.layer.limit_next_write(1);
        let Poll::Ready(Ok(send)) = poll(pin!(handle.open_unidirectional())) else {
            panic!("only stream credit delays an open")
        };
        (send, pair.server.layer.accept_unidirectional().unwrap())
    };
    let (_first, waits) = open();
    drive();
    signal.take();
    let (_second, peer) = open();
    // The transport has no waker of the driver for the second one yet.
    peer.grant_write(HEADER.len());
    assert!(signal.take());
    drive();
    assert_eq!(peer.read_available(), HEADER);
    assert_eq!(waits.read_available(), HEADER[..1]);
    waits.grant_write(HEADER.len());
    assert!(signal.take());
    drive();
    assert_eq!(waits.read_available(), HEADER[1..]);
}

#[test]
fn an_idle_writer_observes_stop_before_acknowledgement_and_only_wakes_the_last_task() {
    for taken in 0..=HEADER.len() {
        let Opened {
            pair,
            mut send,
            mut peer,
            ..
        } = Opened::new(taken);
        let first = Arc::new(Signal::default());
        let last = Arc::new(Signal::default());
        let mut stopped = pin!(send.stopped());
        assert!(first.poll(stopped.as_mut()).is_pending());
        assert!(last.poll(stopped.as_mut()).is_pending());
        assert_eq!(Arc::strong_count(&first), 1);
        if taken < HEADER.len() {
            assert_eq!(peer.observations(), 0);
            peer.grant_write(HEADER.len());
            pair.client.poll_driver();
            assert!(last.take());
            assert!(last.poll(stopped.as_mut()).is_pending());
        }
        assert!(peer.observations() > 0);
        let expected = app_code(u32::MAX);
        peer.stop_sending(expected.http_code());
        assert!(!first.take());
        assert!(last.take());
        assert!(matches!(last.poll(stopped), Poll::Ready(Ok(code)) if code == expected));
        assert_eq!(Arc::strong_count(&last), 1);
    }
}

#[test]
fn cancelling_stop_observation_keeps_the_writer_open() {
    let Opened {
        pair,
        mut send,
        peer,
        ..
    } = Opened::new(1);
    let signal = Arc::new(Signal::default());
    for _ in 0..2 {
        assert!(signal.poll(pin!(send.stopped())).is_pending());
        assert_eq!(Arc::strong_count(&signal), 1);
        peer.grant_write(10);
        pair.client.poll_driver();
        assert!(!signal.take());
    }
    complete(&[&pair.client], send.write_all_unpin(&b"ok"[..], ())).unwrap();
    send.finish().unwrap();
    assert!(matches!(
        poll(pin!(send.stopped())),
        Poll::Ready(Err(
            hatate_connection_web_transport::StoppedError::LocallyEnded
        ))
    ));
    assert_eq!(peer.read_available(), [&HEADER[1..], b"ok"].concat());
    assert!(peer.acknowledge_fin());
    assert_eq!(
        complete(&[&pair.client], send.all_data_committed()).unwrap(),
        Commitment::Fin
    );
}

#[test]
fn stop_observation_keeps_unmapped_peer_codes_and_distinguishes_shutdown() {
    use hatate_connection_web_transport::StoppedError;
    for taken in [1, HEADER.len()] {
        let Opened {
            mut pair, mut send, ..
        } = Opened::new(taken);
        let signal = Arc::new(Signal::default());
        let mut wait = pin!(send.stopped());
        assert!(signal.poll(wait.as_mut()).is_pending());
        pair.client_session
            .writer
            .abort(ErrorCode::H3_REQUEST_CANCELLED)
            .unwrap();
        assert!(signal.take());
        assert!(matches!(
            signal.poll(wait),
            Poll::Ready(Err(StoppedError::Stream {
                source: StreamError::Ended { .. }
            }))
        ));

        let Opened { pair, mut send, .. } = Opened::new(taken);
        let mut wait = pin!(send.stopped());
        assert!(signal.poll(wait.as_mut()).is_pending());
        pair.server.layer.close(ErrorCode::H3_NO_ERROR);
        pair.client.poll_driver();
        assert!(signal.take());
        assert!(matches!(
            signal.poll(wait),
            Poll::Ready(Err(StoppedError::LayerEnded { .. }))
        ));
    }
    let Opened {
        pair: _pair,
        mut send,
        mut peer,
        ..
    } = Opened::new(HEADER.len());
    peer.stop_sending(ErrorCode::H3_MESSAGE_ERROR);
    assert!(matches!(
        poll(pin!(send.stopped())),
        Poll::Ready(Err(StoppedError::Stream {
            source: StreamError::Peer {
                code: ErrorCode::H3_MESSAGE_ERROR,
                source: MemoryWriteError::Stopped {
                    code: ErrorCode::H3_MESSAGE_ERROR
                }
            }
        }))
    ));
}

#[test]
fn an_idle_reply_direction_observes_stop_without_a_header() {
    let pair = EstablishedPair::new();
    let ends = [&pair.client, &pair.server];
    let mut local = complete(&ends, pair.client_session.session.open_bidirectional()).unwrap();
    let mut remote = complete(&ends, pair.server_session.session.accept_bidirectional()).unwrap();
    let signal = Arc::new(Signal::default());
    let mut wait = pin!(remote.send.stopped());
    assert!(signal.poll(wait.as_mut()).is_pending());
    local.receive.stop_sending(app_code(1234)).unwrap();
    assert!(signal.take());
    assert!(matches!(signal.poll(wait), Poll::Ready(Ok(code)) if code == app_code(1234)));
}
