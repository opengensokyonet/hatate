use std::{num::NonZeroUsize, pin::Pin, sync::Arc, task::Poll};

use hatate_connection::{
    quic::{QuicLayer as _, ResetStream as _, StopSending as _},
    test_support::{MemoryBidirectionalStream, MemoryLayer, MemoryReadError, memory_layers},
};
use hatate_connection_web_transport::FinishCapsule as _;
use hatate_wire_web_transport::WT_SESSION_GONE;
use nitori_io::prelude::*;

use super::{
    CloseSessionError, End, ErrorCode, Headers, InactiveSessionError, Live, NextEventError,
    ReceivedClose, RequestDrainError, RequestStreamFrame, Role, Session, SessionEnd, SessionEvent,
    TerminatedSessionError, Wt, bytes, close_session, complete, drive, expect_closed, poll,
    response, sends_no_datagrams, terminated, write_response,
};
use crate::common::{
    self, CLIENT_CONTROL, Locals, Signal, capsule, close_capsule, data_after_head, data_frame,
    drain_capsule, wire_connect,
};

/// A server of [`Wt`] and a bare client, which sent its SETTINGS and an
/// extended CONNECT request: the server declared a session on it, and
/// established it with a 200 response.
struct BareClient {
    server: End<Wt>,
    /// The client's layer.
    peer: MemoryLayer,
    /// The CONNECT stream at the client.
    stream: MemoryBidirectionalStream,
    session: Live<hatate_connection::Server>,
}

impl BareClient {
    fn new() -> Self {
        Self::after_dropped_read(&[])
    }

    /// The server read on after the head of the request, and dropped that read
    /// once it had taken `bytes`, before it declared the session.
    fn after_dropped_read(bytes: &[u8]) -> Self {
        let (peer, layer) = memory_layers();
        let server = End::<Wt>::new(layer, Role::Server, Locals::default().list());
        server.poll_driver();
        let control = peer.open_unidirectional();
        control.write(&CLIENT_CONTROL);
        let stream = peer.open_bidirectional();
        stream.send.write(&wire_connect());
        let mut request = complete(&[&server], server.handle.accept_request()).unwrap();
        let head = complete(
            &[&server],
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        )
        .unwrap();
        assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
        stream.send.write(bytes);
        {
            let read = std::pin::pin!(
                request
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
            );
            server.poll_driver();
            assert!(common::poll(read).is_pending());
        }
        complete(&[&server], server.handle.peer_settings(|_| ())).unwrap();
        let mut session = Session::declare(request).unwrap();
        write_response(&[&server], &mut session, response(200));
        Self {
            server,
            peer,
            stream,
            session: Live::new(session),
        }
    }

    /// The client writes `capsules` in one DATA frame.
    fn send(&self, capsules: &[u8]) {
        self.stream.send.write(&data_frame(capsules));
    }

    /// The next event of the server's session.
    fn next_event(
        &mut self,
    ) -> Result<
        SessionEvent<'_, common::Shared<Wt>, hatate_connection::Server, common::Sync>,
        NextEventError<MemoryReadError>,
    > {
        complete(
            &[&self.server],
            drive(&mut self.session.driver, self.session.reader.next_event()),
        )
    }

    /// The server reset its side of the stream and stopped the client from
    /// sending on it, with H3_MESSAGE_ERROR, and the session is terminated.
    fn assert_reset(&mut self, reason: SessionEnd) {
        assert_eq!(
            self.stream.receive.reset_code(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        assert_eq!(
            self.stream.send.stopped(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        terminated(&[&self.server], &mut self.session, reason);
    }

    /// The server reset its side of the stream with H3_MESSAGE_ERROR, after
    /// it read the client's side to its end, and the session is terminated.
    fn assert_reset_after_end(&mut self) {
        assert_eq!(
            self.stream.receive.reset_code(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        terminated(&[&self.server], &mut self.session, SessionEnd::ReadFailed);
    }

    /// The driver of the closed session waits for the client to end the stream, and
    /// does not ask it to stop, which its transport could answer alone.
    fn assert_waits(&mut self) {
        assert!(poll(Pin::new(&mut self.session.driver)).is_pending());
        assert_eq!(self.stream.send.stopped(), None);
    }
}

#[test]
fn a_close_is_one_data_frame_then_the_end_of_the_stream() {
    let mut bare = BareClient::new();
    complete(
        &[&bare.server],
        drive(
            &mut bare.session.driver,
            bare.session
                .writer
                .close(&close_session(0x0102_0304, "done")),
        ),
    )
    .unwrap();
    let data = data_after_head(&bare.stream.receive.read_available());
    assert_eq!(data, [(0x00, close_capsule(0x0102_0304, b"done"))]);
    assert!(bare.stream.receive.finished());
    bare.assert_waits();
}

#[test]
fn the_driver_of_a_closed_session_returns_once_the_client_ended_the_stream() {
    #[derive(Clone, Copy, Debug)]
    enum Ends {
        Fin,
        Reset,
        Connection,
    }
    for ends in [Ends::Fin, Ends::Reset, Ends::Connection] {
        // Nothing of a frame came, or a part of its head, or its head and more.
        for part in [0, 1, 3] {
            let mut bare = BareClient::new();
            let late = data_frame(&capsule(5, b"late"));
            let (first, rest) = late.split_at(part);
            bare.stream.send.write(first);
            bare.session.cancel_wait();
            bare.session.writer.finish().unwrap();
            let signal = Arc::new(Signal::default());
            assert!(signal.poll(Pin::new(&mut bare.session.driver)).is_pending());
            // The session has ended for the others already.
            terminated(
                &[&bare.server],
                &mut bare.session,
                SessionEnd::LocallyClosed,
            );
            // What still comes is dropped.
            bare.stream.send.write(rest);
            bare.stream.send.write(&[0xff; 100]);
            bare.assert_waits();
            assert!(signal.poll(Pin::new(&mut bare.session.driver)).is_pending());
            let _ = signal.take();
            match ends {
                Ends::Fin => bare.stream.send.end(),
                Ends::Reset => bare.stream.send.reset(ErrorCode::H3_NO_ERROR),
                Ends::Connection => bare.peer.close(ErrorCode::H3_NO_ERROR),
            }
            assert!(signal.take(), "{ends:?}: the driver is woken");
            assert_eq!(
                poll(Pin::new(&mut bare.session.driver)),
                Poll::Ready(SessionEnd::LocallyClosed),
                "{ends:?}"
            );
        }
    }
}

#[test]
fn a_close_after_the_client_ended_the_stream_does_not_wait() {
    let mut bare = BareClient::new();
    bare.session.cancel_wait();
    bare.stream.send.end();
    // The driver has not read the end yet.
    bare.session.writer.finish().unwrap();
    assert_eq!(
        poll(Pin::new(&mut bare.session.driver)),
        Poll::Ready(SessionEnd::LocallyClosed)
    );
}

#[test]
fn a_driver_dropped_after_a_close_stops_the_client() {
    for polled in [false, true] {
        let mut bare = BareClient::new();
        bare.session.writer.finish().unwrap();
        if polled {
            bare.assert_waits();
        }
        let BareClient {
            server: _server,
            peer: _peer,
            stream,
            session,
        } = bare;
        let Live { driver, writer, .. } = session;
        drop(driver);
        assert_eq!(stream.send.stopped(), Some(WT_SESSION_GONE));
        assert!(stream.receive.finished());
        drop(writer);
    }
}

#[test]
fn a_drain_is_one_data_frame() {
    let mut bare = BareClient::new();
    complete(
        &[&bare.server],
        drive(
            &mut bare.session.driver,
            bare.session.writer.request_drain(),
        ),
    )
    .unwrap();
    let data = data_after_head(&bare.stream.receive.read_available());
    assert_eq!(data, [(0x00, drain_capsule())]);
    assert!(!bare.stream.receive.finished());
}

#[test]
fn a_received_close_terminates_the_session_and_is_given_at_the_end_of_the_stream() {
    let mut bare = BareClient::new();
    // The client sends the close, and does not finish its side yet.
    bare.send(&close_capsule(42, b"gone"));
    bare.session.cancel_wait();
    // The session is terminated as soon as it read the close: it finished
    // its side, did not stop the client, and its datagrams are no longer
    // sent.
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.receive.reset_code(), None);
    assert_eq!(bare.stream.send.stopped(), None);
    sends_no_datagrams(&bare.session.sender);
    let reason = TerminatedSessionError {
        end: SessionEnd::PeerClosed,
    };
    assert!(matches!(
        complete(
            &[&bare.server],
            drive(&mut bare.session.driver, bare.session.writer.close(&close_session(1, "")))
        ),
        Err(CloseSessionError::Inactive { source: InactiveSessionError::Terminated { source } }) if source == reason
    ));
    assert_eq!(
        bare.session.writer.abort(ErrorCode::H3_REQUEST_CANCELLED),
        Err(reason)
    );
    // The read that was dropped goes on in the next, which gives the close
    // once the client finished its side.
    bare.session.cancel_wait();
    bare.stream.send.end();
    let close = expect_closed(&[&bare.server], &mut bare.session);
    assert_eq!(close, close_session(42, "gone"));
    assert_eq!(bare.stream.send.stopped(), None);
    terminated(&[&bare.server], &mut bare.session, SessionEnd::PeerClosed);
}

#[test]
fn the_end_of_the_stream_between_capsules_closes_with_code_0() {
    let mut bare = BareClient::new();
    bare.send(&drain_capsule());
    bare.stream.send.end();
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested(_))
    ));
    let Ok(SessionEvent::Closed(close)) = bare.next_event() else {
        panic!("expected the session to end with FIN");
    };
    assert!(matches!(close, ReceivedClose::Fin));
    assert_eq!(close.application_error_code(), 0);
    assert_eq!(close.application_error_message(), "");
    assert!(bare.stream.receive.finished());
}

#[test]
fn capsules_the_session_does_not_interpret_are_given_with_their_value() {
    let mut bare = BareClient::new();
    // One the application reads whole, one it reads in part, one that
    // WebTransport registers and the session does not interpret (PADDING)
    // and one that it does not register (the code point after the last
    // registered) which the application leaves, and one split across DATA
    // frames.
    let mut wire = capsule(0x1234, b"hello");
    wire.extend(capsule(0x29, b"partial"));
    wire.extend(capsule(0x190b_4d38, &[0, 0]));
    wire.extend(capsule(0x190b_4d45, &[0x80, 0, 0, 0x10]));
    bare.send(&wire);
    let split = capsule(0x4242, b"across");
    bare.send(&split[..2]);
    bare.send(&split[2..5]);
    bare.send(&split[5..]);
    bare.send(&drain_capsule());

    let server = &bare.server;
    let mut read_value = |length: usize| {
        let event = complete(
            &[server],
            drive(&mut bare.session.driver, bare.session.reader.next_event()),
        );
        let Ok(SessionEvent::UninterpretedCapsuleReceived(mut capsule)) = event else {
            panic!("expected a capsule, got {event:?}");
        };
        let ty = capsule.header.capsule_type().get().get();
        let declared = capsule.header.length().get();
        let mut value = vec![0; length];
        complete(
            &[server],
            drive(
                &mut bare.session.driver,
                capsule
                    .payload
                    .read_exact_unpin(&mut value.as_mut_slice(), length),
            ),
        )
        .unwrap();
        capsule.finish();
        (ty, declared, value)
    };
    assert_eq!(read_value(5), (0x1234, 5, b"hello".to_vec()));
    assert_eq!(read_value(3), (0x29, 7, b"par".to_vec()));
    assert_eq!(read_value(2), (0x190b_4d38, 2, vec![0, 0]));
    assert_eq!(read_value(0), (0x190b_4d45, 4, Vec::new()));
    assert_eq!(read_value(6), (0x4242, 6, b"across".to_vec()));
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested(_))
    ));
}

#[test]
fn flow_control_capsules_are_skipped_with_their_values() {
    let mut bare = BareClient::new();
    // WT_MAX_DATA, WT_MAX_STREAMS (both), WT_DATA_BLOCKED and
    // WT_STREAMS_BLOCKED (both).
    let mut wire = Vec::new();
    for capsule_type in [
        0x190b_4d3d,
        0x190b_4d3f,
        0x190b_4d40,
        0x190b_4d41,
        0x190b_4d43,
        0x190b_4d44,
    ] {
        wire.extend(capsule(capsule_type, &[0x80, 0, 0, 0x10]));
    }
    wire.extend(drain_capsule());
    bare.send(&wire);
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested(_))
    ));

    // A read dropped in the value of one goes on skipping it.
    let split = capsule(0x190b_4d3d, &[0x80, 0, 0, 0x10]);
    bare.send(&split[..7]);
    bare.session.cancel_wait();
    bare.send(&split[7..]);
    bare.send(&drain_capsule());
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested(_))
    ));

    // A close after them comes as ever.
    bare.send(&close_capsule(1, b"x"));
    bare.stream.send.end();
    assert_eq!(
        expect_closed(&[&bare.server], &mut bare.session),
        close_session(1, "x")
    );
}

#[test]
fn max_stream_data_and_stream_data_blocked_reset_the_stream() {
    // WT_MAX_STREAM_DATA.
    let mut bare = BareClient::new();
    bare.send(&capsule(0x190b_4d3e, &[0x80, 0, 0, 0x10]));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::MaxStreamDataProhibited)
    ));
    bare.assert_reset(SessionEnd::ReadFailed);

    // WT_STREAM_DATA_BLOCKED.
    let mut bare = BareClient::new();
    bare.send(&capsule(0x190b_4d42, &[0x80, 0, 0, 0x10]));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::StreamDataBlockedProhibited)
    ));
    bare.assert_reset(SessionEnd::ReadFailed);
}

#[test]
fn a_capsule_value_reads_as_ended_at_its_end() {
    let mut bare = BareClient::new();
    let mut wire = capsule(0x1234, b"ab");
    wire.extend(drain_capsule());
    bare.send(&wire);
    let server = &bare.server;
    let Ok(SessionEvent::UninterpretedCapsuleReceived(mut capsule)) = complete(
        &[server],
        drive(&mut bare.session.driver, bare.session.reader.next_event()),
    ) else {
        panic!("expected a capsule");
    };
    let most = NonZeroUsize::new(64).unwrap();
    let chunk = complete(
        &[server],
        drive(
            &mut bare.session.driver,
            capsule.payload.read_chunk_unpin(most),
        ),
    )
    .unwrap()
    .unwrap();
    assert_eq!(bytes(chunk.chunk), b"ab");
    assert!(
        complete(
            &[server],
            drive(
                &mut bare.session.driver,
                capsule.payload.read_chunk_unpin(most)
            )
        )
        .unwrap()
        .is_none()
    );
    capsule.finish();
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested(_))
    ));
}

#[test]
fn abandoning_an_empty_or_fully_read_value_ends_the_session() {
    for value in [b"".as_slice(), b"x"] {
        let mut bare = BareClient::new();
        bare.send(&capsule(0x1234, value));
        let session = &mut bare.session;
        {
            let Ok(SessionEvent::UninterpretedCapsuleReceived(mut capsule)) = complete(
                &[&bare.server],
                drive(&mut session.driver, session.reader.next_event()),
            ) else {
                panic!("expected a capsule")
            };
            let mut received = vec![0; value.len()];
            complete(
                &[&bare.server],
                drive(
                    &mut session.driver,
                    capsule
                        .payload
                        .read_exact_unpin(&mut received.as_mut_slice(), value.len()),
                ),
            )
            .unwrap();
            assert_eq!(received, value);
            // Even an exhausted value must be explicitly handed back.
            drop(capsule);
        }
        assert_eq!(
            complete(&[&bare.server], &mut session.driver),
            SessionEnd::ReadCancelled
        );
        assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
        assert_eq!(bare.stream.receive.reset_code(), Some(WT_SESSION_GONE));
        terminated(&[&bare.server], session, SessionEnd::ReadCancelled);
    }
}

#[test]
fn a_close_message_longer_than_1024_bytes_resets_the_stream() {
    let mut bare = BareClient::new();
    bare.send(&close_capsule(1, &[b'x'; 1025]));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::CloseMessageTooLong { .. })
    ));
    bare.assert_reset(SessionEnd::ReadFailed);
}

#[test]
fn a_close_message_that_is_not_utf8_resets_the_stream() {
    let mut bare = BareClient::new();
    bare.send(&close_capsule(1, &[0xff, 0xfe]));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::CloseMessageNotUtf8 { .. })
    ));
    bare.assert_reset(SessionEnd::ReadFailed);
}

#[test]
fn what_comes_with_a_close_resets_the_stream_both_ways() {
    let mut bare = BareClient::new();
    // The close and a capsule after it, in the same DATA frame: the session
    // finds them before it finishes its side.
    let mut wire = close_capsule(1, b"");
    wire.extend(drain_capsule());
    bare.send(&wire);
    let close = expect_closed(&[&bare.server], &mut bare.session);
    assert_eq!(close, close_session(1, ""));
    assert!(!bare.stream.receive.finished());
    bare.assert_reset(SessionEnd::PeerClosed);
}

#[test]
fn what_comes_after_a_close_stops_the_peer() {
    let mut bare = BareClient::new();
    // The close, and a capsule once the session finished its side, which is
    // not reset then.
    bare.send(&close_capsule(1, b""));
    bare.session.cancel_wait();
    bare.send(&drain_capsule());
    let close = expect_closed(&[&bare.server], &mut bare.session);
    assert_eq!(close, close_session(1, ""));
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.receive.reset_code(), None);
    assert_eq!(
        bare.stream.send.stopped(),
        Some(ErrorCode::H3_MESSAGE_ERROR)
    );
    terminated(&[&bare.server], &mut bare.session, SessionEnd::PeerClosed);
}

#[test]
fn a_headers_frame_after_a_close_closes_the_connection_with_h3_frame_unexpected() {
    let mut bare = BareClient::new();
    // A WT_CLOSE_SESSION capsule followed by a HEADERS frame on the CONNECT tunnel.
    let mut wire = data_frame(&close_capsule(42, b"bye"));
    wire.extend([0x01, 0x02, 0x00, 0x00]);
    bare.stream.send.write(&wire);

    assert!(
        matches!(bare.next_event(), Err(NextEventError::Read { .. })),
        "expected read failure on HEADERS after close"
    );
    let end = complete(&[&bare.server], &mut bare.session.driver);
    bare.server.poll_driver();
    assert_eq!(
        bare.server.layer.closed(),
        Some((true, ErrorCode::H3_FRAME_UNEXPECTED))
    );
    assert_eq!(end, SessionEnd::PeerClosed);
}

#[test]
fn a_reset_after_a_close_fails_the_read_but_preserves_the_close_cause() {
    let mut bare = BareClient::new();
    bare.send(&close_capsule(1, b""));
    bare.session.cancel_wait();
    let code = ErrorCode::H3_REQUEST_CANCELLED;
    let reason = TerminatedSessionError {
        end: SessionEnd::PeerClosed,
    };
    assert_eq!(bare.session.writer.abort(code), Err(reason));
    bare.stream.send.reset(code);

    let ends = [&bare.server];
    let end = complete(&ends, &mut bare.session.driver);
    let Err(NextEventError::Read { source }) = complete(&ends, bare.session.reader.next_event())
    else {
        panic!("the reader should report the reset while checking the tail")
    };
    assert_eq!(common::reset_code::<()>(Err(source)), code);
    assert!(bare.stream.receive.finished());
    assert_eq!(end, reason.end);
    terminated(&ends, &mut bare.session, reason.end);
}

#[test]
fn dropping_the_driver_while_waiting_for_fin_preserves_the_peer_close() {
    let mut bare = BareClient::new();
    bare.send(&close_capsule(1, b""));
    bare.session.cancel_wait();
    let code = ErrorCode::H3_REQUEST_CANCELLED;
    let reason = TerminatedSessionError {
        end: SessionEnd::PeerClosed,
    };
    assert_eq!(bare.session.writer.abort(code), Err(reason));
    drop(bare.session.driver);
    assert_eq!(bare.session.writer.abort(code), Err(reason));
    assert!(matches!(
        complete(&[&bare.server], bare.session.reader.next_event()),
        Err(NextEventError::Inactive {
            source: InactiveSessionError::Terminated { source }
        }) if source == reason
    ));
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
}

#[test]
fn malformed_capsules_reset_the_stream() {
    // A close too short for its code.
    let mut bare = BareClient::new();
    bare.send(&capsule(0x2843, &[0, 0]));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::CloseSessionTooShort)
    ));
    bare.assert_reset(SessionEnd::ReadFailed);

    // A drain with a value.
    let mut bare = BareClient::new();
    bare.send(&capsule(0x78ae, b"x"));
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::DrainSessionNotEmpty)
    ));
    bare.assert_reset(SessionEnd::ReadFailed);

    // The stream ending inside a header, a value the session reads, a value
    // the session skips, and a value the application left.
    for (wire, skipped) in [
        (vec![0x40], false),
        // A flow-control capsule that is skipped, cut in its value.
        (
            capsule(0x190b_4d3d, &[0x80, 0, 0, 0x10])[..7].to_vec(),
            false,
        ),
        (close_capsule(1, b"cut")[..5].to_vec(), false),
        (capsule(0x1234, b"cut")[..4].to_vec(), true),
    ] {
        let mut bare = BareClient::new();
        bare.send(&wire);
        bare.stream.send.end();
        if skipped {
            let Ok(SessionEvent::UninterpretedCapsuleReceived(capsule)) = bare.next_event() else {
                panic!("expected a capsule")
            };
            capsule.finish();
        }
        assert!(matches!(bare.next_event(), Err(NextEventError::Truncated)));
        // The stream was read to its end: there is nothing to stop.
        bare.assert_reset_after_end();
    }
}

#[derive(Clone)]
struct Bound<F>(F);
impl<F: Fn()> nitori_io::Min<usize> for Bound<F> {
    type Output = usize;

    fn min(self, n: usize) -> usize {
        (self.0)();
        core::cmp::min(n, 1)
    }
}

#[test]
fn a_capsule_skip_bound_can_abort_the_same_session() {
    use std::{
        cell::Cell,
        pin::{Pin, pin},
        sync::Arc,
        task::Poll,
    };

    let mut bare = BareClient::new();
    bare.send(&capsule(0x1234, b"ab"));
    let ends = [&bare.server];
    let live = &mut bare.session;
    let Ok(SessionEvent::UninterpretedCapsuleReceived(mut value)) =
        complete(&ends, drive(&mut live.driver, live.reader.next_event()))
    else {
        panic!("expected an application capsule")
    };
    let code = ErrorCode::H3_REQUEST_CANCELLED;
    let expected = SessionEnd::Aborted { code };
    let latest = Arc::new(common::Signal::default());
    // The session must remain available to the other directions until
    // the reader returns from its poll. The bound can be evaluated twice.
    let other = Cell::new(Some((&mut live.writer, &mut live.driver)));
    let abort = || {
        if let Some((writer, driver)) = other.take() {
            writer.abort(code).unwrap();
            assert!(latest.poll(Pin::new(driver)).is_pending());
            latest.take();
        }
    };
    let result = common::poll(pin!(value.payload.skip_unpin(Bound(abort))));
    assert!(other.take().is_none(), "the bound must run");
    assert!(matches!(result, Poll::Ready(Ok(Some(1)))));
    value.finish();
    assert!(latest.take());
    assert_eq!(
        latest.poll(Pin::new(&mut live.driver)),
        Poll::Ready(expected)
    );
    assert_eq!(bare.stream.receive.reset_code(), Some(code));
    assert_eq!(bare.stream.send.stopped(), Some(code));
    terminated(&ends, live, expected);
}

#[test]
fn a_driver_dropped_while_a_capsule_is_read_after_a_close_stops_the_client() {
    use std::{cell::Cell, pin::pin};

    let bare = BareClient::new();
    bare.send(&capsule(0x1234, b"ab"));
    let ends = [&bare.server];
    let Live {
        mut driver,
        mut reader,
        mut writer,
        ..
    } = bare.session;
    let Ok(SessionEvent::UninterpretedCapsuleReceived(mut value)) =
        complete(&ends, drive(&mut driver, reader.next_event()))
    else {
        panic!("expected an application capsule")
    };
    // The poll of the value holds the reader of the stream meanwhile.
    let other = Cell::new(Some((&mut writer, driver)));
    let close = || {
        if let Some((writer, driver)) = other.take() {
            writer.finish().unwrap();
            drop(driver);
        }
    };
    let result = poll(pin!(value.payload.skip_unpin(Bound(close))));
    assert!(other.take().is_none(), "the bound must run");
    assert!(matches!(result, Poll::Ready(Ok(Some(1)))));
    assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
    assert!(bare.stream.receive.finished());
    value.finish();
}

#[test]
fn unwinding_an_application_bound_does_not_strand_the_capsule_reader() {
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        pin::pin,
    };

    let mut bare = BareClient::new();
    bare.send(&capsule(0x1234, b"ab"));
    let Ok(SessionEvent::UninterpretedCapsuleReceived(mut value)) = bare.next_event() else {
        panic!("expected an application capsule")
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let bound = Bound(|| panic!("abandon a capsule read"));
        common::poll(pin!(value.payload.skip_unpin(bound)))
    }));
    assert!(result.is_err());
    // Returning the capsule afterwards cannot undo the cancellation.
    value.finish();
    let ends = [&bare.server];
    assert_eq!(
        complete(&ends, &mut bare.session.driver),
        SessionEnd::ReadCancelled
    );
    assert_eq!(bare.stream.receive.reset_code(), Some(WT_SESSION_GONE));
    assert_eq!(bare.stream.send.stopped(), Some(WT_SESSION_GONE));
    terminated(&ends, &mut bare.session, SessionEnd::ReadCancelled);
}

#[test]
fn a_short_application_value_fails_as_soon_as_the_driver_observes_fin() {
    use hatate_connection_web_transport::{FinishSessionError, ReadCapsuleValueError};

    let mut bare = BareClient::new();
    bare.send(&[5, 2, b'a']);
    bare.stream.send.end();
    let ends = [&bare.server];
    let live = &mut bare.session;
    let Ok(SessionEvent::UninterpretedCapsuleReceived(mut capsule)) =
        complete(&ends, drive(&mut live.driver, live.reader.next_event()))
    else {
        panic!("expected a capsule");
    };
    let byte = complete(
        &ends,
        drive(
            &mut live.driver,
            capsule.payload.read_chunk_unpin(NonZeroUsize::MIN),
        ),
    )
    .unwrap()
    .unwrap();
    assert_eq!(bytes(byte.chunk), b"a");
    let result = complete(
        &ends,
        drive(
            &mut live.driver,
            capsule.payload.read_chunk_unpin(NonZeroUsize::MIN),
        ),
    );
    let reason = TerminatedSessionError {
        end: SessionEnd::ReadFailed,
    };
    assert!(matches!(
        result,
        Err(ReadCapsuleValueError::Terminated { source }) if source == reason
    ));
    capsule.finish();
    // No intervening driver poll may be needed to bar a successful finish.
    assert!(matches!(
        live.writer.finish(),
        Err(FinishSessionError::Terminated { source }) if source == reason
    ));
    assert!(matches!(
        complete(&ends, live.reader.next_event()),
        Err(NextEventError::Truncated)
    ));
    bare.assert_reset_after_end();
}

#[test]
fn a_session_starts_after_a_read_dropped_in_a_reserved_frame() {
    let mut bare = BareClient::after_dropped_read(&[0x21, 2, b'z']);
    bare.stream.send.write(b"z");
    bare.send(&close_capsule(42, b"bye"));
    bare.stream.send.end();
    let Ok(SessionEvent::Closed(ReceivedClose::Capsule { value, .. })) = bare.next_event() else {
        panic!("expected the close of the client")
    };
    assert_eq!(value, close_session(42, "bye"));
}

#[test]
fn a_dropped_read_goes_on_where_it_stopped() {
    let mut bare = BareClient::new();
    // Nothing came: the read takes nothing.
    bare.session.cancel_wait();
    // A value is skipped in part, then in full.
    let wire = capsule(0x1234, b"0123456789");
    bare.send(&wire[..6]);
    let Ok(SessionEvent::UninterpretedCapsuleReceived(capsule)) = bare.next_event() else {
        panic!("expected a capsule")
    };
    capsule.finish();
    bare.session.cancel_wait();
    let mut rest = wire[6..].to_vec();
    rest.extend(drain_capsule());
    bare.send(&rest);
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested(_))
    ));
}

#[test]
fn a_read_dropped_inside_a_header_resumes_with_the_same_capsule() {
    let mut bare = BareClient::new();
    // The first byte of a two-byte capsule type.
    bare.send(&[0x40]);
    bare.session.cancel_wait();
    let mut rest = vec![0x01, 0x00];
    rest.extend(drain_capsule());
    bare.send(&rest);
    {
        let Ok(SessionEvent::UninterpretedCapsuleReceived(capsule)) = bare.next_event() else {
            panic!("expected the capsule whose type started before cancellation")
        };
        assert_eq!(capsule.header.capsule_type().get().get(), 1);
        assert_eq!(capsule.header.length().get(), 0);
        capsule.finish();
    }
    assert!(matches!(
        bare.next_event(),
        Ok(SessionEvent::DrainRequested(_))
    ));
    complete(
        &[&bare.server],
        drive(
            &mut bare.session.driver,
            bare.session.writer.close(&close_session(5, "")),
        ),
    )
    .unwrap();
    assert!(bare.stream.receive.finished());
}

#[test]
fn a_local_close_can_end_a_cancelled_read_before_the_peer_finishes_the_capsule() {
    let close = close_capsule(7, b"bye");
    for prefix in [&[0x40][..], &close[..close.len() - 1]] {
        let mut bare = BareClient::new();
        bare.send(prefix);
        bare.session.cancel_wait();
        complete(
            &[&bare.server],
            drive(
                &mut bare.session.driver,
                bare.session.writer.close(&close_session(5, "")),
            ),
        )
        .unwrap();
        assert_eq!(
            data_after_head(&bare.stream.receive.read_available()),
            [(0x00, close_capsule(5, b""))]
        );
        assert!(bare.stream.receive.finished());
        bare.assert_waits();
        terminated(
            &[&bare.server],
            &mut bare.session,
            SessionEnd::LocallyClosed,
        );
    }
}

#[test]
fn a_reset_of_the_connect_stream_terminates_the_session() {
    let mut bare = BareClient::new();
    bare.stream.send.reset(ErrorCode::H3_REQUEST_CANCELLED);
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::Read { .. })
    ));
    assert_eq!(bare.stream.receive.reset_code(), Some(WT_SESSION_GONE));
    terminated(&[&bare.server], &mut bare.session, SessionEnd::ReadFailed);
}

#[test]
fn a_failed_read_terminates_the_session() {
    let mut bare = BareClient::new();
    bare.stream
        .send
        .fail_transport(ErrorCode::H3_INTERNAL_ERROR);
    assert!(matches!(
        bare.next_event(),
        Err(NextEventError::Read { .. })
    ));
    // The reader that failed has no stream left to stop.
    assert_eq!(bare.stream.receive.reset_code(), Some(WT_SESSION_GONE));
    terminated(&[&bare.server], &mut bare.session, SessionEnd::ReadFailed);
}

#[test]
fn a_close_that_cannot_be_written_terminates_the_session() {
    let mut bare = BareClient::new();
    // The client stopped the server from sending, as when both close at once.
    bare.stream.receive.stop_sending(ErrorCode::H3_NO_ERROR);
    assert!(matches!(
        complete(
            &[&bare.server],
            drive(
                &mut bare.session.driver,
                bare.session.writer.close(&close_session(1, ""))
            )
        ),
        Err(CloseSessionError::Write { .. })
    ));
    assert_eq!(bare.stream.receive.reset_code(), Some(WT_SESSION_GONE));
    terminated(&[&bare.server], &mut bare.session, SessionEnd::WriteFailed);
}

#[test]
fn a_drain_that_cannot_be_written_terminates_the_session() {
    let mut bare = BareClient::new();
    bare.stream.receive.stop_sending(ErrorCode::H3_NO_ERROR);
    assert!(matches!(
        complete(
            &[&bare.server],
            drive(
                &mut bare.session.driver,
                bare.session.writer.request_drain()
            )
        ),
        Err(RequestDrainError::Write { .. })
    ));
    assert_eq!(bare.stream.receive.reset_code(), Some(WT_SESSION_GONE));
    terminated(&[&bare.server], &mut bare.session, SessionEnd::WriteFailed);
}

#[test]
fn an_established_session_is_finished_without_a_capsule() {
    let mut bare = BareClient::new();
    bare.session.writer.finish().unwrap();
    // The client reads the end of the stream, and no capsule.
    assert_eq!(data_after_head(&bare.stream.receive.read_available()), []);
    assert!(bare.stream.receive.finished());
    assert_eq!(bare.stream.receive.reset_code(), None);
    bare.assert_waits();
    terminated(
        &[&bare.server],
        &mut bare.session,
        SessionEnd::LocallyClosed,
    );
}
