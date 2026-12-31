//! The peer of an established session broke its flow control: the CONNECT stream
//! is aborted in both directions, and what waits on it is woken.
use hatate_connection::{
    ConnectionLoan, ReadRequestStreamError, WriteRequestStreamError, quic::StreamId,
};
use sakuya_var_int::VarInt;

use super::*;
use crate::{connection::lend_sessions, session::RequestDrainError};

#[test]
fn a_breach_of_flow_control_ends_the_driver_and_a_write_that_waits() {
    for writes_first in [true, false] {
        let Case {
            mut connection,
            peer,
            session,
            handle,
            received,
            _control,
            ..
        } = Case::new();
        received.read_available();
        received.limit_new_response(0);
        let RunningSession {
            session: _shared,
            mut driver,
            mut reader,
            mut writer,
        } = session;
        let driving = probe(DRIVING);
        let mut drive = || Pin::new(&mut driver).poll(&mut Context::from_waker(&driving));
        let writing = probe(WRITING);
        let mut write = pin!(writer.request_drain());
        assert!(drive().is_pending());
        assert!(
            write
                .as_mut()
                .poll(&mut Context::from_waker(&writing))
                .is_pending()
        );
        WOKEN.set([0; 4]);

        lend_sessions(&handle, |loan| {
            let ConnectionLoan::Live(sessions) = loan else {
                panic!("the connection is live");
            };
            let stream = StreamId::new(VarInt::from_u32(0));
            // The second finds both sides aborted.
            sessions.abort_for_flow_control(stream);
            sessions.abort_for_flow_control(stream);
        });
        let woken = WOKEN.get();
        assert!(woken[DRIVING] > 0 && woken[WRITING] > 0, "{woken:?}");
        assert_eq!(peer.stopped(), Some(WT_FLOW_CONTROL_ERROR));
        assert_eq!(received.reset_code(), Some(WT_FLOW_CONTROL_ERROR));

        // The first to run ends the session with what it met.
        let mut write = || write.as_mut().poll(&mut Context::from_waker(&writing));
        if writes_first {
            let written = write();
            assert!(
                matches!(
                    written,
                    Poll::Ready(Err(RequestDrainError::Write {
                        source: WriteRequestStreamError::RequestAborted {
                            source: hatate_connection::RequestAbortedError {
                                reason: hatate_connection::protocol::RequestAbort::WtFlowControl
                            }
                        }
                    }))
                ),
                "{written:?}"
            );
            assert_eq!(drive(), Poll::Ready(SessionEnd::WriteFailed));
        } else {
            assert_eq!(drive(), Poll::Ready(SessionEnd::ReadFailed));
            let read = pin!(reader.next_event()).poll(&mut Context::from_waker(Waker::noop()));
            assert!(
                matches!(
                    read,
                    Poll::Ready(Err(NextEventError::Read {
                        source: ReadRequestStreamError::RequestAborted {
                            source: hatate_connection::RequestAbortedError {
                                reason: hatate_connection::protocol::RequestAbort::WtFlowControl
                            }
                        }
                    }))
                ),
                "{read:?}"
            );
            let written = write();
            assert!(
                matches!(
                    written,
                    Poll::Ready(Err(RequestDrainError::Inactive { .. }))
                ),
                "{written:?}"
            );
        }
        // The codes stay, and the connection goes on.
        assert_eq!(peer.stopped(), Some(WT_FLOW_CONTROL_ERROR));
        assert_eq!(received.reset_code(), Some(WT_FLOW_CONTROL_ERROR));
        let connection = Pin::new(&mut connection).poll(&mut Context::from_waker(Waker::noop()));
        assert!(connection.is_pending());
    }
}

#[test]
fn finish_during_automatic_write() {
    use hatate_connection::quic::StopSending as _;
    for fail in [false, true] {
        let mut case = Case::configured(true);
        let RunningSession {
            session,
            driver,
            writer,
            ..
        } = &mut case.session;
        let mut cx = Context::from_waker(Waker::noop());
        case.received.read_available();
        case.received.limit_new_response(3);
        assert!(
            pin!(session.open_unidirectional())
                .poll(&mut cx)
                .is_pending()
        );
        assert!(Pin::new(&mut *driver).poll(&mut cx).is_pending());
        let mut bytes = case.received.read_available();
        assert_eq!(bytes.len(), 3);
        let mut second = SessionWriter::new(writer.0.state.clone()).unwrap();
        let mut queued = pin!(second.request_drain());
        assert!(queued.as_mut().poll(&mut cx).is_pending());
        writer.finish().unwrap();
        assert!(matches!(
            queued.as_mut().poll(&mut cx),
            Poll::Ready(Err(RequestDrainError::Inactive { .. }))
        ));
        assert!(!case.received.finished());
        assert!(matches!(
            writer.finish(),
            Err(crate::FinishSessionError::Terminated { .. })
        ));
        assert!(matches!(
            pin!(writer.request_drain()).poll(&mut cx),
            Poll::Ready(Err(RequestDrainError::Inactive { .. }))
        ));
        assert!(matches!(
            pin!(session.open_unidirectional()).poll(&mut cx),
            Poll::Ready(Err(_))
        ));
        if fail {
            case.received.stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
        }
        case.received.grant_write(64);
        if fail {
            assert_eq!(
                Pin::new(&mut *driver).poll(&mut cx),
                Poll::Ready(SessionEnd::WriteFailed)
            );
            assert_eq!(
                writer.abort(ErrorCode::H3_NO_ERROR).unwrap_err().end,
                SessionEnd::WriteFailed
            );
        } else {
            assert!(Pin::new(&mut *driver).poll(&mut cx).is_pending());
            bytes.extend(case.received.read_available());
            assert_eq!(bytes, [0, 6, 0x99, 0x0b, 0x4d, 0x44, 1, 0]);
            assert!(case.received.finished());
            case.peer.end();
            assert_eq!(
                Pin::new(driver).poll(&mut cx),
                Poll::Ready(SessionEnd::LocallyClosed)
            );
        }
    }
}

#[test]
fn invalid_limits_reset_both_directions_and_report_once() {
    use crate::FlowControlError::*;
    for (kind, value, source) in [
        (0x3d, &[10][..], LimitNotIncreased),
        (0x44, &[0xd0, 0, 0, 0, 0, 0, 0, 1][..], StreamCountTooLarge),
    ] {
        let mut case = Case::configured(true);
        let RunningSession {
            driver,
            reader,
            writer,
            ..
        } = &mut case.session;
        let mut cx = Context::from_waker(Waker::noop());
        let mut bytes = vec![
            0,
            5 + value.len() as u8,
            0x99,
            0x0b,
            0x4d,
            kind,
            value.len() as u8,
        ];
        bytes.extend(value);
        case.peer.write(&bytes);
        let end = SessionEnd::FlowControl { source };
        assert_eq!(Pin::new(driver).poll(&mut cx), Poll::Ready(end));
        assert_eq!(case.received.reset_code(), Some(WT_FLOW_CONTROL_ERROR));
        assert_eq!(case.peer.stopped(), Some(WT_FLOW_CONTROL_ERROR));
        assert!(
            matches!(pin!(reader.next_event()).poll(&mut cx),Poll::Ready(Err(NextEventError::FlowControl{source:s})) if s==source)
        );
        assert!(
            matches!(pin!(reader.next_event()).poll(&mut cx),Poll::Ready(Err(NextEventError::Inactive{source:s})) if s.end==end)
        );
        assert_eq!(writer.abort(ErrorCode::H3_NO_ERROR).unwrap_err().end, end);
    }
}

#[test]
fn stop_after_last_credit_byte_fails_deferred_fin() {
    use hatate_connection::quic::StopSending as _;
    use nitori_io::AtEnd as _;
    struct Stop(MemoryReceiveStream);
    impl Wake for Stop {
        fn wake(self: Arc<Self>) {
            assert!(!BORROWED.get());
            self.0.clone().stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
        }
    }
    let mut case = Case::configured(true);
    let RunningSession {
        session,
        driver,
        writer,
        ..
    } = &mut case.session;
    let mut cx = Context::from_waker(Waker::noop());
    case.received.read_available();
    case.received.limit_new_response(7);
    assert!(
        pin!(session.open_unidirectional())
            .poll(&mut cx)
            .is_pending()
    );
    assert!(Pin::new(&mut *driver).poll(&mut cx).is_pending());
    assert_eq!(case.received.read_available().len(), 7);
    writer.finish().unwrap();
    let waker = Waker::from(Arc::new(Stop(case.received.clone())));
    assert!(
        MemoryReceiveStream::poll_at_end(
            pin!(Pin::new(&mut case.received).view()),
            &mut Context::from_waker(&waker)
        )
        .is_pending()
    );
    case.received.grant_write(1);
    assert_eq!(
        Pin::new(driver).poll(&mut cx),
        Poll::Ready(SessionEnd::WriteFailed)
    );
    assert_eq!(case.received.read_available(), [0]);
    assert_eq!(
        writer.abort(ErrorCode::H3_NO_ERROR).unwrap_err().end,
        SessionEnd::WriteFailed
    );
}

#[test]
fn malformed_control_values_are_message_errors_only_when_negotiated() {
    for value in [&[][..], &[0x40], &[11, 0]] {
        for enabled in [true, false] {
            let mut case = Case::configured(enabled);
            let mut bytes = vec![
                0,
                5 + value.len() as u8,
                0x99,
                0x0b,
                0x4d,
                0x3d,
                value.len() as u8,
            ];
            bytes.extend(value);
            case.peer.write(&bytes);
            let cx = &mut Context::from_waker(Waker::noop());
            let result = Pin::new(&mut case.session.driver).poll(cx);
            if enabled {
                assert_eq!(result, Poll::Ready(SessionEnd::ReadFailed));
                assert_eq!(
                    case.received.reset_code(),
                    Some(ErrorCode::H3_MESSAGE_ERROR)
                );
                assert!(matches!(
                    pin!(case.session.reader.next_event()).poll(cx),
                    Poll::Ready(Err(NextEventError::FlowControlLength))
                ));
            } else {
                assert!(result.is_pending());
                assert_eq!(case.received.reset_code(), None);
            }
        }
    }
}

#[test]
fn a_signalled_violation_preempts_an_offered_event() {
    for bytes in [&[0, 5, 0x80, 0, 0x78, 0xae, 0][..], &[0, 3, 5, 1, 42]] {
        let mut case = Case::configured(true);
        let RunningSession {
            driver,
            reader,
            writer,
            ..
        } = &mut case.session;
        let cx = &mut Context::from_waker(Waker::noop());
        case.peer.write(bytes);
        assert!(Pin::new(&mut *driver).poll(cx).is_pending());
        assert!(
            writer
                .0
                .visit_only(|work| matches!(work.read, ReadTurn::Offered(_) | ReadTurn::Drain(_)))
                .unwrap()
        );
        let excess = case.client.open_unidirectional();
        excess.write(&[0x40, 0x54, 0]);
        assert!(Pin::new(&mut case.connection).poll(cx).is_pending());
        let source = crate::FlowControlError::StreamLimitExceeded;
        let end = SessionEnd::FlowControl { source };
        assert_eq!(writer.0.visit_only(|work| work.end()).unwrap(), Some(end));
        assert_eq!(case.received.reset_code(), None);
        {
            let mut event = pin!(reader.next_event());
            let wake = probe(READING);
            let reading = &mut Context::from_waker(&wake);
            assert!(event.as_mut().poll(reading).is_pending());
            WOKEN.set([0; 4]);
            assert_eq!(Pin::new(driver).poll(cx), Poll::Ready(end));
            assert_eq!(WOKEN.get()[READING], 1);
            assert!(
                matches!(event.as_mut().poll(reading),Poll::Ready(Err(NextEventError::FlowControl{source:s})) if s==source)
            );
        }
        assert!(
            matches!(pin!(reader.next_event()).poll(cx),Poll::Ready(Err(NextEventError::Inactive{source:s})) if s.end==end)
        );
        assert_eq!(case.received.reset_code(), Some(WT_FLOW_CONTROL_ERROR));
        assert_eq!(case.peer.stopped(), Some(WT_FLOW_CONTROL_ERROR));
    }
}

#[test]
fn cancelling_a_writer_waiting_for_automatic_credit_removes_its_registration() {
    for started in [false, true] {
        let mut case = Case::configured(true);
        let RunningSession {
            session,
            driver,
            writer,
            ..
        } = &mut case.session;
        let cx = &mut Context::from_waker(Waker::noop());
        case.received.limit_new_response(1);
        assert!(pin!(session.open_unidirectional()).poll(cx).is_pending());
        if started {
            assert!(Pin::new(&mut *driver).poll(cx).is_pending());
        }
        let task = Arc::new(Probe(WRITING));
        let waker = Waker::from(task.clone());
        let before = Arc::strong_count(&task);
        {
            let mut drain = pin!(writer.request_drain());
            assert!(
                drain
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(Arc::strong_count(&task) > before);
        }
        assert_eq!(Arc::strong_count(&task), before);
        assert!(
            writer
                .0
                .visit_only(|work| !work.waits.waits(Task::Writing)
                    && !work.writing
                    && work.automatic == started)
                .unwrap()
        );
        case.received.grant_write(64);
        assert!(Pin::new(driver).poll(cx).is_pending());
        assert!(matches!(
            pin!(writer.request_drain()).poll(cx),
            Poll::Ready(Ok(()))
        ));
    }
}
