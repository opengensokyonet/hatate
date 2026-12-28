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
