use hatate_connection::{
    protocol::{RequestAbortHandle, StreamSide},
    quic::StreamId,
};
use iku_semantics::status::StatusCode;
use sakuya_var_int::VarInt;

use super::{AnotherSession, WebTransportSessions};
use crate::{SessionEnd, SessionState, streams::StreamResets::Reliable};

fn stream(id: u32) -> StreamId {
    StreamId::new(VarInt::from_u32(id))
}

fn status(code: u16) -> StatusCode {
    StatusCode::new(code).unwrap()
}

#[test]
fn a_session_is_established_by_a_2xx_final_response() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions
        .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
    assert_eq!(sessions.state(stream(0)), SessionState::Declared);
    assert!(!sessions.final_response(stream(0), status(200)));
    assert_eq!(sessions.state(stream(0)), SessionState::Established);
    // It is kept: another is refused.
    assert_eq!(
        sessions.declare(stream(4), RequestAbortHandle::for_test(), Reliable),
        Err(AnotherSession)
    );
}

#[test]
fn a_session_is_rejected_by_another_final_response_and_forgotten() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions
        .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
    assert!(sessions.final_response(stream(0), status(404)));
    assert_eq!(sessions.state(stream(0)), SessionState::Rejected);
    sessions
        .declare(stream(4), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
}

#[test]
fn a_session_is_rejected_by_204_205_and_206() {
    for code in [204, 205, 206] {
        let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
            hatate_connection::test_support::memory_layers().0,
            crate::EarlyStreams::default(),
            Default::default,
        );
        sessions
            .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
            .unwrap();
        assert!(sessions.final_response(stream(0), status(code)));
        assert_eq!(sessions.state(stream(0)), SessionState::Rejected);
    }
}

#[test]
fn the_final_response_of_another_request_leaves_the_session() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions
        .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
    assert!(!sessions.final_response(stream(4), status(500)));
    assert_eq!(sessions.state(stream(0)), SessionState::Declared);
}

#[test]
fn a_session_is_forgotten_once_neither_end_of_its_stream_is_held() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions
        .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
    sessions.final_response(stream(0), status(200));
    sessions.released(stream(0), StreamSide::Send);
    assert_eq!(
        sessions.declare(stream(4), RequestAbortHandle::for_test(), Reliable),
        Err(AnotherSession)
    );
    sessions.released(stream(4), StreamSide::Receive);
    assert_eq!(
        sessions.declare(stream(4), RequestAbortHandle::for_test(), Reliable),
        Err(AnotherSession)
    );
    sessions.released(stream(0), StreamSide::Receive);
    sessions
        .declare(stream(4), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
}

#[test]
fn a_session_that_is_never_answered_keeps_its_place_until_it_is_terminated() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions
        .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
    assert!(!sessions.unanswered(stream(4)));
    assert_eq!(sessions.state(stream(0)), SessionState::Declared);
    assert!(sessions.unanswered(stream(0)));
    assert!(!sessions.unanswered(stream(0)));
    assert_eq!(sessions.state(stream(0)), SessionState::Rejected);
    assert_eq!(
        sessions.declare(stream(4), RequestAbortHandle::for_test(), Reliable),
        Err(AnotherSession)
    );
    sessions.terminated(stream(0));
    sessions
        .declare(stream(4), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
    // An established session was answered.
    sessions.final_response(stream(4), status(200));
    assert!(!sessions.unanswered(stream(4)));
    assert_eq!(sessions.state(stream(4)), SessionState::Established);
}

#[test]
fn a_terminated_session_is_forgotten() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions
        .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
    sessions.final_response(stream(0), status(200));
    sessions.terminated(stream(4));
    assert_eq!(
        sessions.declare(stream(4), RequestAbortHandle::for_test(), Reliable),
        Err(AnotherSession)
    );
    sessions.terminated(stream(0));
    sessions
        .declare(stream(4), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
    // The ends of the terminated session's stream are released later.
    sessions.released(stream(0), StreamSide::Send);
    sessions.released(stream(0), StreamSide::Receive);
    assert_eq!(sessions.state(stream(4)), SessionState::Declared);
}

#[test]
fn only_the_open_sides_of_the_session_are_aborted_for_flow_control() {
    let new = || {
        let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
            hatate_connection::test_support::memory_layers().0,
            crate::EarlyStreams::default(),
            Default::default,
        );
        sessions.streams.delivered(stream(0));
        sessions
    };
    let (receive, send) = (StreamSide::Receive, StreamSide::Send);

    let mut sessions = new();
    sessions
        .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
        .unwrap();
    // Another request is no session.
    sessions.abort_for_flow_control(stream(4));
    assert_eq!(sessions.take_flow_control_aborts(), []);
    sessions.abort_for_flow_control(stream(0));
    sessions.abort_for_flow_control(stream(0));
    assert_eq!(
        sessions.take_flow_control_aborts(),
        [(stream(0), receive), (stream(0), send)]
    );
    assert_eq!(sessions.take_flow_control_aborts(), []);

    // A side that closed after the declaration needs no further abort.
    for (closed, open) in [(receive, send), (send, receive)] {
        let mut sessions = new();
        sessions
            .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
            .unwrap();
        sessions.side_closed(stream(0), closed);
        sessions.abort_for_flow_control(stream(0));
        assert_eq!(sessions.take_flow_control_aborts(), [(stream(0), open)]);
    }
}

#[test]
fn either_closed_side_prevents_establishment_and_releases_the_slot() {
    for side in [StreamSide::Receive, StreamSide::Send] {
        for before in [true, false] {
            let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
                hatate_connection::test_support::memory_layers().0,
                crate::EarlyStreams::default(),
                Default::default,
            );
            sessions.streams.delivered(stream(0));
            if before {
                sessions.side_closed(stream(0), side);
            }
            let end = sessions
                .declare(stream(0), RequestAbortHandle::for_test(), Reliable)
                .unwrap();
            if before {
                assert_eq!(end, Some(SessionEnd::ConnectClosed));
                assert!(!sessions.keeps(stream(0)));
            } else {
                assert_eq!(end, None);
                assert!(sessions.side_closed(stream(0), side));
            }
            assert_eq!(sessions.state(stream(0)), SessionState::Rejected);
            sessions.final_response(stream(0), status(200));
            assert_eq!(sessions.state(stream(0)), SessionState::Rejected);
            assert_eq!(
                sessions.declare(stream(4), RequestAbortHandle::for_test(), Reliable),
                Ok(None)
            );
        }
    }
}
