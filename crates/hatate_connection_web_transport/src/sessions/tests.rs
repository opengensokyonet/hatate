use hatate_connection::{
    protocol::{RequestAbortHandle, StreamSide},
    quic::StreamId,
};
use iku_semantics::status::StatusCode;
use sakuya_var_int::VarInt;

use super::{AnotherSession, WebTransportSessions};
use crate::{
    SessionEnd, SessionState,
    flow::{Limits, Signal},
    streams::StreamResets::Reliable,
};

type Sessions =
    WebTransportSessions<hatate_connection::test_support::MemoryLayer, nitori_sync::SyncShare>;

impl Sessions {
    fn reserve(&mut self, id: u32) -> Result<Option<SessionEnd>, AnotherSession> {
        self.declare(
            stream(id),
            RequestAbortHandle::for_test(),
            Reliable,
            self.streams.local,
            &mut Signal::default(),
        )
    }
}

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
    sessions.reserve(0).unwrap();
    assert_eq!(sessions.state(stream(0)), SessionState::Declared);
    assert!(!sessions.final_response(stream(0), status(200)));
    assert_eq!(sessions.state(stream(0)), SessionState::Established);
    // It is kept: another is refused.
    assert_eq!(sessions.reserve(4), Err(AnotherSession));
}

#[test]
fn a_session_is_rejected_by_another_final_response_and_forgotten() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions.reserve(0).unwrap();
    assert!(sessions.final_response(stream(0), status(404)));
    assert_eq!(sessions.state(stream(0)), SessionState::Rejected);
    sessions.reserve(4).unwrap();
}

#[test]
fn a_session_is_rejected_by_204_205_and_206() {
    for code in [204, 205, 206] {
        let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
            hatate_connection::test_support::memory_layers().0,
            crate::EarlyStreams::default(),
            Default::default,
        );
        sessions.reserve(0).unwrap();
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
    sessions.reserve(0).unwrap();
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
    sessions.reserve(0).unwrap();
    sessions.final_response(stream(0), status(200));
    sessions.released(stream(0), StreamSide::Send);
    assert_eq!(sessions.reserve(4), Err(AnotherSession));
    sessions.released(stream(4), StreamSide::Receive);
    assert_eq!(sessions.reserve(4), Err(AnotherSession));
    sessions.released(stream(0), StreamSide::Receive);
    sessions.reserve(4).unwrap();
}

#[test]
fn a_session_that_is_never_answered_keeps_its_place_until_it_is_terminated() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions.reserve(0).unwrap();
    assert!(!sessions.unanswered(stream(4)));
    assert_eq!(sessions.state(stream(0)), SessionState::Declared);
    assert!(sessions.unanswered(stream(0)));
    assert!(!sessions.unanswered(stream(0)));
    assert_eq!(sessions.state(stream(0)), SessionState::Rejected);
    assert_eq!(sessions.reserve(4), Err(AnotherSession));
    sessions.terminated(stream(0));
    sessions.reserve(4).unwrap();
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
    sessions.reserve(0).unwrap();
    sessions.final_response(stream(0), status(200));
    sessions.terminated(stream(4));
    assert_eq!(sessions.reserve(4), Err(AnotherSession));
    sessions.terminated(stream(0));
    sessions.reserve(4).unwrap();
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
    sessions.reserve(0).unwrap();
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
        sessions.reserve(0).unwrap();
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
            let end = sessions.reserve(0).unwrap();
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
            assert_eq!(sessions.reserve(4), Ok(None));
        }
    }
}

fn pooled() -> Sessions {
    let mut sessions = Sessions::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions.streams.local = Limits([1, 0, 4]);
    sessions.max_sessions = core::num::NonZeroUsize::new(2).unwrap();
    sessions
}

#[test]
fn retained_sessions_settle_and_release_independently() {
    let mut sessions = pooled();
    sessions.reserve(0).unwrap();
    sessions.reserve(4).unwrap();
    assert_eq!(sessions.reserve(8), Err(AnotherSession));
    assert_eq!(sessions.reserve(4), Err(AnotherSession));
    assert!(!sessions.final_response(stream(4), status(200)));
    let mut remains = sessions.take_remains();
    assert_eq!(remains.state(stream(0)), SessionState::Declared);
    assert_eq!(remains.state(stream(4)), SessionState::Established);
    assert!(!remains.final_response(stream(0), status(200)));
    remains.released(stream(0), StreamSide::Receive);
    remains.terminated(stream(4));
    assert_eq!(remains.state(stream(0)), SessionState::Established);
    assert_eq!(remains.state(stream(4)), SessionState::Rejected);
    remains.released(stream(0), StreamSide::Send);
    assert_eq!(remains.state(stream(0)), SessionState::Rejected);
}

#[test]
fn two_violations_queue_two_distinct_datagram_dispositions() {
    let mut sessions = pooled();
    sessions.reserve(0).unwrap();
    sessions.reserve(4).unwrap();
    sessions.final_response(stream(4), status(200));
    sessions.violation(stream(0), crate::FlowControlError::StreamLimitExceeded);
    sessions.violation(stream(4), crate::FlowControlError::DataLimitExceeded);
    assert_eq!(sessions.count(), 0);
    assert!(sessions.streams.active.is_empty());
    let closes = &sessions.close_datagrams;
    assert_eq!(closes.len(), 2);
    assert_eq!(closes[0].stream, stream(0));
    assert!(closes[0].discard);
    assert_eq!(closes[1].stream, stream(4));
    assert!(!closes[1].discard);
    assert_eq!(
        sessions.take_flow_control_aborts(),
        [
            (stream(0), StreamSide::Receive),
            (stream(0), StreamSide::Send),
        ]
    );
}

#[test]
fn an_unanswered_session_counts_until_released_and_legacy_sessions_are_exclusive() {
    let mut sessions = pooled();
    sessions.reserve(0).unwrap();
    assert!(sessions.unanswered(stream(0)));
    sessions.reserve(4).unwrap();
    assert_eq!(sessions.reserve(8), Err(AnotherSession));
    sessions.terminated(stream(0));
    let legacy = |sessions: &mut Sessions| {
        sessions.declare(
            stream(8),
            RequestAbortHandle::for_test(),
            crate::streams::StreamResets::Plain,
            Limits::default(),
            &mut Signal::default(),
        )
    };
    assert_eq!(legacy(&mut sessions), Err(AnotherSession));
    sessions.terminated(stream(4));
    assert_eq!(legacy(&mut sessions), Ok(None));
    assert_eq!(sessions.reserve(12), Err(AnotherSession));
}
