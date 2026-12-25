use hatate_connection::{protocol::StreamSide, quic::StreamId};
use iku_semantics::status::StatusCode;
use sakuya_var_int::VarInt;

use super::{AnotherSession, WebTransportSessions};
use crate::SessionState;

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
    sessions.declare(stream(0)).unwrap();
    assert_eq!(sessions.state(stream(0)), SessionState::Declared);
    assert!(!sessions.final_response(stream(0), status(200)));
    assert_eq!(sessions.state(stream(0)), SessionState::Established);
    // It is kept: another is refused.
    assert_eq!(sessions.declare(stream(4)), Err(AnotherSession));
}

#[test]
fn a_session_is_rejected_by_another_final_response_and_forgotten() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions.declare(stream(0)).unwrap();
    assert!(sessions.final_response(stream(0), status(404)));
    assert_eq!(sessions.state(stream(0)), SessionState::Rejected);
    sessions.declare(stream(4)).unwrap();
}

#[test]
fn a_session_is_rejected_by_204_205_and_206() {
    for code in [204, 205, 206] {
        let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
            hatate_connection::test_support::memory_layers().0,
            crate::EarlyStreams::default(),
            Default::default,
        );
        sessions.declare(stream(0)).unwrap();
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
    sessions.declare(stream(0)).unwrap();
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
    sessions.declare(stream(0)).unwrap();
    sessions.final_response(stream(0), status(200));
    sessions.released(stream(0), StreamSide::Send);
    assert_eq!(sessions.declare(stream(4)), Err(AnotherSession));
    sessions.released(stream(4), StreamSide::Receive);
    assert_eq!(sessions.declare(stream(4)), Err(AnotherSession));
    sessions.released(stream(0), StreamSide::Receive);
    sessions.declare(stream(4)).unwrap();
}

#[test]
fn a_terminated_session_is_forgotten() {
    let mut sessions = WebTransportSessions::<_, nitori_sync::SyncShare>::new(
        hatate_connection::test_support::memory_layers().0,
        crate::EarlyStreams::default(),
        Default::default,
    );
    sessions.declare(stream(0)).unwrap();
    sessions.final_response(stream(0), status(200));
    sessions.terminated(stream(4));
    assert_eq!(sessions.declare(stream(4)), Err(AnotherSession));
    sessions.terminated(stream(0));
    sessions.declare(stream(4)).unwrap();
    // The ends of the terminated session's stream are released later.
    sessions.released(stream(0), StreamSide::Send);
    sessions.released(stream(0), StreamSide::Receive);
    assert_eq!(sessions.state(stream(4)), SessionState::Declared);
}
