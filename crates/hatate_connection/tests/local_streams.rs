//! The streams this endpoint opens for the connection: when the peer or the
//! transport closes one, the connection fails (RFC 9114 §6.2.1, RFC 9204
//! §4.2).
mod common;

use common::played;
use hatate_connection::{
    error::{ConnectionEnd, ConnectionError, SingleStreamKind},
    quic::{LayerEnd, ReceiveStream},
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use sakuya_var_int::VarInt;

fn id(value: u32) -> GoawayId {
    GoawayId::new(VarInt::from_u32(value))
}

#[test]
fn a_control_stream_the_peer_stopped_fails_the_next_write_to_it() {
    let mut played = played(Role::Server);
    played.settle();
    let mut control = played
        .peer
        .accept_unidirectional()
        .expect("the control stream");
    control.stop_sending(ErrorCode::H3_NO_ERROR);
    assert!(!played.settle(), "nothing is written yet");
    played.driver.send_goaway(id(4)).unwrap();
    assert!(played.settle());
    assert_eq!(
        played.closed_with(),
        Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM)
    );
    assert_eq!(
        played.end,
        Some(ConnectionEnd::Failed {
            error: ConnectionError::LocalStreamClosed {
                kind: SingleStreamKind::Control
            }
        })
    );
}

#[test]
fn a_critical_stream_stopped_when_it_starts_is_h3_closed_critical_stream() {
    let kinds = [
        SingleStreamKind::Control,
        SingleStreamKind::QpackEncoder,
        SingleStreamKind::QpackDecoder,
    ];
    for (index, kind) in kinds.into_iter().enumerate() {
        let mut played = played(Role::Client);
        // The streams from the `index`th on are stopped before the first
        // write, which is their type.
        played
            .observer
            .stop_streams_opened_from(index as u64, ErrorCode::H3_NO_ERROR);
        assert!(played.settle());
        assert_eq!(
            played.closed_with(),
            Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM),
            "{kind:?}"
        );
        assert_eq!(
            played.end,
            Some(ConnectionEnd::Failed {
                error: ConnectionError::LocalStreamClosed { kind }
            })
        );
    }
}

#[test]
fn a_stream_that_cannot_be_opened_as_the_layer_ended_leaves_the_end_to_the_layer() {
    let mut played = played(Role::Client);
    played.observer.reject_zero_rtt();
    assert!(played.settle());
    assert_eq!(played.closed_with(), None);
    assert_eq!(
        played.end,
        Some(ConnectionEnd::LayerEnded {
            end: LayerEnd::ZeroRttRejected
        })
    );
}
