//! Opening waits for a stream number only. The connection driver writes the
//! header independently of the application and its data.
mod common;
use common::{EstablishedPair, complete, poll};
use hatate_connection::quic::{StopSending, StreamIdentity};
use hatate_connection_web_transport::Commitment;
use hatate_wire_web_transport::StreamErrorCode;
use nitori_io::prelude::*;
use sakuya_var_int::VarInt;
use std::{
    pin::{Pin, pin},
    task::Poll,
};

#[test]
fn opening_uses_one_number_even_when_none_of_the_header_fits() {
    let pair = EstablishedPair::new();
    let h = pair.client_session.session.clone();
    let layer = &pair.client.layer;
    layer.limit_unidirectional_streams(3);
    layer.limit_next_write(0);
    let mut group: Vec<_> = (0..16).map(|_| Box::pin(h.open_unidirectional())).collect();
    for x in &mut group {
        assert!(poll(x.as_mut()).is_pending())
    }
    assert!(pair.server.layer.accept_unidirectional().is_none());
    layer.limit_unidirectional_streams(4);
    let Poll::Ready(Ok(sent)) = poll(group[0].as_mut()) else {
        panic!("the peer permitted one more stream")
    };
    for x in &mut group[1..] {
        assert!(poll(x.as_mut()).is_pending())
    }
    drop(group);
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    assert_eq!(raw.stream_id(), sent.id());
    assert!(raw.read_available().is_empty());
    assert!(pair.server.layer.accept_unidirectional().is_none());
    raw.grant_write(3);
    pair.client.poll_driver();
    assert_eq!(raw.read_available(), [0x40, 0x54, 0]);
}

#[test]
fn a_bidirectional_stream_can_wait_for_the_first_reply_without_writing_a_payload() {
    let pair = EstablishedPair::new();
    pair.server.layer.limit_next_write(0);
    let h = pair.server_session.session.clone();
    let mut opened = complete(&[&pair.server], h.open_bidirectional()).unwrap();
    let peer = pair.client.layer.accept_bidirectional().unwrap();
    assert_eq!(peer.send.stream_id(), opened.send.id());
    let mut reply = Vec::new();
    {
        let mut waiting = pin!(Pin::new(&mut opened.receive).read_to_end(&mut reply));
        assert!(poll(waiting.as_mut()).is_pending());
        peer.receive.grant_write(2);
        pair.server.poll_driver();
        assert_eq!(peer.receive.read_available(), [0x40, 0x41]);
        peer.receive.grant_write(1);
        pair.server.poll_driver();
        assert_eq!(peer.receive.read_available(), [0]);
        peer.send.write(b"hello");
        peer.send.end();
        complete(&[&pair.server], waiting).unwrap();
    }
    assert_eq!(reply, b"hello");
}

#[test]
fn a_pending_header_survives_fin_and_cancelling_an_acknowledgement_wait() {
    let pair = EstablishedPair::new();
    pair.client.layer.limit_next_write(1);
    let h = pair.client_session.session.clone();
    let mut send = complete(&[&pair.client], h.open_unidirectional()).unwrap();
    let peer = pair.server.layer.accept_unidirectional().unwrap();
    send.finish().unwrap();
    assert!(poll(pin!(send.all_data_committed())).is_pending());
    assert!(!peer.acknowledge_fin());
    assert!(!peer.finished());
    peer.grant_write(2);
    pair.client.poll_driver();
    assert_eq!(peer.read_available(), [0x40, 0x54, 0]);
    assert!(peer.finished());
    assert!(peer.acknowledge_fin());
    assert!(matches!(
        poll(pin!(send.all_data_committed())),
        Poll::Ready(Ok(Commitment::Fin))
    ));
}

#[test]
fn all_terminal_operations_wait_for_the_complete_stream_header() {
    enum Cause {
        Abandoned,
        ApplicationReset,
        PeerStop,
    }
    for cause in [Cause::Abandoned, Cause::ApplicationReset, Cause::PeerStop] {
        let pair = EstablishedPair::new();
        let h = pair.client_session.session.clone();
        pair.client.layer.limit_next_write(0);
        let mut send = complete(&[&pair.client], h.open_unidirectional()).unwrap();
        let mut peer = pair.server.layer.accept_unidirectional().unwrap();
        let code = match cause {
            Cause::Abandoned => StreamErrorCode::new(0),
            Cause::ApplicationReset => {
                let chosen = StreamErrorCode::new(13);
                assert!(send.reset_at(chosen, VarInt::from_u32(1)).is_err());
                send.reset_at(chosen, VarInt::ZERO).unwrap();
                chosen
            }
            Cause::PeerStop => {
                let chosen = StreamErrorCode::new(94);
                peer.stop_sending(chosen.http_code());
                chosen
            }
        };
        drop(send);
        peer.grant_write(2);
        pair.client.poll_driver();
        assert_eq!(peer.reset_code(), None);
        assert_eq!(peer.read_available(), [0x40, 0x54]);
        peer.grant_write(1);
        pair.client.poll_driver();
        assert_eq!(peer.read_available(), [0]);
        assert_eq!(peer.reset_code(), Some(code.http_code()));
        assert_eq!(peer.reliable_size(), Some(VarInt::from_u32(3)));
    }
}
