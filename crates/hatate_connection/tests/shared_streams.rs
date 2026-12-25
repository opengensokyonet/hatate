//! HTTP/3 must check ownership before using a stream end from the layer.
mod common;

use std::{pin::pin, task::Poll};

use common::{
    CONTROL_WITH_SETTINGS, poll_once,
    qpack::static_get,
    spy::{SpyConn, SpyLayer},
};
use hatate_connection::{
    ConnectionConfig, NameListPolicy, OpenRequestError,
    error::{ConnectionEnd, ConnectionError},
    protocol::StreamSide,
    quic::{StreamId, StreamIdentity},
    test_support::{MemoryBidirectionalStream, MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode};
use sakuya_var_int::VarInt;

fn expect_failure(layer: MemoryLayer, role: Role, stream: StreamId, side: StreamSide) {
    let spy = SpyLayer::new(layer.clone());
    spy.mark_shared(stream, side);
    let mut connection =
        SpyConn::<NameListPolicy>::new(spy.clone(), role, ConnectionConfig::default());
    for _ in 0..30 {
        connection.poll_step();
        if connection.end.is_some() {
            break;
        }
    }
    let expected = ConnectionEnd::Failed {
        error: ConnectionError::SharedStream { stream, side },
    };
    assert_eq!(connection.end, Some(expected.clone()));
    assert_eq!(connection.handle.end(), Some(expected));
    assert_eq!(layer.closed(), Some((true, ErrorCode::H3_INTERNAL_ERROR)));
    assert!(!spy.shared_stream_io(), "{stream:?} {side:?}");
}

#[test]
fn a_shared_local_control_or_qpack_stream_never_gets_its_type() {
    // The client opens control, QPACK encoder and QPACK decoder, in order.
    for (index, id) in [2, 6, 10].into_iter().enumerate() {
        let (client, peer) = memory_layers();
        let stream = StreamId::new(VarInt::from_u32(id));
        expect_failure(client, Role::Client, stream, StreamSide::Send);
        for _ in 0..index {
            peer.accept_unidirectional().unwrap();
        }
        let end = peer.accept_unidirectional().unwrap();
        assert_eq!(end.stream_id(), stream);
        assert!(end.read_available().is_empty());
        assert!(!end.finished());
        assert_eq!(end.reset_code(), None);
    }
}

#[test]
fn a_shared_peer_stream_is_not_read_even_to_identify_its_type() {
    for wire in [b"".as_slice(), &[0, 4, 0], &[2], &[3]] {
        let (peer, server) = memory_layers();
        let end = peer.open_unidirectional();
        end.write(wire);
        expect_failure(server, Role::Server, end.stream_id(), StreamSide::Receive);
        assert_eq!(end.stopped(), None);
    }
}

const SHARED_SIDES: [&[StreamSide]; 3] = [
    &[StreamSide::Receive],
    &[StreamSide::Send],
    &[StreamSide::Receive, StreamSide::Send],
];

fn assert_abandoned(spy: &SpyLayer, peer: &MemoryBidirectionalStream) {
    assert!(!spy.shared_stream_io());
    assert_eq!(peer.send.stopped(), Some(ErrorCode::H3_INTERNAL_ERROR));
    assert_eq!(
        peer.receive.reset_code(),
        Some(ErrorCode::H3_INTERNAL_ERROR)
    );
    assert!(peer.receive.read_available().is_empty());
    assert!(!peer.receive.finished());
}

#[test]
fn opening_a_shared_request_fails_only_that_open_and_reports_receive_first() {
    let (client, peer) = memory_layers();
    let spy = SpyLayer::new(client);
    let mut connection =
        SpyConn::<NameListPolicy>::new(spy.clone(), Role::Client, ConnectionConfig::default());
    connection.poll_step();
    let handle = &connection.handle;
    for (id, sides) in [0, 4, 8].into_iter().zip(SHARED_SIDES) {
        let stream = StreamId::new(VarInt::from_u32(id));
        for &side in sides {
            spy.mark_shared(stream, side);
        }
        let Poll::Ready(Err(OpenRequestError::SharedStream { source })) =
            poll_once(&mut pin!(handle.open_request()))
        else {
            panic!("expected a shared end on {stream:?}")
        };
        assert_eq!(source.stream, stream);
        assert_eq!(source.side, sides[0]);
        let raw = peer.accept_bidirectional().unwrap();
        assert_eq!(raw.send.stream_id(), stream);
        assert_abandoned(&spy, &raw);
        assert_eq!(handle.end(), None);
    }
    let Poll::Ready(Ok(mut request)) = poll_once(&mut pin!(handle.open_request())) else {
        panic!("the next unshared request should open")
    };
    let raw = peer.accept_bidirectional().unwrap();
    assert_eq!(request.send.http().id(), raw.send.stream_id());
    assert_eq!(peer.closed(), None);
}

fn drive(connection: &mut SpyConn<NameListPolicy>) {
    for _ in 0..30 {
        connection.poll_step();
    }
}

#[test]
fn a_shared_arrival_does_not_satisfy_accept_or_block_the_next_request() {
    let (peer, server) = memory_layers();
    let spy = SpyLayer::new(server);
    let mut connection =
        SpyConn::<NameListPolicy>::new(spy.clone(), Role::Server, ConnectionConfig::default());
    let handle = connection.handle.clone();
    let control = peer.open_unidirectional();
    control.write(&CONTROL_WITH_SETTINGS);
    drive(&mut connection);
    let mut accepting = pin!(handle.accept_request());
    assert!(poll_once(&mut accepting).is_pending());

    for sides in SHARED_SIDES {
        let raw = peer.open_bidirectional();
        let stream = raw.send.stream_id();
        for &side in sides {
            spy.mark_shared(stream, side);
        }
        raw.send.write(&static_get());
        drive(&mut connection);
        assert_abandoned(&spy, &raw);
        assert!(poll_once(&mut accepting).is_pending());
        assert_eq!(connection.end, None);
    }
    // A decoder stream type and one cancellation for each abandoned request.
    assert_eq!(spy.decoder_bytes(), [0x03, 0x40, 0x44, 0x48]);
    let next = peer.open_bidirectional();
    next.send.write(&static_get());
    drive(&mut connection);
    let Poll::Ready(Ok(mut request)) = poll_once(&mut accepting) else {
        panic!("expected the unshared request")
    };
    assert_eq!(request.receive.http().id(), next.send.stream_id());
    assert_eq!(peer.closed(), None);
}

#[test]
fn a_client_checks_ownership_before_judging_a_server_stream() {
    let (client, peer) = memory_layers();
    let spy = SpyLayer::new(client);
    let mut connection =
        SpyConn::<NameListPolicy>::new(spy.clone(), Role::Client, ConnectionConfig::default());
    let raw = peer.open_bidirectional();
    spy.mark_shared(raw.send.stream_id(), StreamSide::Send);
    drive(&mut connection);
    assert_abandoned(&spy, &raw);
    assert_eq!(connection.end, None);
    assert_eq!(peer.closed(), None);
    // No QPACK cancellation for a server-initiated stream.
    assert_eq!(spy.decoder_bytes(), [0x03]);
}
