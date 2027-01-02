//! WebTransport stream error codes and session IDs on reset streams.
mod common;

use common::{EstablishedPair, complete, default_pair, establish, poll, settle};
use hatate_connection::quic::{ResetStreamAt, StopSending};
use hatate_connection::test_support::{MemoryReadError, MemoryWriteError};
use hatate_connection_web_transport::StreamError;
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_io::prelude::*;
use sakuya_var_int::VarInt;
use std::{
    error::Error,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

fn code(raw: u64) -> ErrorCode {
    ErrorCode::new(VarInt::new(raw).unwrap())
}

#[test]
fn both_directions_distinguish_peer_signals_from_transport_and_local_ones() {
    for (raw, application) in [
        (0x52e4_a40f_a8db, Some(0u32)),
        (0x52e4_a40f_a8f8, Some(29)),
        (0x52e4_a40f_a8f9, None),
        (0x52e4_a40f_a8fa, Some(30)),
        (0x52e5_ac98_3162, Some(u32::MAX)),
        (0x52e5_ac98_3163, None),
        (WT_SESSION_GONE.value().get(), None),
    ] {
        let http = code(raw);
        let pair = EstablishedPair::new();
        let local = pair.client_session.session.clone();
        let mut app = complete(&[&pair.client], local.open_bidirectional())
            .ok()
            .unwrap();
        let mut opposite = pair.server.layer.accept_bidirectional().unwrap();
        opposite.send.write(b"bytes");
        opposite
            .send
            .reset_stream_at(http, VarInt::from_u32(1))
            .unwrap();
        let first = complete(
            &[&pair.client],
            app.receive.read_chunk_unpin(NonZeroUsize::MIN),
        )
        .unwrap()
        .unwrap();
        assert_eq!(first.chunk.as_ref(), b"b");
        for _ in 0..2 {
            let reset = complete(
                &[&pair.client],
                app.receive.read_chunk_unpin(NonZeroUsize::MIN),
            )
            .unwrap_err();
            assert_eq!(reset.peer_code(), Some(http));
            assert_eq!(
                reset.application_code().map(StreamErrorCode::get),
                application
            );
            assert_eq!(
                reset
                    .source()
                    .and_then(|e| e.downcast_ref::<MemoryReadError>()),
                Some(&MemoryReadError::Reset { code: http })
            );
        }
        opposite.receive.stop_sending(http);
        let mut data = b"z".as_slice();
        let Poll::Ready(Err(stop)) = Pin::new(&mut app.send).poll_write(
            &mut Context::from_waker(Waker::noop()),
            &mut data,
            &(),
        ) else {
            panic!()
        };
        assert_eq!(data, b"z");
        assert_eq!(stop.peer_code(), Some(http));
        assert_eq!(
            stop.application_code().map(StreamErrorCode::get),
            application
        );
        assert_eq!(
            stop.source()
                .and_then(|e| e.downcast_ref::<MemoryWriteError>()),
            Some(&MemoryWriteError::Stopped { code: http })
        );
        assert_eq!(app.send.finish().unwrap_err().peer_code(), Some(http));

        let mut another = complete(&[&pair.client], local.open_bidirectional())
            .ok()
            .unwrap();
        let raw = pair.server.layer.accept_bidirectional().unwrap();
        raw.send.fail_transport(http);
        let failed = complete(
            &[&pair.client],
            another.receive.read_chunk_unpin(NonZeroUsize::MIN),
        )
        .unwrap_err();
        assert_eq!(failed.peer_code(), None);
        assert_eq!(failed.application_code(), None);
        assert!(
            matches!(failed,StreamError::Stream{source:MemoryReadError::TransportFailed{code}} if code==http)
        );
        another
            .send
            .reset_at(StreamErrorCode::new(30), VarInt::ZERO)
            .unwrap();
        let Poll::Ready(Err(failed)) = Pin::new(&mut another.send).poll_write(
            &mut Context::from_waker(Waker::noop()),
            &mut data,
            &(),
        ) else {
            panic!()
        };
        assert!(matches!(
            failed,
            StreamError::Stream {
                source: MemoryWriteError::Reset { .. }
            }
        ));
        assert_eq!(failed.peer_code(), None);
    }
}

#[test]
fn error_codes_round_trip_at_group_edges_and_their_holes_do_not() {
    for group in [0, 1, 2, 3, 30, 31, 32, 119, 65535, 123456789, u32::MAX / 30] {
        for delta in 0..30 {
            let Some(app) = (group * 30).checked_add(delta) else {
                continue;
            };
            let code = StreamErrorCode::new(app);
            let wire = code.http_code();
            assert!(!wire.is_reserved());
            assert_eq!(StreamErrorCode::of(wire), Some(code));
        }
        let hole = code(0x52e4_a40f_a8db + 31 * group as u64 + 30);
        assert!(hole.is_reserved());
        assert_eq!(StreamErrorCode::of(hole), None);
    }
}

#[test]
fn a_wide_session_id_counts_only_on_the_initiating_half_of_a_reset_stream() {
    let (client, server) = default_pair();
    let _earlier = (0..16)
        .map(|_| client.layer.open_bidirectional())
        .collect::<Vec<_>>();
    let sessions = establish(&client, &server, "/wide-reset");
    assert_eq!(sessions.client_session.session.id().get().get(), 64);
    let mut local = complete(
        &[&client],
        sessions.client_session.session.open_bidirectional(),
    )
    .unwrap();
    let peer = server.layer.accept_bidirectional().unwrap();
    let one = VarInt::from_u32(1);
    let code = StreamErrorCode::new(30);
    complete(
        &[&client],
        Pin::new(&mut local.send).write_all(b"abc".as_slice(), ()),
    )
    .unwrap();
    local.send.reset_at(code, one).unwrap();
    let prefix = peer.receive.read_available();
    assert_eq!(prefix, [0x40, 0x41, 0x40, 0x40, b'a']);
    assert_eq!(peer.receive.reliable_size(), Some(VarInt::from_u32(5)));

    // Give those exact bytes to the server on another stream. Its own
    // sending direction starts at the first application byte.
    let raw = client.layer.open_bidirectional();
    raw.send.write(&prefix);
    let mut remote = complete(
        &[&client, &server],
        sessions.server_session.session.accept_bidirectional(),
    )
    .unwrap();
    let first = complete(
        &[&client, &server],
        remote.receive.read_chunk_unpin(NonZeroUsize::MIN),
    )
    .unwrap()
    .unwrap();
    assert_eq!(first.chunk.as_ref(), b"a");
    complete(
        &[&client, &server],
        Pin::new(&mut remote.send).write_all(b"reply".as_slice(), ()),
    )
    .unwrap();
    remote.send.reset_at(code, one).unwrap();
    assert_eq!(raw.receive.reliable_size(), Some(one));
    assert_eq!(raw.receive.read_available(), b"r");
}

#[test]
fn a_nonzero_session_id_with_a_wider_encoding_survives_every_split() {
    let (c, s) = default_pair();
    // Delay the first sixteen lower-ID streams. Only the actual CONNECT
    // has bytes for the server to classify.
    let _other = (0..16)
        .map(|_| c.layer.open_bidirectional())
        .collect::<Vec<_>>();
    settle(&c, &s);
    let pair = establish(&c, &s, "/wide");
    let session = pair.client_session;
    assert_eq!(session.session.id().get().get(), 64);
    let streams = session.session.clone();
    for cut in 0..4 {
        c.layer.limit_next_write(cut);
        let Poll::Ready(Ok(mut app)) = poll(pin!(streams.open_unidirectional())) else {
            panic!("the wider header must not delay the open");
        };
        let remote = s.layer.accept_unidirectional().unwrap();
        let mut seen = remote.read_available();
        assert_eq!(seen.len(), cut);
        for _ in cut..3 {
            remote.grant_write(1);
            c.poll_driver();
            let next = remote.read_available();
            assert_eq!(next.len(), 1);
            seen.extend(next);
        }
        remote.grant_write(9);
        c.poll_driver();
        seen.extend(remote.read_available());
        assert_eq!(seen, [0x40, 0x54, 0x40, 0x40]);
        assert!(
            app.reset_at(
                StreamErrorCode::new(0),
                VarInt::new((1u64 << 62) - 1).unwrap()
            )
            .is_err()
        );
        assert_eq!(remote.reset_code(), None);
        complete(&[&c], Pin::new(&mut app).write_all(b"abc".as_slice(), ())).unwrap();
        app.reset_at(StreamErrorCode::new(u32::MAX), VarInt::from_u32(1))
            .unwrap();
        seen.extend(remote.read_available());
        assert_eq!(seen, [0x40, 0x54, 0x40, 0x40, b'a']);
        assert_eq!(remote.reliable_size(), Some(VarInt::from_u32(5)));
        assert_eq!(remote.final_size(), Some(VarInt::from_u32(7)));
        assert_eq!(remote.reset_code(), Some(code(0x52e5_ac98_3162)));
    }
}
