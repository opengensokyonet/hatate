//! The client's request, streams and datagram may all precede its SETTINGS.
mod common;

use bytes::Bytes;
use common::{
    CLIENT_CONTROL, End, Wt, complete, poll, receive, response, wire_connect, write_response,
};
use hatate_connection::{
    RequestStreamFrame,
    quic::{DatagramLayer, StreamIdentity},
    test_support::{MemoryReadError, memory_layers},
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{ClientRequirement, Config, DeclareSessionError, Session};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_web_transport::{WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE};
use nitori_driver::nitori_hetero::list::list;
use nitori_io::ReadChunkHostExt as _;
use sakuya_var_int::VarInt;
use std::{num::NonZeroUsize, pin::pin, task::Poll};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Accept,
    Refuse,
    Disabled,
}

fn arrival(split: usize, data_first: bool, result: Outcome) {
    let (peer, layer) = memory_layers();
    let server = End::<Wt>::new(
        layer,
        Role::Server,
        hatate_connection::protocol::PartLocals(list![
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            hatate_connection_datagram::Config::enabled(),
            Config {
                early: hatate_connection_web_transport::EarlyStreams {
                    limit: 2,
                    ..Default::default()
                },
                ..Config::enabled()
            }
        ]),
    );
    server.poll_driver();
    let mut settings = CLIENT_CONTROL;
    if result == Outcome::Disabled {
        // SETTINGS_H3_DATAGRAM = 0, which leaves the client short of what
        // WebTransport requires.
        assert_eq!(settings[3..5], [0x33, 0x01]);
        settings[4] = 0;
    }
    let control = peer.open_unidirectional();
    control.write(&settings[..split]);
    let connect = peer.open_bidirectional();
    if !data_first {
        connect.send.write(&wire_connect());
    }
    let uni = peer.open_unidirectional();
    uni.write(&[0x40, 0x54, 0, b'u']);
    let bi = peer.open_bidirectional();
    bi.send.write(&[0x40, 0x41, 0, b'b']);
    peer.send_datagram(Bytes::from_static(b"\0early")).unwrap();
    server.poll_driver();
    // Confirm that the first two starts have actually consumed the quota.
    let mut full = peer.open_bidirectional();
    full.send.write(&[0x40, 0x41, 0]);
    let error = complete(&[&server], full.receive.read_chunk_unpin(NonZeroUsize::MIN)).unwrap_err();
    assert!(matches!(error,MemoryReadError::Reset{code} if code==WT_BUFFERED_STREAM_REJECTED));
    assert_eq!(full.send.stopped(), Some(WT_BUFFERED_STREAM_REJECTED));
    assert_eq!(uni.stopped(), None);
    assert_eq!(bi.receive.reset_code(), None);
    if data_first {
        connect.send.write(&wire_connect());
    }
    let mut request = complete(&[&server], server.handle.accept_request()).unwrap();
    assert!(matches!(
        complete(
            &[&server],
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    if split < settings.len() {
        // Repeated declaration attempts must leave both halves and both queues intact.
        for _ in 0..2 {
            let Err(DeclareSessionError::SettingsPending { request: again }) =
                Session::declare(request)
            else {
                panic!("accepted a partial SETTINGS at {split}")
            };
            request = again;
            assert_eq!(connect.send.stopped(), None);
            assert_eq!(connect.receive.reset_code(), None);
            assert_eq!(uni.stopped(), None);
            assert_eq!(bi.send.stopped(), None);
        }
        control.write(&settings[split..]);
    }
    complete(&[&server], server.handle.peer_settings(|_| ())).unwrap();
    let attempt = Session::declare(request);
    if result == Outcome::Disabled {
        assert!(matches!(
            attempt,
            Err(DeclareSessionError::ClientRequirementNotMet {
                requirement: ClientRequirement::H3Datagram
            })
        ));
        assert_eq!(connect.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(
            connect.receive.reset_code(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
    } else {
        let session = attempt.unwrap();
        let streams = session.share();
        let mut receiver = session.datagram_receiver().clone();
        let mut other = receiver.clone();
        let mut d = pin!(receive(&mut other));
        let mut a = pin!(streams.accept_unidirectional());
        let mut b = pin!(streams.accept_bidirectional());
        assert!(poll(d.as_mut()).is_pending());
        assert!(poll(a.as_mut()).is_pending());
        assert!(poll(b.as_mut()).is_pending());
        let outcome = write_response(
            &[&server],
            session,
            response(if result == Outcome::Accept { 200 } else { 403 }),
        );
        if result == Outcome::Accept {
            assert!(matches!(
                outcome,
                hatate_connection_web_transport::Handshake::Established(_)
            ));
            assert_eq!(poll(d), Poll::Ready(Ok(Some(Bytes::from_static(b"early")))));
            let Poll::Ready(Ok(mut incoming)) = poll(a) else {
                panic!("missing single direction")
            };
            let Poll::Ready(Ok(mut both)) = poll(b) else {
                panic!("missing bidirectional stream")
            };
            assert_eq!(incoming.id(), uni.stream_id());
            assert_eq!(both.receive.id(), bi.send.stream_id());
            for (io, byte) in [(&mut incoming, b'u'), (&mut both.receive, b'b')] {
                let delivered = complete(&[&server], io.read_chunk_unpin(NonZeroUsize::MIN))
                    .unwrap()
                    .unwrap();
                assert_eq!(delivered.chunk.as_ref(), &[byte]);
            }
            assert!(poll(pin!(receive(&mut receiver))).is_pending());
            assert!(poll(pin!(streams.accept_unidirectional())).is_pending());
            assert!(poll(pin!(streams.accept_bidirectional())).is_pending());
            assert!(server.handle.end().is_none());
            return;
        }
        assert_eq!(poll(d), Poll::Ready(Ok(None)));
        assert!(matches!(poll(a), Poll::Ready(Err(_))));
        assert!(matches!(poll(b), Poll::Ready(Err(_))));
    }
    assert_eq!(uni.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(bi.send.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(bi.receive.reset_code(), Some(WT_SESSION_GONE));
    assert_eq!(bi.receive.reliable_size(), Some(VarInt::ZERO));
    assert!(server.handle.end().is_none());
}

#[test]
fn only_complete_settings_and_an_accepted_response_release_early_data() {
    for result in [Outcome::Accept, Outcome::Refuse, Outcome::Disabled] {
        for first in [true, false] {
            for split in 0..=CLIENT_CONTROL.len() {
                arrival(split, first, result);
            }
        }
    }
}
