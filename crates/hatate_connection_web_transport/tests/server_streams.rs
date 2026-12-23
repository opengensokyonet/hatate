//! A client fails the connection when the server opens a bidirectional stream
//! and WebTransport was not negotiated ([RFC 9114 §6.1]), whatever the stream
//! carries.
//!
//! [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
mod common;

use common::{End, Locals, SERVER_CONTROL, Wt};
use hatate_connection::{
    error::{ConnectionEnd, ConnectionError},
    quic::ResetStream as _,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode};

/// A client, and its server, whose control stream has carried `control`.
fn client(control: &[u8]) -> (MemoryLayer, End<Wt>) {
    let (peer, layer) = memory_layers();
    let client = End::new(layer, Role::Client, Locals::default().list());
    peer.open_unidirectional().write(control);
    for _ in 0..4 {
        client.poll_driver();
    }
    assert_eq!(client.layer.closed(), None);
    (peer, client)
}

#[test]
fn a_server_stream_without_web_transport_fails_the_connection() {
    let mut disabled = SERVER_CONTROL;
    disabled[SERVER_CONTROL.len() - 1] = 0;
    let controls: [(&str, &[u8]); 4] = [
        ("no SETTINGS yet", &[]),
        (
            "SETTINGS in part",
            &SERVER_CONTROL[..SERVER_CONTROL.len() - 1],
        ),
        ("no SETTINGS_WT_ENABLED", &[0x00, 0x04, 0x00]),
        ("SETTINGS_WT_ENABLED = 0", &disabled),
    ];
    for (settings, control) in controls {
        for stream in [
            "empty",
            "a WebTransport header",
            "a reserved frame",
            "a reset",
        ] {
            let (peer, client) = client(control);
            let mut opened = peer.open_bidirectional();
            match stream {
                "a WebTransport header" => opened.send.write(&[0x40, 0x41, 0x00]),
                "a reserved frame" => opened.send.write(&[0x21, 0x00]),
                "a reset" => opened.send.reset(ErrorCode::H3_NO_ERROR),
                _ => {}
            }
            for _ in 0..4 {
                client.poll_driver();
            }
            assert!(
                matches!(
                    client.handle.end(),
                    Some(ConnectionEnd::Failed {
                        error: ConnectionError::ServerBidirectionalStream
                    })
                ),
                "{settings}, {stream}: {:?}",
                client.handle.end()
            );
            assert_eq!(
                client.layer.closed(),
                Some((true, ErrorCode::H3_STREAM_CREATION_ERROR)),
                "{settings}, {stream}"
            );
        }
    }
}

#[test]
fn a_server_stream_with_web_transport_waits_for_its_header() {
    let (peer, client) = client(&SERVER_CONTROL);
    let _opened = peer.open_bidirectional();
    for _ in 0..4 {
        client.poll_driver();
    }
    assert!(client.handle.end().is_none());
}
