//! What a client does about the bidirectional streams that the server opens.
//! Without WebTransport they fail the connection ([RFC 9114 §6.1]), whatever
//! they carry. With it, a stream that carries nothing ends alone.
//!
//! [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
mod common;

use common::{End, Locals, SERVER_CONTROL, Wt, default_pair, get, request_streams, settle};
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
            "an end",
            "part of a type and an end",
        ] {
            let (peer, client) = client(control);
            let mut opened = peer.open_bidirectional();
            match stream {
                "a WebTransport header" => opened.send.write(&[0x40, 0x41, 0x00]),
                "a reserved frame" => opened.send.write(&[0x21, 0x00]),
                "a reset" => opened.send.reset(ErrorCode::H3_NO_ERROR),
                "an end" => opened.send.end(),
                "part of a type and an end" => {
                    opened.send.write(&[0x40]);
                    opened.send.end();
                }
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
    let opened = peer.open_bidirectional();
    let settle = || {
        for _ in 0..4 {
            client.poll_driver();
        }
    };
    settle();
    assert_eq!(client.handle.end(), None);
    assert_eq!(opened.receive.reset_code(), None);
    // no header comes: the wait ends with the stream
    opened.send.end();
    settle();
    assert_eq!(client.handle.end(), None);
    assert_eq!(
        opened.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
}

/// How the server stops sending.
#[derive(Clone, Copy, Debug)]
enum Stop {
    End,
    Reset,
}

#[test]
fn a_server_stream_that_says_nothing_ends_alone() {
    // a reserved frame says nothing (RFC 9114 §7.2.8), and a reset can come
    // within the first value
    let streams: [(&[u8], Stop); 5] = [
        (&[], Stop::End),
        (&[], Stop::Reset),
        (&[0x21, 0x01, 0xff], Stop::End),
        (&[0x21, 0x01, 0xff], Stop::Reset),
        (&[0x40], Stop::Reset),
    ];
    for (bytes, stop) in streams {
        let (c, s) = default_pair();
        settle(&c, &s);
        let mut opened = s.layer.open_bidirectional();
        opened.send.write(bytes);
        match stop {
            Stop::End => opened.send.end(),
            Stop::Reset => opened.send.reset(ErrorCode::H3_NO_ERROR),
        }
        settle(&c, &s);
        assert_eq!(c.handle.end(), None, "{bytes:?}, {stop:?}");
        assert_eq!(
            opened.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_CANCELLED),
            "{bytes:?}, {stop:?}"
        );
        // the connection still carries requests
        let _http = request_streams(&c, &s, get());
    }
}

#[test]
fn a_server_stream_that_is_cut_short_before_its_first_value_fails_the_connection() {
    // the type, or the length or payload of a reserved frame, is cut short
    // (RFC 9114 §7.1)
    for bytes in [&[0x40][..], &[0x21], &[0x21, 0x02, 0xff]] {
        let (c, s) = default_pair();
        settle(&c, &s);
        let opened = s.layer.open_bidirectional();
        opened.send.write(bytes);
        opened.send.end();
        settle(&c, &s);
        assert_eq!(
            c.layer.closed(),
            Some((true, ErrorCode::H3_FRAME_ERROR)),
            "{bytes:?}"
        );
    }
}
