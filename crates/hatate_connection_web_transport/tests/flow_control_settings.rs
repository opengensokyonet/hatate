//! The initial limits of session flow control that a peer sends do not apply
//! while this endpoint sends none ([draft §5.1]).
//!
//! [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
mod common;

use common::{End, Locals, Wt, complete, connect, read_response, wire_headers};
use hatate_connection::{HeadersFrame, test_support::memory_layers};
use hatate_connection_web_transport::Session;
use hatate_wire::Role;
use hatate_wire_web_transport::{
    WtInitialMaxData, WtInitialMaxStreamsBidi, WtInitialMaxStreamsUni,
};
use nitori_codec::EncodeInto as _;
use nitori_io::prelude::*;
use std::{iter, pin::Pin};

/// The control stream of a bare server: the settings of
/// [`common::SERVER_CONTROL`], and 1 for each of
/// SETTINGS_WT_INITIAL_MAX_STREAMS_UNI (0x2b64),
/// SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI (0x2b65) and
/// SETTINGS_WT_INITIAL_MAX_DATA (0x2b61).
const CONTROL: [u8; 21] = [
    0x00, 0x04, 0x12, 0x08, 0x01, 0x33, 0x01, 0xa0, 0xb8, 0x93, 0x3b, 0x01, 0x6b, 0x64, 0x01, 0x6b,
    0x65, 0x01, 0x6b, 0x61, 0x01,
];

#[test]
fn a_session_goes_past_the_limits_of_the_peer_when_only_the_peer_sent_any() {
    let (layer, peer) = memory_layers();
    let client = End::<Wt>::new(layer, Role::Client, Locals::default().list());
    client.poll_driver();
    let control = peer.accept_unidirectional().unwrap();
    let sent = control.read_available();
    for identifier in [[0x6b, 0x64], [0x6b, 0x65], [0x6b, 0x61]] {
        assert!(
            !sent.windows(2).any(|bytes| bytes == identifier),
            "the client sent {identifier:x?} in {sent:x?}"
        );
    }
    peer.open_unidirectional().write(&CONTROL);
    let limits = complete(
        &[&client],
        client.handle.peer_settings(|settings| {
            (
                settings
                    .find::<WtInitialMaxStreamsUni>()
                    .unwrap()
                    .value()
                    .get()
                    .get(),
                settings
                    .find::<WtInitialMaxStreamsBidi>()
                    .unwrap()
                    .value()
                    .get()
                    .get(),
                settings
                    .find::<WtInitialMaxData>()
                    .unwrap()
                    .value()
                    .get()
                    .get(),
            )
        }),
    )
    .unwrap();
    assert_eq!(limits, (1, 1, 1));

    let mut request = complete(&[&client], client.handle.open_request()).unwrap();
    complete(
        &[&client],
        HeadersFrame(connect("/session"))
            .encode_into(request.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    let session = Session::declare(request).unwrap();
    client.poll_driver();
    let stream = peer.accept_bidirectional().unwrap();
    stream.send.write(&wire_headers(&[(b":status", b"200")]));
    let session = crate::common::running(read_response(&client, &client, session, 200));

    let streams = session.session.clone();
    let mut open = Vec::new();
    for _ in 0..3 {
        let mut one = complete(&[&client], streams.open_unidirectional()).unwrap();
        complete(
            &[&client],
            Pin::new(&mut one).write_all(b"abc".as_slice(), ()),
        )
        .unwrap();
        let both = complete(&[&client], streams.open_bidirectional()).unwrap();
        let mut send = both.send;
        complete(
            &[&client],
            Pin::new(&mut send).write_all(b"def".as_slice(), ()),
        )
        .unwrap();
        open.push((one, send, both.receive));
    }
    // The client's QPACK streams may be among the unidirectional ones.
    let one = iter::from_fn(|| peer.accept_unidirectional())
        .filter(|stream| stream.read_available().ends_with(b"abc"))
        .count();
    let both = iter::from_fn(|| peer.accept_bidirectional())
        .filter(|stream| stream.receive.read_available().ends_with(b"def"))
        .count();
    assert_eq!((one, both), (3, 3));
    assert!(client.handle.end().is_none());
}
