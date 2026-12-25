use hatate_connection::{ConnectionComposition, Http, LayerChoices, test_support::MemoryLayer};

use super::*;

struct Host;
hatate_connection::composition!(
    impl for Host: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_datagram::Part,
        crate::Part,
    ]
);

fn uses_datagrams(protocol: &'static str) -> bool {
    let protocol = Protocol::from_static(protocol).unwrap();
    <<Host as ConnectionComposition>::Protocol as TrackRequestStreams<Host>>::uses_datagrams(
        &protocol,
    )
}

#[test]
fn a_composition_with_webtransport_knows_that_its_protocol_uses_datagrams() {
    assert!(uses_datagrams("webtransport-h3"));
    assert!(uses_datagrams("WebTransport-H3"));
    for other in [
        "webtransport",
        "webtransport-h3/1",
        "connect-udp",
        "websocket",
    ] {
        assert!(!uses_datagrams(other), "{other}");
    }
}
