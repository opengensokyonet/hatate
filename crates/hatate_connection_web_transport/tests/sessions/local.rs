use super::*;
use hatate_connection::quic::LocalTransportError;

#[test]
fn draft17_checks_each_local_transport_parameter_on_both_roles() {
    for missing_datagrams in [true, false] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, connect("/wt"));
        let expected = if missing_datagrams {
            server.layer.set_datagram_frame_limits(None);
            client.layer.set_datagram_frame_limits(None);
            LocalTransportError::DatagramsDisabled
        } else {
            server.layer.set_peer_advertises_reset_stream_at(false);
            client.layer.set_peer_advertises_reset_stream_at(false);
            LocalTransportError::ResetStreamAtDisabled
        };
        let Err(DeclareSessionError::LocalTransport {
            source,
            request: _client,
        }) = Session::declare(streams.client)
        else {
            panic!("expected local failure on client")
        };
        assert_eq!(source, expected);
        let Err(DeclareSessionError::LocalTransport {
            source,
            request: _server,
        }) = Session::declare(streams.server)
        else {
            panic!("expected local failure on server")
        };
        assert_eq!(source, expected);
    }
}
