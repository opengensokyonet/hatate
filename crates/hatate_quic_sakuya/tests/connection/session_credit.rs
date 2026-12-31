//! Exercise session credit independently of the larger QUIC limits.
use super::*;
use hatate_connection::quic::StreamDirection::Unidirectional;
use hatate_wire_web_transport::{WtInitialMaxData, WtInitialMaxStreamsUni};
use sakuya_var_int::VarInt;

async fn transfer(pair: Connected) {
    let mut wt = hatate_connection_web_transport::Config::enabled();
    wt.settings.initial_max_streams_uni =
        Some(WtInitialMaxStreamsUni::new(VarInt::from_u32(1)).unwrap());
    wt.settings.initial_max_data = Some(WtInitialMaxData::new(VarInt::from_u32(4)));
    let dg = hatate_connection_datagram::Config::enabled();
    let (client, _) = Http3Client::start_web_transport(
        quic_layer(&pair.client.layer),
        Default::default(),
        dg,
        wt,
    );
    let (server, _) = Http3Server::start_web_transport(
        quic_layer(&pair.server.layer),
        Default::default(),
        dg,
        wt,
    );
    let (mut a, b) = tokio::join!(open_session(&client), accept_session(&server));
    let left = spawn_local(a.driver);
    let right = spawn_local(b.driver);
    for _ in 0..2 {
        a.session.wait_for_credit(Unidirectional).await.unwrap();
        let mut stream = a.session.open_unidirectional().await.unwrap();
        assert!(!a.session.can_open(Unidirectional).unwrap());
        let mut write = pin!(async move {
            stream.write_all_unpin(&b"ninebytes"[..], ()).await.unwrap();
            stream.finish().unwrap();
        });
        assert!(crate::ends::poll_once(write.as_mut()).await.is_pending());
        let remote = b.session.accept_unidirectional().await.unwrap();
        let (_, (data, end)) = tokio::join!(write, read_to_end(remote));
        end.unwrap();
        assert_eq!(data, b"ninebytes");
    }
    a.writer.finish().unwrap();
    assert_eq!(right.await.unwrap(), SessionEnd::PeerClosed);
    assert_eq!(left.await.unwrap(), SessionEnd::LocallyClosed);
}

#[test]
fn session_credit_in_memory() {
    run(true, async { transfer(in_memory().await).await })
}
#[test]
fn session_credit_over_udp() {
    run(false, async { transfer(over_udp().await).await })
}
