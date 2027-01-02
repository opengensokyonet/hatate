//! Exercise session credit independently of the larger QUIC limits.
use super::*;
use hatate_connection::quic::StreamDirection::Unidirectional;
use hatate_wire_web_transport::{WtInitialMaxData, WtInitialMaxStreamsUni};
use sakuya_var_int::VarInt;

fn endpoints(pair: &Connected) -> (Http3Handle<Http3Client>, Http3Handle<Http3Server>) {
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
    (client, server)
}

async fn transfer(pair: Connected) {
    let (client, server) = endpoints(&pair);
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

async fn pooled_transfer(pair: Connected) {
    use hatate_connection_web_transport::set_max_sessions;

    let (client, server) = endpoints(&pair);
    client.peer_settings(|_| ()).await.unwrap();
    server.peer_settings(|_| ()).await.unwrap();
    let two = NonZeroUsize::new(2).unwrap();
    set_max_sessions(&client, two).unwrap();
    set_max_sessions(&server, two).unwrap();

    let (mut a, x) = tokio::join!(open_session(&client), accept_session(&server));
    let (mut b, y) = tokio::join!(open_session(&client), accept_session(&server));
    assert_ne!(a.session.id(), b.session.id());
    let ca = spawn_local(a.driver);
    let cb = spawn_local(b.driver);
    let sx = spawn_local(x.driver);
    let sy = spawn_local(y.driver);

    let mut first = a.session.open_unidirectional().await.unwrap();
    let mut second = b.session.open_unidirectional().await.unwrap();
    // Both writers must cross their independent four-byte windows.
    let send = async {
        let (one, two) = tokio::join!(
            first.write_all_unpin(&b"first"[..], ()),
            second.write_all_unpin(&b"second"[..], ()),
        );
        one.unwrap();
        two.unwrap();
        first.finish().unwrap();
        second.finish().unwrap();
    };
    let read_first = async { read_to_end(x.session.accept_unidirectional().await.unwrap()).await };
    let read_second = async { read_to_end(y.session.accept_unidirectional().await.unwrap()).await };
    let ((), (one, eof_one), (two, eof_two)) = tokio::join!(send, read_first, read_second);
    eof_one.unwrap();
    eof_two.unwrap();
    assert_eq!(one, b"first");
    assert_eq!(two, b"second");

    a.writer.finish().unwrap();
    assert_eq!(sx.await.unwrap(), SessionEnd::PeerClosed);
    assert_eq!(ca.await.unwrap(), SessionEnd::LocallyClosed);
    let mut reply = y.session.open_unidirectional().await.unwrap();
    reply.write_all_unpin(&b"live"[..], ()).await.unwrap();
    reply.finish().unwrap();
    let (data, eof) = read_to_end(b.session.accept_unidirectional().await.unwrap()).await;
    eof.unwrap();
    assert_eq!(data, b"live");
    b.writer.finish().unwrap();
    assert_eq!(sy.await.unwrap(), SessionEnd::PeerClosed);
    assert_eq!(cb.await.unwrap(), SessionEnd::LocallyClosed);
}

#[test]
fn pooled_credit_in_memory() {
    run(true, async { pooled_transfer(in_memory().await).await })
}

#[test]
fn pooled_credit_over_udp() {
    run(false, async { pooled_transfer(over_udp().await).await })
}
