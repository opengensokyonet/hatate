//! Requests in 0-RTT: the server answers them before the handshake completed or
//! after, and a client whose 0-RTT the server rejects asks again on the layer
//! that follows.
use std::{pin::pin, time::Duration};

use bytes::Bytes;
use hatate_connection::{
    HeadersFrame, RequestStreamFrame,
    error::ConnectionEnd,
    quic::{BidirectionalStream, DatagramLayer as _, LayerEnd, QuicLayer as _},
};
use hatate_connection_extended_connect::Headers;
use hatate_wire_datagram::H3Datagram;
use kasen_handshake::client::checks::encrypted_extensions::EarlyDataOutcome;
use nitori_codec::EncodeInto as _;
use sakuya_connection::prelude::*;
use sakuya_var_int::VarInt;

use crate::{
    Http3Client, Http3Handle, Http3Server, close,
    endpoints::{
        Service, Sessions,
        owned::{Started, start_in_memory},
    },
    ends::poll_once,
    exchange, get, ok, quic_layer, run,
};

/// Answers the next request, which has no content, without content.
async fn answer(http: &Http3Handle<Http3Server>) {
    let BidirectionalStream {
        mut receive,
        mut send,
    } = http.accept_request().await.unwrap();
    let head = receive
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
        .unwrap();
    let Some(RequestStreamFrame::Headers(head)) = head else {
        panic!("a request starts with its headers");
    };
    assert_eq!(head.unwrap(), get());
    let end = receive
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
        .unwrap();
    assert!(end.is_none());
    HeadersFrame(ok())
        .encode_into(send.part_mut::<hatate_connection::Http>())
        .await
        .unwrap();
    send.take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
}

/// Sends a request, and reads its answer to the end.
async fn ask(http: &Http3Handle<Http3Client>) {
    let BidirectionalStream {
        mut receive,
        mut send,
    } = http.open_request().await.unwrap();
    HeadersFrame(get())
        .encode_into(send.part_mut::<hatate_connection::Http>())
        .await
        .unwrap();
    send.take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
    let head = receive
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
        .unwrap();
    assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
    let end = receive
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
        .unwrap();
    assert!(end.is_none());
}

/// Sessions that a connection to a server with the default [`Service`] left.
async fn resumable() -> Sessions {
    let sessions = Sessions::new();
    let connected = start_in_memory(&sessions, Service::default())
        .await
        .established()
        .await;
    exchange(
        connected,
        async |http| answer(&http).await,
        async |http| {
            ask(http).await;
            // the tickets come after the handshake
            tokio::time::sleep(Duration::from_millis(100)).await;
        },
    )
    .await;
    sessions
}

/// Sends a request in 0-RTT to a server that rejects it, and gives the
/// connection, on which the client has a new layer then.
async fn rejected(sessions: &Sessions, service: Service) -> Started {
    let started = start_in_memory(sessions, service).await;
    let early = started.client.early().await.unwrap();
    let layer = quic_layer(&early.expect("the client has a ticket"));
    let http = Http3Client::start(layer.clone());
    let BidirectionalStream {
        mut receive,
        mut send,
    } = http.open_request().await.unwrap();
    HeadersFrame(get())
        .encode_into(send.part_mut::<hatate_connection::Http>())
        .await
        .unwrap();
    send.take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
    assert_eq!(http.end(), None);

    receive
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
        .unwrap_err();
    assert_eq!(layer.ended().await, LayerEnd::ZeroRttRejected);
    let end = http.peer_settings(|_| ()).await.unwrap_err().end;
    assert_eq!(
        end,
        ConnectionEnd::LayerEnded {
            end: LayerEnd::ZeroRttRejected
        }
    );
    assert!(http.open_request().await.is_err());

    let facts = started.client.handshake_completed().await.unwrap();
    assert_eq!(facts.early_data, EarlyDataOutcome::Rejected);
    started
}

#[test]
fn a_request_in_0_rtt_is_answered_before_the_handshake_completes() {
    run(true, async {
        let sessions = resumable().await;
        let Started { client, server, .. } = &start_in_memory(&sessions, Service::default()).await;
        let early = client.early().await.unwrap();
        let early = early.expect("the client has a ticket");
        let http = Http3Client::start(quic_layer(&early));
        let answered = async {
            let layer = server.early().await.unwrap();
            let serving = Http3Server::start(quic_layer(&layer.expect("the server has a layer")));
            answer(&serving).await;
            let completed = pin!(server.handshake_completed());
            assert!(poll_once(completed).await.is_pending());
            serving
        };
        let ((), serving) = tokio::join!(ask(&http), answered);

        let facts = client.handshake_completed().await.unwrap();
        assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
        assert!(server.handshake_completed().await.unwrap().resumed);
        // HTTP/3 goes on with the settings of the server
        http.peer_settings(|_| ()).await.unwrap();
        tokio::join!(ask(&http), answer(&serving));
        close(&http, server).await;
    });
}

#[test]
fn a_server_that_waits_for_the_handshake_finds_the_request_in_0_rtt() {
    run(true, async {
        let sessions = resumable().await;
        let Started { client, server, .. } = &start_in_memory(&sessions, Service::default()).await;
        let early = client.early().await.unwrap();
        let http = Http3Client::start(quic_layer(&early.expect("the client has a ticket")));
        let answered = async {
            let layer = server.established().await.unwrap();
            let serving = Http3Server::start(quic_layer(&layer));
            answer(&serving).await;
        };
        tokio::join!(ask(&http), answered);

        let facts = client.handshake_completed().await.unwrap();
        assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
        close(&http, server).await;
    });
}

#[test]
fn a_rejected_request_goes_again_on_the_layer_that_follows() {
    run(true, async {
        let sessions = resumable().await;
        // less than the client remembers, so the server rejects 0-RTT
        let service = Service {
            max_datagram_frame_size: Some(VarInt::from_u32(1200)),
            ..Service::default()
        };
        let Started { client, server, .. } = &rejected(&sessions, service).await;
        assert!(server.handshake_completed().await.unwrap().resumed);

        let http = Http3Client::start(quic_layer(&client.established().await.unwrap()));
        let serving = Http3Server::start(quic_layer(&server.established().await.unwrap()));
        tokio::join!(ask(&http), answer(&serving));
        close(&http, server).await;
        // what the client sent in 0-RTT did not come
        assert!(serving.accept_request().await.is_err());
    });
}

/// A server must not accept 0-RTT when its settings no longer allow what the
/// client may remember (RFC 9114 §7.2.4.2). One whose target tells its settings
/// apart does not resume the session.
#[test]
fn a_server_with_lower_settings_and_a_target_of_their_own_rejects_0_rtt() {
    run(true, async {
        let sessions = resumable().await;
        let service = Service {
            target: "web without datagrams",
            ..Service::default()
        };
        let Started { client, server, .. } = &rejected(&sessions, service).await;
        assert!(!server.handshake_completed().await.unwrap().resumed);

        let http = Http3Client::start(quic_layer(&client.established().await.unwrap()));
        let serving = Http3Server::start_with(
            quic_layer(&server.established().await.unwrap()),
            hatate_connection_datagram::Config {
                h3_datagram: None,
                ..Default::default()
            },
        );
        tokio::join!(ask(&http), answer(&serving));
        let datagrams = http.peer_settings(|settings| settings.find::<H3Datagram>());
        assert_eq!(datagrams.await.unwrap(), None);
        close(&http, server).await;
    });
}

/// The layer of a server tells of each datagram whether it came in 0-RTT, which
/// can be replayed (RFC 9001 §9.2). A client cannot send an HTTP datagram before
/// it has the settings of the server, so these go straight to the layer.
#[test]
fn a_server_is_told_which_datagrams_came_in_0_rtt() {
    run(true, async {
        let sessions = resumable().await;
        let Started { client, server, .. } = &start_in_memory(&sessions, Service::default()).await;
        let early = client.early().await.unwrap();
        let sending = quic_layer(&early.expect("the client has a ticket"));
        let first = Bytes::from_static(b"\0early");
        sending.send_datagram(first.clone()).unwrap();
        let layer = server.early().await.unwrap();
        let receiving = quic_layer(&layer.expect("the server has a layer"));
        let received = receiving.receive_datagram().await.unwrap();
        assert_eq!(received.value, first);
        assert!(received.metadata.received_zero_rtt());

        let facts = client.handshake_completed().await.unwrap();
        assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
        let second = Bytes::from_static(b"\0later");
        sending.send_datagram(second.clone()).unwrap();
        let received = receiving.receive_datagram().await.unwrap();
        assert_eq!(received.value, second);
        assert!(!received.metadata.received_zero_rtt());

        // The server tells its client's datagrams apart, and the client has
        // nothing to tell of those of the server.
        receiving.send_datagram(second.clone()).unwrap();
        let received = sending.receive_datagram().await.unwrap();
        assert_eq!(received.value, second);
        let () = received.metadata;
    });
}
