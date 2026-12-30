//! Why the connection closed, as the end of the layer and the errors of
//! HTTP/3 tell it.
use std::{error::Error as _, time::Duration};

use bytes::Bytes;
use hatate_connection::{
    HeadersFrame, ReadRequestStreamError,
    error::ConnectionEnd,
    quic::{BidirectionalStream, CloseReason, ConnectionClose, LayerEnd, QuicLayer as _},
};
use hatate_connection_extended_connect::Headers;
use hatate_wire::error_code::ErrorCode;
use nitori_codec::EncodeInto as _;
use sakuya_connection::prelude::CloseConnection as _;
use sakuya_var_int::VarInt;

use crate::{
    Http3Client,
    endpoints::{
        CLIENT, CLOSE_PHRASE, Http3Close, SERVER, Service, Sessions, memory_network,
        owned::{Connected, in_memory, start_on},
        stateless_reset_token,
    },
    get, quic_layer, run,
};

/// The close of an application of the tests, with `code`.
fn application(code: ErrorCode) -> ConnectionClose {
    ConnectionClose::Application {
        code,
        reason_phrase: Bytes::from_static(CLOSE_PHRASE.as_bytes()),
    }
}

/// Asserts why the layers of the two sides ended.
async fn check(connected: &Connected, client: CloseReason, server: CloseReason) {
    let ended = hatate_quic_sakuya::LayerAdapter::new(connected.client.layer.clone())
        .ended()
        .await;
    assert_eq!(ended, LayerEnd::ConnectionClosed { reason: client });
    let ended = hatate_quic_sakuya::LayerAdapter::new(connected.server.layer.clone())
        .ended()
        .await;
    assert_eq!(ended, LayerEnd::ConnectionClosed { reason: server });
}

#[test]
fn a_request_tells_the_code_the_peer_closed_with() {
    run(true, async {
        let connected = in_memory().await;
        let http = Http3Client::start(quic_layer(&connected.client.layer));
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
        // the server closes instead of answering
        let code = ErrorCode::H3_EXCESSIVE_LOAD;
        connected.server.connection.close(Http3Close { code });

        let failed = receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await;
        let Err(ReadRequestStreamError::ConnectionEnded { source }) = failed else {
            panic!("the request fails with the connection");
        };
        assert_eq!(
            source.end,
            ConnectionEnd::LayerEnded {
                end: LayerEnd::ConnectionClosed {
                    reason: CloseReason::Peer(application(code))
                }
            }
        );
        assert_eq!(
            source.to_string(),
            "the connection ended: the peer closed the connection with \
             application error 0x0107: \"closed by the test\""
        );
        assert!(source.source().is_none());
        check(
            &connected,
            CloseReason::Peer(application(code)),
            CloseReason::Local(application(code)),
        )
        .await;
    });
}

#[test]
fn a_close_of_the_transport_has_its_code() {
    run(true, async {
        let mut connected = in_memory().await;
        let (unused, _) = tokio::sync::oneshot::channel();
        let give_up = std::mem::replace(&mut connected.give_up_handshake, unused);
        give_up.send(()).unwrap();
        let close = ConnectionClose::Transport {
            // APPLICATION_ERROR (RFC 9000 §20.1)
            code: VarInt::from_u32(0x0c),
            frame_type: None,
            reason_phrase: Bytes::new(),
        };
        check(
            &connected,
            CloseReason::Local(close.clone()),
            CloseReason::Peer(close),
        )
        .await;
    });
}

#[test]
fn a_connection_that_is_idle_closes_on_both_sides() {
    run(true, async {
        let connected = in_memory().await;
        check(
            &connected,
            CloseReason::IdleTimeout,
            CloseReason::IdleTimeout,
        )
        .await;
    });
}

#[test]
fn a_stateless_reset_is_told_from_a_close() {
    run(true, async {
        let network = memory_network();
        let connected = start_on(
            &network,
            &Sessions::new(),
            Service::default(),
            Default::default(),
        )
        .await
        .established()
        .await;
        // by then the client has acknowledged HANDSHAKE_DONE
        tokio::time::sleep(Duration::from_millis(100)).await;
        // the connection ID the client sends to, after the first byte of a
        // packet with a short header (RFC 9000 §17.3.1)
        let sent = network.sent_to(SERVER);
        let last = sent.iter().rfind(|sent| sent[0] & 0x80 == 0).unwrap();
        let token = stateless_reset_token(last[1..9].try_into().unwrap());
        let reset = [&[0x40; 25][..], &token.as_bytes()[..]].concat();
        network.inject(SERVER, CLIENT, &reset);
        check(
            &connected,
            CloseReason::StatelessReset,
            // nothing is sent for it, so the server hears no more
            CloseReason::IdleTimeout,
        )
        .await;
    });
}
