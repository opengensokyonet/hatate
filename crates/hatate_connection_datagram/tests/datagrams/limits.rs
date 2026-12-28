//! How large a datagram of a request may be, and what is told of it.
use bytes::Bytes;
use hatate_connection::{
    error::{ConnectionEnd, ConnectionEndedError},
    quic::{DatagramFrameLimits, QuicLayer, SendDatagramError},
    test_support::{MemoryLayerError, closed_by_peer},
};
use hatate_connection_datagram::{
    DatagramLimits, DatagramLimitsAccess as _, DatagramLimitsError, SendHttpDatagramError,
};

use super::{ErrorCode, bytes, complete, default_pair, receive, request_streams, send};

#[test]
fn a_payload_larger_than_the_peer_takes_is_not_sent() {
    let (client, server) = default_pair();
    client.layer.set_datagram_frame_limits(DatagramFrameLimits {
        guaranteed: 10,
        peer: 20,
    });
    let mut streams = request_streams(&client, &server);
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut receiver = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    assert_eq!(
        sender.limits(),
        Ok(Some(DatagramLimits {
            guaranteed: 9,
            peer: 19,
        }))
    );
    assert_eq!(
        send(&mut sender, Bytes::from_static(&[7; 20])),
        Err(SendHttpDatagramError::TooLarge { limit: 19 })
    );
    send(&mut sender, Bytes::from_static(&[7; 19])).unwrap();
    let received = complete(&client, &server, receive(&mut receiver))
        .unwrap()
        .unwrap();
    assert_eq!(bytes(received), [7; 19]);
}

#[test]
fn a_peer_that_takes_no_datagram_is_reported_by_the_layer_whatever_the_size() {
    let (client, server) = default_pair();
    client.layer.set_datagram_frame_limits(None);
    let mut streams = request_streams(&client, &server);
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    assert_eq!(sender.limits(), Ok(None));
    for payload in [&b"x"[..], b""] {
        assert_eq!(
            send(&mut sender, Bytes::from_static(payload)),
            Err(SendHttpDatagramError::Layer {
                source: SendDatagramError::NotSupportedByPeer,
            })
        );
    }
}

#[test]
fn the_limits_are_not_told_once_the_layer_or_the_connection_ended() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    assert!(matches!(sender.limits(), Ok(Some(_))));
    QuicLayer::close(&server.layer, ErrorCode::H3_NO_ERROR);
    // The driver has not run since.
    assert_eq!(
        sender.limits(),
        Err(DatagramLimitsError::LayerEnded {
            error: MemoryLayerError
        })
    );
    // Even of a payload larger than the peer took.
    assert_eq!(
        send(&mut sender, Bytes::from_static(&[0; 2000])),
        Err(SendHttpDatagramError::Layer {
            source: SendDatagramError::LayerEnded {
                error: MemoryLayerError
            },
        })
    );
    client.poll_driver();
    let late = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    for sender in [sender, late] {
        assert_eq!(
            sender.limits(),
            Err(DatagramLimitsError::ConnectionEnded {
                source: ConnectionEndedError {
                    end: ConnectionEnd::LayerEnded {
                        end: closed_by_peer(ErrorCode::H3_NO_ERROR)
                    }
                }
            })
        );
    }
}

#[test]
fn a_payload_that_does_not_fit_with_its_quarter_stream_id_is_too_large() {
    let (client, server) = default_pair();
    // Room for the Quarter Stream ID of the stream 0 alone.
    client.layer.set_datagram_frame_limits(DatagramFrameLimits {
        guaranteed: 1,
        peer: 1,
    });
    let mut streams = request_streams(&client, &server);
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut receiver = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    assert_eq!(sender.limits().unwrap().unwrap().peer, 0);
    assert_eq!(
        send(&mut sender, Bytes::from_static(b"x")),
        Err(SendHttpDatagramError::TooLarge { limit: 0 })
    );
    send(&mut sender, Bytes::new()).unwrap();
    let received = complete(&client, &server, receive(&mut receiver))
        .unwrap()
        .unwrap();
    assert_eq!(bytes(received), b"");
}
