use std::pin::pin;
use std::task::Poll;

use bytes::Bytes;
use hatate_connection::{
    driver_declarations::{LocalSide, PeerSide},
    quic::{BidirectionalStream, DatagramFrameLimits, DatagramLayer as _},
    test_support::memory_layers,
};
use hatate_connection_datagram::{
    Config, DatagramDeclaration, DatagramLimits, DatagramReceiveExt as _, DatagramSendExt as _,
    SendHttpDatagramError,
};
use hatate_wire::Role;
use hatate_wire_datagram::H3Datagram;
use nitori_driver::{
    need::Ref,
    nitori_hetero::{List, list::list, list_pat},
};

use super::{Datagrams, End, bytes, complete, default_pair, poll, request, settle};

fn settings_state(end: &End<Datagrams>) -> (bool, Option<Option<H3Datagram>>) {
    end.shared
        .borrow_mut()
        .lend::<List![Ref<LocalSide>, Ref<PeerSide<Datagrams>>], _>(|list_pat![local, peer]| {
            (
                local.settings_sent(),
                peer.settings().map(|s| s.find::<H3Datagram>()),
            )
        })
        .expect("driver can be entered")
}

fn settle_one(end: &End<Datagrams>) {
    for _ in 0..20 {
        end.poll_driver();
    }
}

#[test]
fn nothing_is_sent_before_local_settings_are_written() {
    let (client_layer, peer_layer) = memory_layers();
    // Hold back the control stream (first unidirectional stream the driver opens).
    client_layer.limit_next_write(0);
    let client = End::<Datagrams>::new(client_layer, Role::Client, list![(), Config::default()]);

    // Deliver the peer's SETTINGS_H3_DATAGRAM = 1 while local SETTINGS are still blocked.
    let peer_control = peer_layer.open_unidirectional();
    peer_control.write(&[0x00, 0x04, 0x02, 0x33, 0x01]);
    settle_one(&client);

    let (sent, peer_h3_datagram) = settings_state(&client);
    assert!(!sent, "local SETTINGS should still be blocked");
    assert_eq!(peer_h3_datagram, Some(Some(H3Datagram::new(true))));

    let client_control = peer_layer
        .accept_unidirectional()
        .expect("client opened its control stream");
    assert!(client_control.read_available().is_empty());

    let Poll::Ready(Ok(BidirectionalStream {
        receive: _reader,
        send: writer,
    })) = poll(pin!(client.handle.open_request()))
    else {
        panic!("client opens request stream");
    };
    let sender = writer.datagram_sender().unwrap();
    sender.declare(DatagramDeclaration::Use).unwrap();

    assert_eq!(
        sender.send(Bytes::from_static(b"too-early")),
        Err(SendHttpDatagramError::SettingsPending)
    );
    assert!(poll(pin!(peer_layer.receive_datagram())).is_pending());

    // Release write space so local SETTINGS are written, then sending succeeds.
    client_control.grant_write(1024);
    settle_one(&client);
    assert!(settings_state(&client).0);
    assert!(!client_control.read_available().is_empty());

    sender.send(Bytes::from_static(b"ready")).unwrap();
    let Poll::Ready(Ok(received)) = poll(pin!(peer_layer.receive_datagram())) else {
        panic!("expected QUIC datagram after local SETTINGS were sent");
    };
    let mut expected = vec![0x00];
    expected.extend_from_slice(b"ready");
    assert_eq!(bytes(received.value), expected);
}

#[test]
fn a_multibyte_quarter_stream_id_reduces_limits_and_is_encoded_on_the_wire() {
    // Stream 256 has Quarter Stream ID 64, encoded as the two-byte varint [0x40, 0x40].
    {
        let (client, server) = default_pair();
        settle(&client, &server);

        let mut last_stream = None;
        for _ in 0..=64 {
            last_stream = Some(complete(&client, &server, client.handle.open_request()).unwrap());
        }
        let BidirectionalStream {
            receive: client_reader,
            send: mut client_writer,
        } = last_stream.unwrap();
        assert_eq!(client_writer.id().get().get(), 256);

        complete(&client, &server, client_writer.write_headers(request())).unwrap();
        let BidirectionalStream {
            receive: server_reader,
            send: server_writer,
        } = complete(&client, &server, server.handle.accept_request()).unwrap();
        assert_eq!(server_reader.id().get().get(), 256);

        let client_sender = client_writer.datagram_sender().unwrap();
        let client_receiver = client_reader.datagram_receiver().unwrap();
        let server_sender = server_writer.datagram_sender().unwrap();
        let server_receiver = server_reader.datagram_receiver().unwrap();
        client_sender.declare(DatagramDeclaration::Use).unwrap();
        server_receiver.declare(DatagramDeclaration::Use).unwrap();

        let DatagramFrameLimits { guaranteed, peer } =
            client.layer.datagram_frame_limits().unwrap().unwrap();
        assert_eq!(
            client_sender.limits(),
            Ok(Some(DatagramLimits {
                guaranteed: guaranteed - 2,
                peer: peer - 2,
            }))
        );
        assert_eq!(
            client_sender.send(Bytes::from(vec![0xab; peer - 1])),
            Err(SendHttpDatagramError::TooLarge { limit: peer - 2 })
        );

        client_sender
            .send(Bytes::from_static(b"to-server-256"))
            .unwrap();
        let received = complete(&client, &server, server_receiver.receive())
            .unwrap()
            .unwrap();
        assert_eq!(bytes(received), b"to-server-256");

        server_sender
            .send(Bytes::from_static(b"to-client-256"))
            .unwrap();
        let received = complete(&client, &server, client_receiver.receive())
            .unwrap()
            .unwrap();
        assert_eq!(bytes(received), b"to-client-256");
    }

    // Verify the exact two-byte wire prefix [0x40, 0x40] on stream 256.
    {
        let (client_layer, peer_layer) = memory_layers();
        let client =
            End::<Datagrams>::new(client_layer, Role::Client, list![(), Config::default()]);
        let peer_control = peer_layer.open_unidirectional();
        peer_control.write(&[0x00, 0x04, 0x02, 0x33, 0x01]);
        settle_one(&client);

        let mut last_stream = None;
        for _ in 0..=64 {
            let Poll::Ready(Ok(stream)) = poll(pin!(client.handle.open_request())) else {
                panic!("client opens request stream");
            };
            last_stream = Some(stream);
        }
        let BidirectionalStream {
            receive: _reader,
            send: writer,
        } = last_stream.unwrap();
        assert_eq!(writer.id().get().get(), 256);

        let sender = writer.datagram_sender().unwrap();
        sender.declare(DatagramDeclaration::Use).unwrap();
        sender.send(Bytes::from_static(b"wire")).unwrap();
        let Poll::Ready(Ok(raw)) = poll(pin!(peer_layer.receive_datagram())) else {
            panic!("expected raw datagram");
        };
        assert_eq!(bytes(raw.value), b"\x40\x40wire");
    }
}
