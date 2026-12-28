//! Session handles outlive the handshake and share the lifetime of the CONNECT stream.
mod common;

use common::{
    Signal, bytes, complete, connect, default_pair, drive, establish, poll, read_response, receive,
    request_streams, response, send, settle,
};
use hatate_connection_web_transport::{
    OpenError, ReceivedClose, Session, SessionEnd, SessionEvent, StreamError, StreamsEndedError,
};
use hatate_wire_web_transport::WT_SESSION_GONE;
use nitori_io::prelude::*;
use std::{num::NonZeroUsize, pin::pin, sync::Arc, task::Poll};

#[test]
fn handles_from_declaration_gate_each_read_until_its_own_response() {
    let (c, s) = default_pair();
    let ends = [&c, &s];
    let request = request_streams(&c, &s, connect("/early"));
    let client = Session::declare(request.client).unwrap();
    let server = Session::declare(request.server).unwrap();
    let outgoing = client.share();
    let incoming = server.share();
    let opener = outgoing.clone();
    let listener = incoming.clone();
    let mut early = complete(&ends, opener.open_bidirectional_with(())).unwrap();
    assert_eq!(opener.id(), client.id());
    assert_eq!(listener.id(), server.id());
    send(
        &mut opener.datagram_sender().clone(),
        bytes::Bytes::from_static(b"first"),
    )
    .unwrap();
    let mut early_receiver = listener.datagram_receiver().clone();
    let mut early_datagram = pin!(receive(&mut early_receiver));
    complete(&ends, early.send.write_all_unpin(&b"a"[..], ())).unwrap();
    settle(&c, &s);

    let accepted = Arc::new(Signal::default());
    let mut accept = pin!(listener.accept_bidirectional());
    assert!(accepted.poll(accept.as_mut()).is_pending());
    assert!(poll(early_datagram.as_mut()).is_pending());
    let server =
        crate::common::running(complete(&ends, server.write_response(response(200))).unwrap());
    assert_eq!(
        poll(early_datagram),
        Poll::Ready(Ok(Some(bytes::Bytes::from_static(b"first"))))
    );
    assert!(accepted.take());
    let Poll::Ready(Ok(mut peer)) = accepted.poll(accept.as_mut()) else {
        panic!("the server can now take the buffered stream")
    };
    assert_eq!(peer.receive.id(), early.send.id());
    let chunk = complete(&ends, peer.receive.read_chunk_unpin(NonZeroUsize::MIN))
        .unwrap()
        .unwrap();
    assert_eq!(bytes(chunk.chunk), b"a");

    complete(&ends, peer.send.write_all_unpin(&b"b"[..], ())).unwrap();
    let readable = Arc::new(Signal::default());
    let mut reply = pin!(early.receive.read_chunk_unpin(NonZeroUsize::MIN));
    assert!(readable.poll(reply.as_mut()).is_pending());
    let client = crate::common::running(read_response(&c, &s, client, 200));
    assert!(readable.take());
    let Poll::Ready(Ok(Some(chunk))) = readable.poll(reply.as_mut()) else {
        panic!("the client can now take the reply")
    };
    assert_eq!(bytes(chunk.chunk), b"b");

    let mut client = client;
    let mut server = server;
    complete(
        &ends,
        drive(
            &mut client.driver,
            drive(&mut server.driver, async {
                let mut event = pin!(client.reader.next_event());
                assert!(poll(event.as_mut()).is_pending());
                let after = server.session.clone();
                assert_eq!(after.id(), incoming.id());
                assert_eq!(client.session.id(), outgoing.id());
                send(
                    &mut after.datagram_sender().clone(),
                    bytes::Bytes::from_static(b"reply"),
                )
                .unwrap();
                let datagram = receive(&mut client.session.datagram_receiver().clone())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(bytes(datagram), b"reply");
                let mut stream = after.open_unidirectional().await.unwrap();
                stream.write_all_unpin(&b"c"[..], ()).await.unwrap();
                let mut read = outgoing.accept_unidirectional().await.unwrap();
                assert_eq!(stream.id(), read.id());
                server.writer.request_drain().await.unwrap();
                let chunk = read
                    .read_chunk_unpin(NonZeroUsize::MIN)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(bytes(chunk.chunk), b"c");
                assert!(matches!(event.await, Ok(SessionEvent::DrainRequested(_))));
                client.writer.request_drain().await.unwrap();
                assert!(matches!(
                    server.reader.next_event().await,
                    Ok(SessionEvent::DrainRequested(_))
                ));
            }),
        ),
    );
}

#[test]
fn finishing_wakes_waiters_releases_queued_streams_and_retires_the_handles() {
    let (c, s) = default_pair();
    let ends = [&c, &s];
    let sessions = establish(&c, &s, "/first");
    let outgoing = sessions.client_session.session.clone();
    let incoming = sessions.server_session.session.clone();
    let mut client = sessions.client_session;
    let mut server = sessions.server_session;
    let mut opened = complete(&ends, outgoing.open_bidirectional()).unwrap();
    let mut held = complete(&ends, incoming.accept_bidirectional()).unwrap();
    assert_eq!(held.receive.id(), opened.send.id());

    // Keep a second stream in the queue and observe both QUIC directions directly.
    let queued = c.layer.open_bidirectional();
    queued.send.write(&[0x40, 0x41, 0, 0x61]);
    settle(&c, &s);
    assert_eq!(queued.send.stopped(), None);
    assert_eq!(queued.receive.reset_code(), None);

    let accepting = Arc::new(Signal::default());
    let reading = Arc::new(Signal::default());
    let mut accept = pin!(incoming.accept_unidirectional());
    // Data the application has not read when the session ends.
    let unread = c.layer.open_unidirectional();
    unread.write(&[0x40, 0x54, 0, 0x62]);
    settle(&c, &s);
    let Poll::Ready(Ok(unread_end)) = accepting.poll(accept.as_mut()) else {
        panic!("the server can take the stream")
    };
    accept.set(incoming.accept_unidirectional());
    let mut read = pin!(held.receive.read_chunk_unpin(NonZeroUsize::MIN));
    assert!(accepting.poll(accept.as_mut()).is_pending());
    assert!(reading.poll(read.as_mut()).is_pending());
    server.writer.finish().unwrap();
    assert!(accepting.take());
    assert!(reading.take());
    assert!(matches!(
        accepting.poll(accept.as_mut()),
        Poll::Ready(Err(StreamsEndedError))
    ));
    assert!(matches!(
        reading.poll(read.as_mut()),
        Poll::Ready(Err(StreamError::Ended { .. }))
    ));
    assert!(matches!(held.send.finish(), Err(StreamError::Ended { .. })));
    // The session gives up the reading itself, though the application still
    // holds the end.
    assert_eq!(unread.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(unread.abandoned(), Some(WT_SESSION_GONE));
    drop(unread_end);
    assert_eq!(queued.send.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(queued.receive.reset_code(), Some(WT_SESSION_GONE));
    let Poll::Ready(Err(error)) = poll(pin!(opened.receive.read_chunk_unpin(NonZeroUsize::MIN)))
    else {
        panic!("the live stream was reset before the client processed the FIN")
    };
    assert_eq!(error.peer_code(), Some(WT_SESSION_GONE));
    assert_eq!(complete(&ends, &mut client.driver), SessionEnd::PeerClosed);
    assert_eq!(
        complete(&ends, &mut server.driver),
        SessionEnd::LocallyClosed
    );
    assert!(matches!(
        complete(&ends, client.reader.next_event()),
        Ok(SessionEvent::Closed(ReceivedClose::Fin))
    ));

    let next = establish(&c, &s, "/next");
    assert_ne!(next.client_session.session.id(), outgoing.id());
    let fresh = complete(
        &ends,
        next.client_session.session.clone().open_bidirectional(),
    )
    .unwrap();
    settle(&c, &s);
    assert!(matches!(
        poll(pin!(outgoing.open_bidirectional())),
        Poll::Ready(Err(OpenError::Access {
            source: hatate_connection_web_transport::StreamAccessError::Ended { .. }
        }))
    ));
    assert!(matches!(
        poll(pin!(incoming.accept_bidirectional())),
        Poll::Ready(Err(StreamsEndedError))
    ));
    let accepted = complete(
        &ends,
        next.server_session.session.clone().accept_bidirectional(),
    )
    .unwrap();
    assert_eq!(accepted.receive.id(), fresh.send.id());
}

#[test]
fn the_handshake_owner_can_operate_directly_and_share_only_after_start() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let requests = request_streams(&client, &server, connect("/direct"));
    let local = Session::declare(requests.client).unwrap();
    let remote = Session::declare(requests.server).unwrap();
    let send = complete(&ends, local.open_unidirectional_with(())).unwrap();
    let pair = complete(&ends, remote.open_bidirectional()).unwrap();
    assert!(poll(pin!(local.accept_bidirectional())).is_pending());
    let remote =
        crate::common::running(complete(&ends, remote.write_response(response(200))).unwrap());
    let received = complete(&ends, remote.session.accept_unidirectional()).unwrap();
    assert_eq!(received.id(), send.id());
    let local = crate::common::running(read_response(&client, &server, local, 200));
    let running = local;
    let copy = running.session.clone();
    let reply = complete(&ends, copy.accept_bidirectional()).unwrap();
    assert_eq!(pair.send.id(), reply.receive.id());
}
