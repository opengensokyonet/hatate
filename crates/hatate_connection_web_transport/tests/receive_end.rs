//! A response and an early datagram may both be ready on the client.
//! Drop the connection at each completed loan of that client.
mod common;

use bytes::Bytes;
use common::{Shared, Wt, complete, connect, default_pair, poll, receive, response, send, settle};
use hatate_connection::{
    ConnectionCore, ConnectionHandle, HeadersFrame, RequestStreamFrame, error::ConnectionEnd,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{ReadResponseError, ResponseHeaders, Session};
use nitori_codec::EncodeInto as _;
use std::{cell::Cell, pin::pin, rc::Rc, task::Poll};

#[derive(Clone)]
struct StopAfter {
    inner: Shared<Wt>,
    stop: Rc<Cell<usize>>,
}

impl nitori_sync::MutState for StopAfter {
    type State = ConnectionCore<Wt>;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl nitori_sync::SharedState for StopAfter {
    fn with<T>(&self, op: impl FnOnce(&mut ConnectionCore<Wt>) -> T) -> T {
        let result = nitori_sync::SharedState::with(&self.inner, op);
        if let Some(left) = self.stop.get().checked_sub(1) {
            self.stop.set(left);
            if left == 0 {
                drop(self.inner.take_driver());
            }
        }
        result
    }
}

fn exercise(status: u16, boundary: usize) -> usize {
    let (c, s) = default_pair();
    let ends = [&c, &s];
    settle(&c, &s);
    let stop = Rc::new(Cell::new(0));
    let handle = ConnectionHandle::new(StopAfter {
        inner: c.shared.clone(),
        stop: stop.clone(),
    })
    .unwrap();
    let mut request = complete(&ends, handle.open_request()).unwrap();
    complete(
        &ends,
        HeadersFrame(connect("/meet"))
            .encode_into(request.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    let mut peer = complete(&ends, s.handle.accept_request()).unwrap();
    assert!(matches!(
        complete(
            &ends,
            peer.receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    let client = Session::declare(request).unwrap();
    let server = Session::declare(peer).unwrap();
    let mut old = client.datagram_receiver().clone();
    let streams = client.share();
    let other = server.share();
    let opened = complete(&ends, other.open_unidirectional()).unwrap();
    let both = complete(&ends, other.open_bidirectional()).unwrap();
    send(
        &mut server.datagram_sender().clone(),
        Bytes::from_static(b"early"),
    )
    .unwrap();
    c.poll_driver();
    let mut one = pin!(streams.accept_unidirectional());
    let mut two = pin!(streams.accept_bidirectional());
    let mut receive = pin!(receive(&mut old));
    assert!(poll(one.as_mut()).is_pending());
    assert!(poll(two.as_mut()).is_pending());
    assert!(poll(receive.as_mut()).is_pending());
    let _remote = complete(&ends, server.write_response(response(status))).unwrap();

    stop.set(boundary);
    let read = poll(pin!(client.read_response::<ResponseHeaders>()));
    let left = stop.replace(0);
    let ended = c.handle.end().is_some();

    let delivered = poll(receive.as_mut());
    if boundary != usize::MAX {
        assert!(ended);
    }
    if ended || status == 403 {
        assert!(matches!(poll(one.as_mut()), Poll::Ready(Err(_))));
        assert!(matches!(poll(two.as_mut()), Poll::Ready(Err(_))));
    } else if status == 103 {
        assert!(poll(one.as_mut()).is_pending());
        assert!(poll(two.as_mut()).is_pending());
    } else {
        let Poll::Ready(Ok(single)) = poll(one.as_mut()) else {
            panic!("missing single direction")
        };
        let Poll::Ready(Ok(pair)) = poll(two.as_mut()) else {
            panic!("missing both directions")
        };
        assert_eq!(single.id(), opened.id());
        assert_eq!(pair.send.id(), both.receive.id());
    }
    match read {
        Poll::Ready(Ok(head)) => {
            assert_eq!(head.headers.unwrap().status().get(), status);
            if status == 200 {
                assert!(matches!(
                    head.handshake,
                    hatate_connection_web_transport::Handshake::Established(_)
                ));
                assert_eq!(
                    delivered,
                    Poll::Ready(Ok(Some(Bytes::from_static(b"early"))))
                );
            } else if status == 403 {
                assert!(matches!(
                    head.handshake,
                    hatate_connection_web_transport::Handshake::Rejected { .. }
                ));
                assert_eq!(delivered, Poll::Ready(Ok(None)));
            } else {
                assert!(matches!(
                    head.handshake,
                    hatate_connection_web_transport::Handshake::Informational(_)
                ));
                if ended {
                    assert_eq!(delivered, Poll::Ready(Ok(None)));
                } else {
                    assert!(delivered.is_pending());
                }
            }
        }
        Poll::Ready(Err(hatate_connection_web_transport::ResponseError::Terminated {
            source: ReadResponseError::Read { .. },
        })) => {
            assert_eq!(c.handle.end(), Some(ConnectionEnd::DriverDropped));

            assert_eq!(delivered, Poll::Ready(Ok(None)));
        }
        _ => panic!("unexpected read"),
    }
    boundary - left
}

#[test]
fn a_client_that_finished_decoding_success_keeps_the_early_datagram() {
    for boundary in 1..=exercise(200, usize::MAX) {
        exercise(200, boundary);
    }
}

#[test]
fn no_early_delivery_if_the_request_was_rejected_or_still_waiting() {
    for status in [103, 403] {
        for boundary in 1..=exercise(status, usize::MAX) {
            exercise(status, boundary);
        }
    }
}

struct TooSmall;

impl hatate_connection::BuildHeaders for TooSmall {
    type Request = hatate_connection_extended_connect::RequestPseudoHeaders;
    type Output = iku_semantics::status::StatusCode;
    type Error = &'static str;
    fn begin(_: Self::Start) -> Result<Self, Self::Error> {
        Ok(Self)
    }
    fn push(&mut self, _: iku_semantics::field::FieldLine) -> Result<(), Self::Error> {
        Err("full")
    }
    fn finish(
        self,
        _: Option<iku_semantics::field::WithIndexing<iku_uri::Authority>>,
    ) -> Result<Self::Output, Self::Error> {
        panic!("an ordinary field already exhausted this collector")
    }
}

fn delayed_insert(stop_before: bool, boundary: usize) -> usize {
    use common::{End, Locals, SERVER_CONTROL};
    use hatate_connection::{quic::DatagramLayer as _, test_support::memory_layers};
    let (layer, peer) = memory_layers();
    let c = End::<Wt>::new(layer, hatate_wire::Role::Client, Locals::default().list());
    let stop = Rc::new(Cell::new(0));
    let handle = ConnectionHandle::new(StopAfter {
        inner: c.shared.clone(),
        stop: stop.clone(),
    })
    .unwrap();
    let control = peer.open_unidirectional();
    control.write(&SERVER_CONTROL);
    complete(&[&c], handle.peer_settings(|_| ())).unwrap();
    let encoder = peer.open_unidirectional();
    // Encoder stream and Set Dynamic Table Capacity 220.
    encoder.write(&[2, 0x3f, 0xbd, 1]);
    let mut request = complete(&[&c], handle.open_request()).unwrap();
    complete(
        &[&c],
        HeadersFrame(connect("/blocked"))
            .encode_into(request.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    let stream = peer.accept_bidirectional().unwrap();
    let client = Session::declare(request).unwrap();
    let mut receiver = client.datagram_receiver().clone();
    let early = peer.open_unidirectional();
    early.write(&[0x40, 0x54, 0, b'k']);
    let streams = client.share();
    let mut accept = pin!(streams.accept_unidirectional());
    let mut incoming = pin!(receive(&mut receiver));
    peer.send_datagram(Bytes::from_static(b"\x00early"))
        .unwrap();
    c.poll_driver();
    // Required Insert Count 1, Base 1, :status 200 and dynamic index 0.
    stream.send.write(&[1, 4, 2, 0, 0xd9, 0x80]);
    let result;
    {
        let mut read = pin!(client.read_response::<TooSmall>());
        assert!(poll(read.as_mut()).is_pending());
        assert!(poll(incoming.as_mut()).is_pending());
        assert!(poll(accept.as_mut()).is_pending());
        if stop_before {
            drop(c.shared.take_driver());
            assert_eq!(poll(incoming.as_mut()), Poll::Ready(Ok(None)));
            assert!(matches!(poll(accept.as_mut()), Poll::Ready(Err(_))));
            assert!(matches!(
                poll(read.as_mut()),
                Poll::Ready(Err(
                    hatate_connection_web_transport::ResponseError::Terminated {
                        source: ReadResponseError::Read { .. }
                    }
                ))
            ));
            return 0;
        }
        encoder.write(&[0x41, b'x', 1, b'a']);
        c.poll_driver();
        stop.set(boundary);
        result = poll(read.as_mut());
    }
    let left = stop.replace(0);

    let observed = poll(incoming.as_mut());
    if boundary != usize::MAX {
        assert_eq!(c.handle.end(), Some(ConnectionEnd::DriverDropped));
    }
    if c.handle.end().is_some() {
        assert!(matches!(poll(accept.as_mut()), Poll::Ready(Err(_))));
    } else {
        use hatate_connection::quic::StreamIdentity as _;
        let Poll::Ready(Ok(single)) = poll(accept.as_mut()) else {
            panic!("missing single direction")
        };
        assert_eq!(single.id(), early.stream_id());
    }
    match result {
        Poll::Ready(Ok(hatate_connection_web_transport::ReadResponse {
            headers: Err("full"),
            handshake: hatate_connection_web_transport::Handshake::Established(_),
        })) => {
            assert_eq!(
                observed,
                Poll::Ready(Ok(Some(Bytes::from_static(b"early"))))
            );
        }
        Poll::Ready(Err(hatate_connection_web_transport::ResponseError::Terminated {
            source: ReadResponseError::Read { .. },
        })) => {
            assert_eq!(observed, Poll::Ready(Ok(None)));
        }
        _ => panic!("unexpected read"),
    }
    boundary - left
}

#[test]
fn the_table_must_be_ready_but_the_application_need_not_accept_every_field() {
    delayed_insert(true, 0);
    for at in 1..=delayed_insert(false, usize::MAX) {
        delayed_insert(false, at);
    }
}
