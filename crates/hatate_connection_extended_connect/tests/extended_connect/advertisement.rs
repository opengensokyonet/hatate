use std::{
    cell::{Cell, RefCell},
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    task::{Poll, Waker},
};

use hatate_connection::{
    quic::QuicLayer,
    test_support::{MemoryReceiveStream, MemorySendStream},
};

use super::{
    BidirectionalStream, ConnectionDriver, ErrorCode, Headers, Http, LayerChoices,
    MalformedMessageError, MemoryLayer, Part, PseudoHeaders, ReadRequestStreamError,
    RequestStreamFrame, Role, Sum2, WEBSOCKET, drive, extended_setting, memory_layers, share,
    wire_headers,
};

/// HTTP/3 with extended CONNECT on a layer that holds back its control
/// stream ([`GatedLayer`]).
struct GatedSelected;
hatate_connection::composition!(impl for GatedSelected: LayerChoices<GatedLayer>, [Http, Part]);

#[derive(Default)]
struct ControlGate {
    open: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

impl ControlGate {
    fn release(&self) {
        self.open.set(true);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

#[derive(Clone)]
struct GatedLayer {
    inner: MemoryLayer,
    gate: Rc<ControlGate>,
}

impl QuicLayer for GatedLayer {
    type Error = <MemoryLayer as QuicLayer>::Error;
    type DefaultShare = <MemoryLayer as QuicLayer>::DefaultShare;
    type ReceiveStream = MemoryReceiveStream;
    type SendStream = MemorySendStream;
    type AcceptUnidirectional<'a> = <MemoryLayer as QuicLayer>::AcceptUnidirectional<'a>;
    type OpenUnidirectional<'a> =
        Pin<Box<dyn Future<Output = Result<Self::SendStream, Self::Error>> + 'a>>;
    type AcceptBidirectional<'a> = <MemoryLayer as QuicLayer>::AcceptBidirectional<'a>;
    type OpenBidirectional<'a> = <MemoryLayer as QuicLayer>::OpenBidirectional<'a>;
    type Ended<'a> = <MemoryLayer as QuicLayer>::Ended<'a>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        QuicLayer::accept_unidirectional(&self.inner)
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        Box::pin(async {
            poll_fn(|cx| {
                if self.gate.open.get() {
                    Poll::Ready(())
                } else {
                    self.gate.waker.replace(Some(cx.waker().clone()));
                    Poll::Pending
                }
            })
            .await;
            QuicLayer::open_unidirectional(&self.inner).await
        })
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        QuicLayer::accept_bidirectional(&self.inner)
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        QuicLayer::open_bidirectional(&self.inner)
    }

    fn close(&self, code: ErrorCode) {
        self.inner.close(code);
    }

    fn ended(&self) -> Self::Ended<'_> {
        self.inner.ended()
    }
}

#[test]
fn a_server_with_an_enabled_setting_rejects_until_it_advertises() {
    let (peer, server) = memory_layers();
    let observer = server.clone();
    let gate = Rc::new(ControlGate::default());
    let (mut driver, handle) = share(
        ConnectionDriver::<GatedSelected>::with_settings(
            GatedLayer {
                inner: server,
                gate: gate.clone(),
            },
            Role::Server,
            super::ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(super::list![(), super::Settings::enabled()]),
        )
        .unwrap(),
    );

    let wire = wire_headers(WEBSOCKET);
    let early = peer.open_bidirectional();
    early.send.write(&wire);
    let BidirectionalStream {
        receive: mut reader,
        send: _writer,
    } = drive(&mut [&mut driver], handle.accept_request()).unwrap();
    assert!(peer.accept_unidirectional().is_none());
    drive(&mut [&mut driver], async {
        let received = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await;
        assert!(
            matches!(
                received,
                Err(ReadRequestStreamError::Malformed {
                    source: MalformedMessageError::ProtocolNotEnabled,
                })
            ),
            "{received:?}"
        );
    });
    assert_eq!(early.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(observer.closed(), None);

    gate.release();
    drive(&mut [&mut driver], async {});
    assert_eq!(extended_setting(&peer), Some(1));
    let authorized = peer.open_bidirectional();
    authorized.send.write(&wire);
    let BidirectionalStream {
        receive: mut reader,
        send: _writer,
    } = drive(&mut [&mut driver], handle.accept_request()).unwrap();
    drive(&mut [&mut driver], async {
        let Some(RequestStreamFrame::Headers(Ok(headers))) = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("expected request HEADERS after advertising");
        };
        assert!(matches!(
            headers.pseudo,
            PseudoHeaders::Request(Sum2::V1(_))
        ));
    });
    assert_eq!(authorized.send.stopped(), None);
    assert_eq!(observer.closed(), None);
}
