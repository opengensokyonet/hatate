//! How often a write borrows the stream: a layer may keep a write that is
//! under way in the view it was begun on, so a poll makes one view of it.
use alloc::{boxed::Box, rc::Rc};
use core::{
    cell::{Cell, RefCell},
    pin::Pin,
    task::{Context, Poll, Waker},
};

use hatate_wire::{Role, error_code::ErrorCode};
use nitori_call::{Receiver, ReceiverFamily};
use nitori_codec::EncodeInto as _;

use super::*;
use crate::{
    ConnectionDriver, LayerChoices, Server,
    quic::{
        BidirectionalStream, FinishSending, LayerEnd, QuicLayer, ResetStream, StreamId,
        StreamIdentity,
    },
    request_stream::tests::written::{data, response},
    test_support::{
        MemoryLayer, MemoryLayerError, MemoryLayerFuture, MemoryWriteError, memory_layers,
    },
};

/// Counts the views that are made of it.
struct CountedStream {
    inner: MemorySendStream,
    views: Rc<Cell<usize>>,
}

impl Receiver for CountedStream {
    type Family = <MemorySendStream as Receiver>::Family;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        let this = self.get_mut();
        this.views.set(this.views.get() + 1);
        Pin::new(&mut this.inner).view()
    }
}

impl nitori_sync::IsExclusive for CountedStream {
    fn is_exclusive(&self) -> bool {
        self.inner.is_exclusive()
    }
}

impl StreamIdentity for CountedStream {
    fn stream_id(&self) -> StreamId {
        self.inner.stream_id()
    }
}

impl FinishSending for CountedStream {
    type Error = MemoryWriteError;

    fn finish(&mut self) -> Result<(), MemoryWriteError> {
        self.inner.finish()
    }
}

impl ResetStream for CountedStream {
    fn reset(&mut self, code: ErrorCode) {
        self.inner.reset(code);
    }
}

#[derive(Clone)]
struct CountedLayer(MemoryLayer);

type Opened = BidirectionalStream<MemoryReceiveStream, CountedStream>;
type Opening<'a, T> = MemoryLayerFuture<'a, Result<T, MemoryLayerError>>;

impl QuicLayer for CountedLayer {
    type Error = MemoryLayerError;
    type DefaultShare = nitori_sync::LocalShare;
    type ReceiveStream = MemoryReceiveStream;
    type SendStream = CountedStream;
    type AcceptUnidirectional<'a> = Opening<'a, MemoryReceiveStream>;
    type OpenUnidirectional<'a> = Opening<'a, CountedStream>;
    type AcceptBidirectional<'a> = Opening<'a, Opened>;
    type OpenBidirectional<'a> = Opening<'a, Opened>;
    type Ended<'a> = MemoryLayerFuture<'a, LayerEnd>;

    fn accept_unidirectional(&self) -> Opening<'_, MemoryReceiveStream> {
        unreachable!("the connection is not polled")
    }
    fn open_unidirectional(&self) -> Opening<'_, CountedStream> {
        unreachable!("the connection is not polled")
    }
    fn accept_bidirectional(&self) -> Opening<'_, Opened> {
        unreachable!("the connection is not polled")
    }
    fn open_bidirectional(&self) -> Opening<'_, Opened> {
        unreachable!("the connection is not polled")
    }
    fn close(&self, code: ErrorCode) {
        self.0.close(code);
    }
    fn ended(&self) -> Self::Ended<'_> {
        self.0.ended()
    }
}

#[test]
fn a_poll_of_a_whole_frame_makes_one_view_of_the_stream() {
    let (own, peer) = memory_layers();
    let shared = Rc::new(RefCell::new(
        ConnectionDriver::<LayerChoices<CountedLayer>>::new(
            CountedLayer(own.clone()),
            Role::Server,
        ),
    ));
    let stream = own.open_bidirectional();
    let raw = peer.accept_bidirectional().expect("the stream is opened");
    let views = Rc::new(Cell::new(0));
    let send = CountedStream {
        inner: stream.send,
        views: views.clone(),
    };
    let http = HttpSend::<_, Server>::new(shared, send, RequestRecord::new());
    let mut writer = RequestStreamWriter::new(http);
    let mut cx = Context::from_waker(Waker::noop());

    // Both frames have a head and a payload, which are several writes.
    let mut write = Box::pin(HeadersFrame(response(200, &[])).encode_into(&mut writer));
    assert!(matches!(write.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    drop(write);
    assert_eq!(views.take(), 1);
    let mut write = Box::pin(Data(data(b"abc")).encode_into(&mut writer));
    assert!(matches!(write.as_mut().poll(&mut cx), Poll::Ready(Ok(_))));
    drop(write);
    assert_eq!(views.take(), 1);
    assert_eq!(
        raw.receive.read_available(),
        [&[0x01, 0x03, 0x00, 0x00, 0xd9][..], &[0x00, 0x03], b"abc"].concat()
    );
}
