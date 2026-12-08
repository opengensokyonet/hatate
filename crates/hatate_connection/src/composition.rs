//! The parts of a connection: what it is made of, declared for the driver,
//! and the driver they compose.
use core::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll},
};

use hatate_wire::{Role, frame::GoawayId};

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    composition,
    driver::{Driver, ViewField},
    export_needs,
    id::Numbered,
    need::{Pos, View},
    nitori_hetero::list,
    part,
    structure::KeyAddress,
};

use crate::{
    clock::StoppedClock,
    peer::{__nitori_CallKind_PeerStream, PeerStream},
    qpack_table::{DecoderTable, EncoderTable, QpackTables},
    quic::QuicLayer,
    session::{
        __nitori_CallKind_Accept, __nitori_CallKind_Closer, __nitori_CallKind_LocalStreams, Accept,
        Closer, LocalStreams,
    },
    state::{Closing, LocalSide, PeerSide, Quic},
    structure::{
        __nitori_HandleRequest_ConnectionHandler, __nitori_HandleRequest_PeerHandler, Connection,
        ConnectionHandler, ConnectionStart, PeerHandler, PeerUnidirectional, WakePriority,
    },
};

#[derive(Numbered)]
pub struct CoreTag;

/// The part that holds the connection together: the layer, the streams of
/// both sides and how the connection ends.
pub(crate) struct Core<Y>(PhantomData<fn() -> Y>);

impl<Y> Numbered for Core<Y> {
    type Number = <CoreTag as Numbered>::Number;
}

#[derive(Numbered)]
pub struct QpackTag;

/// QPACK, as a part of the connection: the state of the encoder and of the
/// decoder, whose dynamic table has the capacity 0 for now.
pub(crate) struct Qpack<Y>(PhantomData<fn() -> Y>);

impl<Y> Numbered for Qpack<Y> {
    type Number = <QpackTag as Numbered>::Number;
}

part! {
    impl<Y: QuicLayer + 'static, L> Part<L> for Core<Y> {
        type Args = ();
        components [Connection<Y>: [Quic<Y>, Closing, PeerSide, LocalSide]];
        calls [
            Connection<Y>: [LocalStreams<Y>, Accept<Y>, Closer<Y>],
            PeerUnidirectional<Y>: [PeerStream<Y>]
        ];
    }
}

part! {
    impl<Y: QuicLayer + 'static, L> Part<L> for Qpack<Y> {
        type Args = ();
        components [Connection<Y>: [QpackTables]];
    }
}

#[export_needs]
impl<Y: QuicLayer + 'static, L: PartList<L>> Build<Core<Y>, L, Connection<Y>> for Quic<Y> {
    fn build<P: Pos>(
        start: &mut ConnectionStart<Y>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        // invariant: a connection is started once, with its layer.
        let layer = start.layer.take().expect("the layer is taken once");
        Quic::new(layer, start.role)
    }
}

#[export_needs]
impl<Y: QuicLayer + 'static, L: PartList<L>> Component<Core<Y>, L, Connection<Y>> for Quic<Y> {}

/// A component that starts empty, and has no behavior of its own.
macro_rules! empty_component {
    ($part:ident, $component:ty, $new:expr) => {
        #[export_needs]
        impl<Y: QuicLayer + 'static, L: PartList<L>> Build<$part<Y>, L, Connection<Y>>
            for $component
        {
            fn build<P: Pos>(
                _: &mut ConnectionStart<Y>,
                _: &(),
                _: &ArgsOf<L>,
                _: View<'_, Self::BuildNeeds, P>,
            ) -> Self {
                $new
            }
        }

        #[export_needs]
        impl<Y: QuicLayer + 'static, L: PartList<L>> Component<$part<Y>, L, Connection<Y>>
            for $component
        {
        }
    };
}

empty_component!(Core, Closing, Closing::default());
empty_component!(Core, PeerSide, PeerSide::new());
empty_component!(Core, LocalSide, LocalSide::default());
empty_component!(
    Qpack,
    QpackTables,
    QpackTables {
        decoder: DecoderTable::new(crate::MAXIMUM_TABLE_CAPACITY),
        encoder: EncoderTable::new(),
    }
);

/// The composition of an HTTP/3 connection on a layer `Y` of QUIC.
struct Http3<Y>(PhantomData<fn() -> Y>);

composition! {
    impl<Y: QuicLayer + 'static> for Http3<Y>: Connection<Y>, StoppedClock, WakePriority;
    parts [Core<Y>, Qpack<Y>];
    views {
        ConnectionView for Connection<Y>;
        PeerStreamView for PeerUnidirectional<Y> under Connection<Y> key u64;
    }
    handlers [Connection<Y>: ConnectionHandler<Y>, PeerUnidirectional<Y>: PeerHandler<Y>];
    locators {}
    scoped {}
}
/// A connection: the driver of an HTTP/3 connection on the layer `Y` of
/// QUIC, which is a future that completes when the connection ends.
///
/// The connection ends when its layer ends, or with an error: the layer is
/// closed with the code of the error ([RFC 9114 §8]).
///
/// With the `std` feature the driver is `Send` when the streams and the
/// layer are.
///
/// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
pub struct ConnectionDriver<Y: QuicLayer + 'static> {
    driver: Driver<Http3<Y>>,
}

impl<Y: QuicLayer + 'static> ConnectionDriver<Y> {
    /// A connection of an endpoint in `role` on `layer`, which opens its
    /// control and QPACK streams and accepts the peer's when first polled.
    pub fn new(layer: Y, role: Role) -> Self {
        Self {
            driver: Driver::new(
                StoppedClock,
                ConnectionStart::new(layer, role),
                list![(), ()],
                WakePriority::Ordinary,
            ),
        }
    }

    /// Reads a field of the peer's state, or `None` once the connection ended.
    fn peer<T>(&mut self, read: impl FnOnce(&PeerSide) -> T) -> Option<T> {
        self.driver
            .operate(&KeyAddress::here(), |view| {
                read(ViewField::<PeerSide>::field(&view))
            })
            .ok()
            .flatten()
    }

    /// The identifier of the last GOAWAY frame the peer sent ([RFC 9114
    /// §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub fn peer_goaway(&mut self) -> Option<GoawayId> {
        self.peer(|peer| peer.goaway).flatten()
    }

    /// The highest Push ID the peer allowed with MAX_PUSH_ID ([RFC 9114
    /// §7.2.7]).
    ///
    /// [RFC 9114 §7.2.7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7
    pub fn peer_max_push_id(&mut self) -> Option<hatate_wire::frame::PushId> {
        self.peer(|peer| peer.max_push_id).flatten()
    }

    /// Whether the peer's SETTINGS frame arrived.
    pub fn peer_settings_received(&mut self) -> bool {
        self.peer(|peer| peer.settings.is_some()).unwrap_or(false)
    }

    /// The peer's SETTINGS_MAX_FIELD_SECTION_SIZE, if its SETTINGS frame
    /// arrived and had one.
    pub fn peer_max_field_section_size(
        &mut self,
    ) -> Option<hatate_wire::settings::MaxFieldSectionSize> {
        self.peer(|peer| {
            peer.settings
                .as_ref()?
                .get::<hatate_wire::settings::MaxFieldSectionSize, _>()
                .copied()
        })
        .flatten()
    }

    /// The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY, if its SETTINGS frame
    /// arrived and had one.
    pub fn peer_qpack_max_table_capacity(
        &mut self,
    ) -> Option<hatate_wire_qpack::QpackMaxTableCapacity> {
        self.peer(|peer| {
            peer.settings
                .as_ref()?
                .get::<hatate_wire_qpack::QpackMaxTableCapacity, _>()
                .copied()
        })
        .flatten()
    }

    /// The peer's SETTINGS_QPACK_BLOCKED_STREAMS, if its SETTINGS frame
    /// arrived and had one.
    pub fn peer_qpack_blocked_streams(&mut self) -> Option<hatate_wire_qpack::QpackBlockedStreams> {
        self.peer(|peer| {
            peer.settings
                .as_ref()?
                .get::<hatate_wire_qpack::QpackBlockedStreams, _>()
                .copied()
        })
        .flatten()
    }

    /// Has the connection send a GOAWAY frame with `id` on its control
    /// stream ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub fn send_goaway(&mut self, id: GoawayId) {
        // The connection having ended, there is nobody to tell.
        let _ = self.driver.operate(&KeyAddress::here(), |view| {
            ViewField::<LocalSide>::into_field(view).request_goaway(id);
        });
    }
}

impl<Y: QuicLayer + 'static> Future for ConnectionDriver<Y> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.driver).poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::{
        pin::Pin,
        task::{Context, Poll, Waker},
    };

    use hatate_wire::error_code::ErrorCode;

    use super::*;
    use crate::{
        quic::SendStream,
        test_support::{MemoryLayer, MemorySendStream, memory_layers},
    };

    type Layer = MemoryLayer;

    fn settle(driver: &mut ConnectionDriver<Layer>) {
        for _ in 0..30 {
            let polled = Pin::new(&mut *driver).poll(&mut Context::from_waker(Waker::noop()));
            assert_eq!(polled, Poll::Pending, "the connection goes on");
        }
    }

    /// Whether the node of the peer's stream `stream` is in the tree.
    fn live(driver: &mut ConnectionDriver<Layer>, stream: &MemorySendStream) -> bool {
        let key = stream.stream_id().get().get();
        let at = KeyAddress::<Connection<Layer>, Connection<Layer>>::child::<
            PeerUnidirectional<Layer>,
            _,
        >(key);
        driver.driver.operate(&at, |_| ()).unwrap().is_some()
    }

    #[test]
    fn the_nodes_of_streams_that_are_done_with_end() {
        const STREAMS: usize = 64;
        let (client, server) = memory_layers();
        let mut driver = ConnectionDriver::new(server, Role::Server);
        // The control stream of the peer is read as long as the connection
        // lasts.
        let control = client.open_unidirectional();
        control.write(&[0x00, 0x04, 0x00]);
        let streams: Vec<MemorySendStream> =
            (0..STREAMS).map(|_| client.open_unidirectional()).collect();
        settle(&mut driver);
        // Nothing of a type has arrived: every stream keeps its node.
        assert!(streams.iter().all(|stream| live(&mut driver, stream)));

        // Unknown types are stopped, and a stream that ends before its type
        // is no error: each of them is done with.
        for (index, stream) in streams.iter().enumerate() {
            if index % 2 == 0 {
                stream.write(&[0x2a, b'a']);
            } else {
                stream.finish();
            }
        }
        settle(&mut driver);
        for (index, stream) in streams.iter().enumerate() {
            assert!(
                !live(&mut driver, stream),
                "the node of stream {index} ended"
            );
            if index % 2 == 0 {
                assert_eq!(stream.stopped(), Some(ErrorCode::H3_STREAM_CREATION_ERROR));
            }
        }
        assert!(
            live(&mut driver, &control),
            "the control stream is still read"
        );
        assert!(driver.peer_settings_received());
    }
}
