//! HTTP/3 of hatate with WebTransport, on a layer of sakuya with datagrams.

use std::sync::{Arc, Mutex};

use hatate_connection::{
    ConnectionConfig, ConnectionDriver, ConnectionHandle, Http, LayerChoices,
    SharedConnectionDriver,
};
use hatate_connection_datagram::QueueBounds;
use hatate_connection_web_transport::EarlyStreams;
use hatate_quic_sakuya::{DatagramHandles, LayerAdapter};
use hatate_wire::Role;
use nitori_hetero::list::list;

use crate::{
    composition::{DATAGRAM_BYTES, DATAGRAMS},
    dial, listen,
};

/// The layer with datagrams of an established layer of sakuya.
type Layer<L> = LayerAdapter<L, DatagramHandles<L>>;

/// How many streams a peer may open before the session is established here: it
/// may ask for all its files along with its request.
const EARLY_STREAMS: usize = 100;

/// HTTP/3 with WebTransport for one side: the type of the layer is different on
/// each.
macro_rules! http3 {
    ($(#[$attr:meta])* $http3:ident, $shared:ident, $role:expr, $layer:ty) => {
        $(#[$attr])*
        pub(super) struct $http3;
        hatate_connection::composition!(
            impl for $http3: LayerChoices<Layer<$layer>>,
            [
                Http,
                hatate_connection_extended_connect::Part,
                hatate_connection_datagram::Part,
                hatate_connection_web_transport::Part,
            ]
        );

        /// Its connection, in the wrapper that its handles and its driver share.
        pub(super) type $shared = Arc<Mutex<ConnectionDriver<$http3>>>;

        impl $http3 {
            /// Starts HTTP/3 on `layer`. The driver has to run for the handle to
            /// be of use.
            pub(super) fn start(
                layer: $layer,
            ) -> (ConnectionHandle<$shared>, SharedConnectionDriver<$shared>) {
                let queue = QueueBounds {
                    datagrams: DATAGRAMS,
                    bytes: DATAGRAM_BYTES,
                };
                let shared = Arc::new(Mutex::new(ConnectionDriver::<Self>::with_settings(
                    LayerAdapter::with_datagrams(layer),
                    $role,
                    ConnectionConfig::default(),
                    hatate_connection::protocol::PartLocals(list![
                        (),
                        hatate_connection_extended_connect::Settings::default(),
                        hatate_connection_datagram::Config {
                            stream_queue: queue,
                            unclaimed: queue,
                            ..Default::default()
                        },
                        hatate_connection_web_transport::Config {
                            early: EarlyStreams {
                                limit: EARLY_STREAMS,
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                    ]),
                )));
                let driver = SharedConnectionDriver::new(shared.clone());
                (ConnectionHandle::new(shared), driver)
            }
        }
    };
}

http3!(
    /// The client's HTTP/3.
    ClientHttp3,
    ClientShared,
    Role::Client,
    dial::EstablishedLayer
);
http3!(
    /// The server's HTTP/3.
    ServerHttp3,
    ServerShared,
    Role::Server,
    listen::EstablishedLayer
);
