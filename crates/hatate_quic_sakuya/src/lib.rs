//! The QUIC interface of hatate ([`hatate_connection::quic`]) on an
//! established layer of a sakuya connection.
//!
//! [`LayerAdapter`] takes the handle of an established layer and implements
//! hatate's [`QuicLayer`](hatate_connection::quic::QuicLayer) through the
//! capability traits of the handle, so it works for every composition whose
//! handle has them. [`LayerAdapter::with_datagrams`] is the layer of a
//! composition with the DATAGRAM extension. Its
//! [`DefaultShare`](hatate_connection::quic::QuicLayer::DefaultShare) is
//! [`SyncShare`](nitori_sync::SyncShare): a connection above a composition for
//! one thread, whose streams cannot be shared so, chooses its own.
//!
//! ```
//! use hatate_quic_sakuya::{DatagramHandles, LayerAdapter};
//! use sakuya_connection_datagram::application::Datagrams;
//!
//! /// `layer` is what `TakeEstablishedLayers::established` gives.
//! fn quic_layer<L: Datagrams>(layer: L) -> LayerAdapter<L, DatagramHandles<L>> {
//!     LayerAdapter::with_datagrams(layer)
//! }
//! ```
//!
//! The type of the layer names the composition of the connection of sakuya. A
//! program that has both a client and a server writes a composition of hatate
//! for each.
//!
//! The host's application error, with which a connection of sakuya is closed,
//! has to be made from an HTTP/3 error code (`From<ErrorCode>`).
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod codes;
mod datagrams;
mod layer;
mod mapped;
mod receive;
mod send;

pub use datagrams::DatagramHandles;
pub use layer::LayerAdapter;
pub use mapped::Mapped;
pub use receive::{ReceiveAdapter, ReceiveStreamError};
pub use send::{SendAdapter, SendStreamError};
