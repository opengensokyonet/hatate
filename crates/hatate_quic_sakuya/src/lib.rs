//! The QUIC interface of hatate ([`hatate_connection::quic`]) on an
//! established layer of a sakuya connection.
//!
//! [`LayerAdapter`] takes the handle of an established layer and implements
//! hatate's [`QuicLayer`](hatate_connection::quic::QuicLayer) through the
//! capability traits of the handle, so it works for every composition whose
//! handle has them. [`LayerAdapter::try_with_datagrams`] is the layer of a
//! composition with the DATAGRAM extension. HTTP Datagrams also require
//! [the peer stream limit](hatate_connection::quic::PeerStreamLimit).
//! [Stream credit](hatate_connection::quic::StreamCredit) is forwarded
//! independently of datagrams. The layer's
//! [`DefaultShare`](hatate_connection::quic::QuicLayer::DefaultShare) is
//! [`SyncShare`](nitori_sync::SyncShare): a connection above a composition for
//! one thread, whose streams cannot be shared so, chooses its own.
//!
//! ```
//! use hatate_quic_sakuya::{DatagramHandles, LayerAdapter};
//! use sakuya_connection_datagram::application::{Datagrams, LocalDatagrams};
//!
//! /// `layer` is what `TakeEstablishedLayers::established` gives.
//! fn quic_layer<L: Datagrams + LocalDatagrams>(layer: L) -> Result<
//!     LayerAdapter<L, DatagramHandles<L>>,
//!     hatate_connection::quic::LocalTransportError<sakuya_stream_v1::connection::LayerEndedError<L::CloseCause>>,
//! > {
//!     LayerAdapter::try_with_datagrams(layer)
//! }
//! ```
//!
//! The type of the layer names the composition of the connection of sakuya. A
//! program that has both a client and a server writes a composition of hatate
//! for each.
//!
//! The host's application error, with which a connection of sakuya is closed,
//! has to be made from an HTTP/3 error code (`From<ErrorCode>`).
//!
//! # 0-RTT
//!
//! `early()` of a connection of sakuya gives the layer that is there before the
//! handshake has completed, and HTTP/3 works on it as on any other. If the
//! server rejects 0-RTT, that layer ends, and `established()` gives the one that
//! follows.
//!
//! A client sends requests in 0-RTT on the layer from `early()`. They can be
//! replayed, and hatate does not look at their methods. Before a request that
//! must not be repeated, such as most with POST, the application waits for
//! `handshake_completed()`.
//!
//! A server processes no 1-RTT packet before the handshake has completed
//! ([RFC 9001 §5.7]). So a request that it reads while `handshake_completed()`
//! still waits came in 0-RTT. The application can answer it at once if it can be
//! repeated, hold it until the handshake has completed, or answer 425 (Too
//! Early, [RFC 8470 §5.2]).
//!
//! ## The settings of a server
//!
//! A client may remember the settings of the server and use them in 0-RTT. A
//! server must not accept 0-RTT if it cannot tell that they are compatible with
//! those it has now ([RFC 9114 §7.2.4.2]). sakuya compares the transport
//! parameters only, so the application puts the settings into the target that
//! its TLS configuration selects for a server name. A session resumes only if
//! the target it was made with equals the one selected now. Otherwise the
//! handshake is a full one, and 0-RTT is rejected with it.
//!
//! ```
//! /// What the TLS configuration selects for a server name.
//! #[derive(Clone, Debug, PartialEq, Eq)]
//! struct Target {
//!     site: &'static str,
//!     http3: RememberedSettings,
//! }
//!
//! /// What a client may remember of the settings of this server.
//! #[derive(Clone, Debug, PartialEq, Eq)]
//! struct RememberedSettings {
//!     /// SETTINGS_H3_DATAGRAM.
//!     datagrams: bool,
//!     /// SETTINGS_ENABLE_CONNECT_PROTOCOL.
//!     extended_connect: bool,
//!     /// Changed with every update of hatate, which has constants of its own for
//!     /// SETTINGS_QPACK_MAX_TABLE_CAPACITY, SETTINGS_QPACK_BLOCKED_STREAMS and
//!     /// SETTINGS_MAX_FIELD_SECTION_SIZE.
//!     hatate: u32,
//! }
//!
//! let before = Target {
//!     site: "example.com",
//!     http3: RememberedSettings { datagrams: true, extended_connect: true, hatate: 1 },
//! };
//! let mut now = before.clone();
//! now.http3.datagrams = false;
//! // the sessions made before do not resume
//! assert_ne!(before, now);
//! ```
//!
//! The settings of WebTransport are not compared (draft-ietf-webtrans-http3-17),
//! and reserved settings mean nothing. After a change, also to a setting that
//! allows more, each client makes one full handshake and gets tickets that work
//! again.
//!
//! A server that stores the target in tickets of its own format can meet a
//! ticket from before the settings were in it. It must take such a target as a
//! different one, and not fill in the defaults: it cannot tell what the client
//! remembers.
//!
//! [RFC 8470 §5.2]: https://www.rfc-editor.org/rfc/rfc8470.html#section-5.2
//! [RFC 9001 §5.7]: https://www.rfc-editor.org/rfc/rfc9001.html#section-5.7
//! [RFC 9114 §7.2.4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4.2
#![forbid(unsafe_code)]
#![feature(impl_trait_in_assoc_type)]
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
pub use receive::{ReceiveAdapter, ReceiveStreamError, ReceiveView};
pub use send::{SendAdapter, SendStreamError};

#[cfg(test)]
mod exclusivity;
