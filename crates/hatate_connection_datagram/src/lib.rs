//! HTTP Datagrams on the request streams of an HTTP/3 connection
//! ([RFC 9297]).
//!
//! A host selects them by listing [`Part`] in the protocol parts of its
//! composition, after `Http` and any other part, and gives the part its
//! [`Config`]. The layer of QUIC must send and receive datagrams
//! ([`DatagramLayer`]).
//!
//! ```
//! use hatate_connection::{
//!     ConnectionConfig, ConnectionDriver, Http, LayerChoices,
//!     test_support::{MemoryLayer, memory_layers},
//! };
//! use hatate_connection_datagram::{Config, Part};
//! use hatate_wire::Role;
//! use nitori_driver::nitori_hetero::list::list;
//!
//! /// HTTP/3 with HTTP Datagrams.
//! struct Mine;
//! hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//!
//! let (_, layer) = memory_layers();
//! let driver = ConnectionDriver::<Mine>::with_settings(
//!     layer,
//!     Role::Server,
//!     ConnectionConfig::default(),
//!     list![(), Config::default()],
//! );
//! ```
//!
//! Both endpoints send SETTINGS_H3_DATAGRAM with the value 1 by default
//! ([RFC 9297 §2.1.1]); HTTP datagrams are sent once both did.
//!
//! # Sending and receiving
//!
//! This part puts a component in each end of a request stream:
//! [`DatagramReceive`] in the receiving end and [`DatagramSend`] in the sending
//! end. Payloads are items of `nitori_io`: [`DatagramReceive`] implements
//! `ReceiveItem` and gives them in the order they came, with what the layer
//! tells of each, and [`DatagramSend`] implements `SendItem` and hands each to
//! the layer without waiting, or fails with [`SendHttpDatagramError`]. A
//! complete [`ReceiveEnd`](hatate_connection::ReceiveEnd) or
//! [`SendEnd`](hatate_connection::SendEnd) does the same through its component.
//!
//! The component is taken out of an end by its tag, [`DatagramReceiveTag`] or
//! [`DatagramSendTag`], and the rest of the end still reads or writes the
//! frames of the stream:
//!
//! ```
//! # use std::{cell::RefCell, rc::Rc};
//! # use hatate_connection::{
//! #     ConnectionDriver, ConnectionHandle, Http, LayerChoices, quic::BidirectionalStream,
//! #     test_support::MemoryLayer,
//! # };
//! use hatate_connection::Removed;
//! use hatate_connection_datagram::{DatagramReceiveTag, DatagramSendTag, Part};
//! use nitori_io::prelude::*;
//! # struct Mine;
//! # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//!
//! /// Echoes datagrams on a connection dedicated to an extension that
//! /// supports them on every request.
//! async fn echo(handle: ConnectionHandle<Rc<RefCell<ConnectionDriver<Mine>>>>) {
//!     let Ok(BidirectionalStream { receive, send }) = handle.accept_request().await else {
//!         return;
//!     };
//!     let Removed { value: mut incoming, rest: _reading } =
//!         receive.into_end().take::<DatagramReceiveTag, _>();
//!     let Removed { value: mut outgoing, rest: _writing } =
//!         send.into_end().take::<DatagramSendTag, _>();
//!     while let Ok(Some(datagram)) = incoming.receive_item_unpin().await {
//!         if outgoing.sync_send_unpin(datagram.value, ()).is_err() {
//!             return;
//!         }
//!     }
//! }
//! ```
//!
//! To keep an end whole and use its component beside the frames,
//! [`split_head_and_mut`](hatate_connection::ReceiveEnd::split_head_and_mut)
//! borrows both apart, and [`LookupBy`](hatate_connection::LookupBy) borrows the
//! component alone. For other tasks, a component gives out copies:
//! [`share_receiver`](HttpDatagramReceiveComponent::share_receiver) makes a
//! [`DatagramReceiver`] and [`share_sender`](HttpDatagramSendComponent::share_sender)
//! a [`DatagramSender`]. They can be cloned. Each datagram goes to one of the
//! receivers of its request.
//!
//! ```
//! # use std::{cell::RefCell, rc::Rc};
//! # use hatate_connection::{
//! #     ConnectionDriver, ConnectionHandle, Http, LayerChoices, test_support::MemoryLayer,
//! # };
//! # use hatate_connection_datagram::Part;
//! # struct Mine;
//! # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//! use hatate_connection::LookupBy;
//! use hatate_connection_datagram::{DatagramReceiveTag, HttpDatagramReceiveComponent as _};
//! use nitori_sync::IsExclusive;
//!
//! async fn share(handle: ConnectionHandle<Rc<RefCell<ConnectionDriver<Mine>>>>) {
//!     let mut receive = handle.accept_request().await.unwrap().receive.into_end();
//!     let receiver = LookupBy::<DatagramReceiveTag, _>::get_by_mut(&mut receive).share_receiver();
//!     assert!(!receive.is_exclusive());
//!     drop(receiver);
//!     assert!(receive.is_exclusive());
//! }
//! ```
//!
//! An end is exclusive while its component has no copies, and says nothing of
//! the other end of the stream.
//!
//! The connection reads the Quarter Stream ID ([RFC 9297 §2.1]). A
//! missing or incomplete ID, or one exceeding 2^60 − 1, fails the
//! connection with H3_DATAGRAM_ERROR
//! ([`ConnectionError::Datagram`](hatate_connection::error::ConnectionError::Datagram)).
//! Datagrams are silently dropped if this endpoint did not send
//! SETTINGS_H3_DATAGRAM with the value 1, or the request's receiving side
//! has closed.
//!
//! # Where datagrams wait
//!
//! Until datagrams of a request are used, those that arrive share the
//! connection's [`Config::unclaimed`] buffer with those of other requests. On
//! the server, a stream still being classified or waiting for acceptance
//! remains eligible even when the application has accepted a request with a
//! higher ID. Ruling out a request releases any buffered datagrams for that
//! stream. To make room, the oldest datagrams are evicted. An oversized payload
//! is dropped without evicting anything.
//! [`lost_before_accept`](HttpDatagramReceiveComponent::lost_before_accept)
//! tells how many a request lost before the application was given it.
//!
//! The first use transfers the waiting datagrams in arrival order to a queue of
//! the stream, within [`Config::stream_queue`], and so does
//! [`move_to_stream_queue`](HttpDatagramControl::move_to_stream_queue), which is
//! not a use. A payload that does not fit is dropped, including during this
//! transfer.
//!
//! [`stop_receiving`](StopReceivingDatagrams::stop_receiving) stops new
//! arrivals, and what waits can still be received.
//! [`drain`](StopReceivingDatagrams::drain) stops new arrivals and discards what
//! waits. Both leave the HTTP stream and the sending of datagrams as they are;
//! [`close_datagrams`](HttpDatagramControl::close_datagrams) ends datagrams in
//! both directions. Once the component and its copies are dropped, nothing is
//! kept for the request any more.
//!
//! When the connection ends, the datagrams that wait can still be received.
//!
//! # Requests without datagram semantics
//!
//! A datagram for a request without datagram semantics causes a request abort
//! ([RFC 9297 §2]). Whether a request has them depends on what it is for. The
//! connection answers for each request until the application does
//! ([`HttpDatagramControl`]):
//!
//! - an ordinary request, and a CONNECT without `:protocol`, has none once its
//!   head is read or written;
//! - an extended CONNECT whose protocol is in [`Config::datagram_protocols`], or
//!   belongs to a protocol part of the connection that uses datagrams, is left
//!   to the application or to that part;
//! - any other extended CONNECT has none once a final response other than a 2xx
//!   refuses it. An application that accepts such a request, and does not
//!   support datagrams on it, calls
//!   [`forbid_datagrams`](HttpDatagramControl::forbid_datagrams).
//!
//! The connection stops answering for a request whose datagrams are used, which
//! the first poll for a datagram, a datagram sent and the operations that stop
//! datagrams are, and after
//! [`disable_fallback`](HttpDatagramControl::disable_fallback). An extension
//! that gives datagrams a meaning on ordinary requests does one of these before
//! the head is read or written:
//!
//! ```
//! # use std::{cell::RefCell, rc::Rc};
//! # use hatate_connection::{
//! #     ConnectionDriver, ConnectionHandle, Http, LayerChoices, test_support::MemoryLayer,
//! # };
//! # use hatate_connection_datagram::Part;
//! # struct Mine;
//! # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//! use hatate_connection::RequestStreamReader;
//! use hatate_connection_datagram::HttpDatagramControl as _;
//!
//! async fn accept(handle: ConnectionHandle<Rc<RefCell<ConnectionDriver<Mine>>>>) {
//!     let receive = handle.accept_request().await.unwrap().receive.into_end();
//!     receive.disable_fallback().unwrap();
//!     let reader = RequestStreamReader::new(receive);
//!     // The head of the request is read next.
//! #   let _ = reader;
//! }
//! ```
//!
//! On a request without datagram semantics, sending, receiving and the
//! operations on datagrams fail with [`NoDatagramSemanticsError`]. If a datagram
//! arrived earlier, finding that the request has none triggers the abort.
//! Otherwise the first datagram to arrive while the receiving side is open
//! triggers it. The connection then resets and stops the directions that are
//! open with H3_DATAGRAM_ERROR, whether the application uses their ends, only
//! holds them, or took the streams out of them. For that it shares the ends of
//! the streams, which the QUIC layer has to support
//! ([`IntoShared`](nitori_sync::IntoShared)). A read or write reports
//! [`ReadRequestStreamError::DatagramWithoutSemantics`](hatate_connection::ReadRequestStreamError::DatagramWithoutSemantics)
//! or [`WriteRequestStreamError::DatagramWithoutSemantics`](hatate_connection::WriteRequestStreamError::DatagramWithoutSemantics).
//! A DATA payload already lent to the application checks for the abort
//! before it reads or skips stream bytes. Inspecting the header or the remaining
//! length does not touch the stream.
//!
//! An application that takes the raw stream out of an end before the head of the
//! request is known answers for its datagrams.
//!
//! [RFC 9297]: https://www.rfc-editor.org/rfc/rfc9297.html
//! [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
//! [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
//! [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
#![feature(impl_trait_in_assoc_type)]
#![no_std]
#![forbid(unsafe_code)]
#![warn(
    missing_docs,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod connection;
mod control;
mod driver;
mod ends;
mod protocol;
mod receive;
mod send;
mod share;
mod store;
mod streams;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use core::num::NonZeroUsize;

use hatate_connection::{
    ConnectionChoices, LayerOf,
    protocol::{
        DivideLocal, DividedLocal, PartStart,
        streams::{Class, Receive, StreamExtension},
    },
    quic::{DatagramLayer, QuicLayer},
};
use hatate_wire::{
    Role,
    settings::{
        Keyed,
        set::{SettingList, SettingsPart},
    },
};
use hatate_wire_datagram::H3Datagram;
use iku_semantics::protocol::Protocol;
use nitori_driver::{id::Numbered, nitori_hetero::sum::Sum0};

pub use connection::NoDatagramSemanticsError;
#[doc(hidden)]
pub use connection::{DatagramConnection, DatagramNeeds};
pub use control::{
    DatagramControlError, DatagramLimitsAccess, HttpDatagramControl, StopReceivingDatagrams,
};
#[doc(hidden)]
pub use driver::DatagramDriverArgs;
pub use ends::{
    DatagramReceiveTag, DatagramSendTag, HttpDatagramReceiveComponent, HttpDatagramSendComponent,
    LookupDatagramReceive, LookupDatagramSend, TakeDatagramReceive, TakeDatagramSend,
};
#[doc(hidden)]
pub use protocol::{ProtocolDatagrams, ProtocolLoan, ProtocolNeeds, Takeover};
pub use receive::{DatagramReceive, DatagramReceiver};
pub use send::{
    DatagramLimits, DatagramLimitsError, DatagramSend, DatagramSender, SendHttpDatagramError,
};
#[doc(hidden)]
pub use streams::{DatagramAuthority, StreamDatagramsRemains};

/// The connection part of HTTP Datagrams: SETTINGS_H3_DATAGRAM, and the
/// datagrams of the request streams. It brings a driver part, which receives
/// the datagrams, and the components [`DatagramReceive`] and [`DatagramSend`] to
/// the ends of the request streams. It adds no request form: it may follow any
/// part.
///
/// External callers cannot forge [`DatagramAuthority`] to borrow
/// [`StreamDatagrams`](driver_declarations::StreamDatagrams) or
/// [`StreamDatagramsRemains`] mutably via
/// [`ConnectionHandle::lend_connection_with`](hatate_connection::ConnectionHandle::lend_connection_with):
///
/// ```compile_fail,E0423
/// use std::{cell::RefCell, rc::Rc};
/// use hatate_connection::{
///     ConnectionDriver, ConnectionHandle, Http, LayerChoices, test_support::MemoryLayer,
/// };
/// use hatate_connection_datagram::{
///     DatagramAuthority, Part, StreamDatagramsRemains, driver_declarations::StreamDatagrams,
/// };
/// use nitori_driver::need::Mut;
///
/// struct Mine;
/// hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
/// type Shared = Rc<RefCell<ConnectionDriver<Mine>>>;
///
/// fn forge(handle: &ConnectionHandle<Shared>) {
///     handle.lend_connection_with::<Mut<StreamDatagrams<MemoryLayer>>, StreamDatagramsRemains<MemoryLayer>, _>(
///         DatagramAuthority(()),
///         DatagramAuthority(()),
///         |_| (),
///     );
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Numbered)]
pub struct Part;

/// What `hatate_connection::composition!` writes for HTTP Datagrams: the
/// driver part, and its declarations. The hidden macro of [`Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __datagram_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [ext { use $crate::driver_declarations::*; } [DatagramDriverPart<T>]]
        }
    };
}

/// What `hatate_connection::composition!` writes for HTTP Datagrams.
#[doc(hidden)]
pub use crate::__datagram_part_entry as Part;

/// The declarations of the driver part of HTTP Datagrams, for what
/// `hatate_connection::composition!` writes. Not for use otherwise; nothing
/// here is stable.
///
/// A datagram-capable QUIC layer alone does not give the driver the
/// HTTP datagrams of the request streams.
///
/// ```compile_fail,E0277
/// use hatate_connection::{LayerChoices, protocol::TrackRequestStreams, test_support::MemoryLayer};
/// use hatate_connection_datagram::Part;
/// type Plain = LayerChoices<MemoryLayer>;
/// let _ = <Part as TrackRequestStreams<Plain>>::TRACKS;
/// ```
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver::DatagramDriverPart;
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::driver::ReceiveDatagrams;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::driver::RemovePending;
    #[nitori_driver::reexport_declarations(Build, Component, from = crate::driver)]
    pub use crate::streams::StreamDatagrams;
}

/// HTTP Datagrams follow any part, and leave the request forms as they
/// were.
impl<C: ConnectionChoices, Previous> hatate_connection::protocol::Part<C, Previous> for Part
where
    LayerOf<C>: DatagramLayer,
{
    type Output = Previous;
}

/// What the host gives HTTP Datagrams when the connection starts: the
/// setting this endpoint sends, the bounds of the datagrams the connection
/// keeps for the application, and the protocols that use datagrams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// SETTINGS_H3_DATAGRAM, which both endpoints send: `None` leaves it
    /// out. The connection keeps the datagrams of the peer only while this
    /// endpoint sends it with the value 1 ([RFC 9297 §2.1.1]); otherwise the
    /// peer may not send any, and those that come are dropped.
    ///
    /// [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
    pub h3_datagram: Option<H3Datagram>,
    /// Per-request limits of the queue that a request has once its datagrams are
    /// used or moved there. An arriving datagram that does not fit is dropped.
    pub stream_queue: QueueBounds,
    /// Connection-wide limits of the datagrams of all other requests. The oldest
    /// are dropped to make room for new ones.
    pub unclaimed: QueueBounds,
    /// The protocols of extended CONNECT that use HTTP datagrams, besides
    /// those that a protocol part of the connection implements, such as
    /// WebTransport. The connection never concludes on its own that a request
    /// for one of them has no datagram semantics ([RFC 9297 §2]): that is left
    /// to the application. Empty by default.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub datagram_protocols: Vec<Protocol>,
}

impl Default for Config {
    /// SETTINGS_H3_DATAGRAM with the value 1, the default bounds, and no
    /// protocols.
    fn default() -> Self {
        Self {
            h3_datagram: Some(H3Datagram::new(true)),
            stream_queue: QueueBounds::default(),
            unclaimed: QueueBounds::default(),
            datagram_protocols: Vec::new(),
        }
    }
}

/// How many datagrams a queue holds, and how many bytes of payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueBounds {
    /// The most datagrams.
    pub datagrams: NonZeroUsize,
    /// The most bytes of their payloads together.
    pub bytes: usize,
}

impl Default for QueueBounds {
    /// 64 datagrams, and 64 KiB.
    fn default() -> Self {
        const DATAGRAMS: NonZeroUsize = NonZeroUsize::new(64).unwrap();
        Self {
            datagrams: DATAGRAMS,
            bytes: 64 * 1024,
        }
    }
}

/// The setting goes to SETTINGS, and the bounds and the protocols to the
/// driver part, with whether the setting is 1.
impl DivideLocal<Option<H3Datagram>, DatagramDriverArgs> for Config {
    fn divide_local(self) -> DividedLocal<Option<H3Datagram>, DatagramDriverArgs> {
        DividedLocal {
            settings: self.h3_datagram,
            driver_args: DatagramDriverArgs {
                stream_queue: self.stream_queue,
                unclaimed: self.unclaimed,
                sent_h3_datagram: self.h3_datagram.is_some_and(|setting| setting.enabled()),
                datagram_protocols: self.datagram_protocols,
            },
        }
    }
}

impl<Y: QuicLayer> StreamExtension<Y> for Part {
    type Item = Sum0;
    const BIDIRECTIONAL: bool = false;
}

impl<Y: QuicLayer, C: Class, L> Receive<Y, C, L> for Part {
    fn receive(stream: Sum0, _: C::Other<Y>) -> Sum0 {
        match stream {}
    }
}

/// Both roles fill the slot of SETTINGS_H3_DATAGRAM from
/// [`Config::h3_datagram`] ([RFC 9297 §2.1.1]).
///
/// [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
impl PartStart for Part {
    type Wire = hatate_wire_datagram::Part;
    type Local = Config;
    type SettingsLocal = Option<H3Datagram>;
    type DriverArgs = DatagramDriverArgs;
    /// A datagram for a request without semantics aborts the request, whether
    /// or not the application uses its ends just then.
    type RequestEnds = hatate_connection::protocol::request_ends::AbortableRequestEnds;
    fn local_slots(
        h3_datagram: Option<H3Datagram>,
        _role: Role,
    ) -> <<hatate_wire_datagram::Part as SettingsPart>::Settings as SettingList>::Slots {
        nitori_driver::nitori_hetero::list![h3_datagram.map(Keyed::new)]
    }
}
