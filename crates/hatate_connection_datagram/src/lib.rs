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
//! The application sends and receives the HTTP datagrams of a request on its
//! request stream: [`DatagramSendExt::datagram_sender`] takes a
//! [`DatagramSender`] from the writer of the stream, and
//! [`DatagramReceiveExt::datagram_receiver`] a [`DatagramReceiver`] from its
//! reader. These handles can be cloned and moved before the application
//! decides whether the request supports HTTP datagrams. Make that decision
//! once, on either handle. Both directions share it. Until then, sending
//! and receiving report [`DatagramUseError::Undeclared`].
//!
//! A sender hands a datagram to the layer with the Quarter Stream ID of
//! the stream, without waiting. A receiver gives the payloads that came
//! for the stream, in order. All receivers take from one queue.
//!
//! ```
//! # use std::{cell::RefCell, rc::Rc};
//! # use hatate_connection::{
//! #     ConnectionDriver, ConnectionHandle, Http, LayerChoices, quic::BidirectionalStream,
//! #     test_support::MemoryLayer,
//! # };
//! use hatate_connection_datagram::{DatagramDeclaration, DatagramReceiveExt as _, DatagramSendExt as _, Part};
//! # struct Mine;
//! # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//!
//! /// Echoes datagrams on a connection dedicated to an extension that
//! /// supports them on every request.
//! async fn echo(handle: ConnectionHandle<Rc<RefCell<ConnectionDriver<Mine>>>>) {
//!     let Ok(BidirectionalStream { receive, send }) = handle.accept_request().await else {
//!         return;
//!     };
//!     let (Ok(receiver), Ok(sender)) = (receive.datagram_receiver(), send.datagram_sender())
//!     else {
//!         return;
//!     };
//!     if receiver.declare(DatagramDeclaration::Use).is_err() {
//!         return;
//!     }
//!     while let Ok(Some(payload)) = receiver.receive().await {
//!         if sender.send(payload).is_err() {
//!             return;
//!         }
//!     }
//! }
//! ```
//!
//! The connection reads the Quarter Stream ID ([RFC 9297 §2.1]). A
//! missing or incomplete ID, or one exceeding 2^60 − 1, fails the
//! connection with H3_DATAGRAM_ERROR
//! ([`ConnectionError::Datagram`](hatate_connection::error::ConnectionError::Datagram)).
//! Datagrams are silently dropped if this endpoint did not send
//! SETTINGS_H3_DATAGRAM with the value 1, or the request's receiving side
//! has closed.
//!
//! A datagram that arrives before the request has declared its semantics
//! shares the connection's [`Config::unclaimed`] buffer with other pending
//! requests. On the server, a stream still being classified or waiting
//! for acceptance remains eligible even when the application has accepted
//! a request with a higher ID. Ruling out a request releases any buffered
//! datagrams for that stream and its record of evictions. To make room,
//! the oldest datagrams are evicted. An oversized payload is dropped
//! without evicting anything.
//!
//! A positive declaration transfers the retained datagrams in arrival
//! order to the stream's [`Config::stream_queue`]. A payload that does
//! not fit is dropped, including during this transfer. Receiving or
//! sending the final response does not make a declaration.
//!
//! Both the [`sender`](DatagramSender::declare) and the
//! [`receiver`](DatagramReceiver::declare) can declare [`DatagramDeclaration::Defer`]
//! to allow sending and start queuing received datagrams without delivering them.
//! Either handle can then [`decide`](DatagramReceiver::decide) whether
//! to release or discard the queue. Repeating a decision that still applies
//! succeeds. [`DatagramDecisionError`] reports any conflicting decision.
//! If a protocol takes over the request, its handshake controls delivery
//! of the remaining datagrams. No copy can decide for it.
//!
//! [`DatagramReceiver::stop_receiving`] stops new arrivals and permits
//! all receivers to finish the queue once delivery is authorized.
//! [`DatagramReceiver::drain`] stops new arrivals and discards any
//! remaining datagrams immediately. Both operations leave the HTTP
//! stream and the datagram sender available.
//!
//! When the connection ends, a receiver can still declare support and
//! take the surviving undecided datagrams under the same queue limits.
//! A deferred queue still awaiting authorization is discarded.
//!
//! # Moving the stream and its datagrams separately
//!
//! A complete reader or writer can give out shared copies as above.
//! To transfer its own right to receive or send datagrams, call
//! [`DatagramReceiveExt::split_datagrams`] or [`DatagramSendExt::split_datagrams`].
//! This leaves a [`SplitStream`] that can still process frames but cannot
//! issue further datagram handles. Reuniting the two parts checks that
//! they came from the same request. A clone from that request works too.
//!
//! ```
//! # use std::{cell::RefCell, rc::Rc};
//! # use hatate_connection::{
//! #     ConnectionDriver, ConnectionHandle, Http, LayerChoices, test_support::MemoryLayer,
//! # };
//! # use hatate_connection_datagram::Part;
//! # struct Mine;
//! # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//! use nitori_sync::IsExclusive;
//! use hatate_connection_datagram::DatagramReceiveExt as _;
//!
//! async fn take_request(handle: ConnectionHandle<Rc<RefCell<ConnectionDriver<Mine>>>>) {
//!     let mut request = handle.accept_request().await.unwrap();
//!     let parts = request.receive.split_datagrams().unwrap();
//!     assert!(parts.datagrams.is_exclusive());
//!     let receiver = parts.datagrams.clone();
//!     request.receive = parts.stream.reunite(parts.datagrams).unwrap();
//!     assert!(!receiver.is_exclusive());
//! }
//! ```
//!
//! Splitting and reuniting preserve the current decision and outstanding
//! copies. A failed split returns the supplied end. A failed reunion
//! returns both parts.
//!
//! # Requests without datagram semantics
//!
//! Each application that selects this part must decide which requests
//! support HTTP datagrams. For an ordinary GET, for example, call
//! [`declare`](DatagramSender::declare) with [`DatagramDeclaration::WithoutSemantics`]
//! before handing the request
//! to code unaware of datagrams. Request streams with no declaration
//! do not deliver any datagrams.
//!
//! A datagram for a request without semantics causes a request abort
//! ([RFC 9297 §2]). If a datagram arrived earlier, the declaration
//! triggers that abort. Otherwise the first datagram to arrive while
//! the receiving side is open triggers it. The connection then resets and
//! stops the directions that are open with H3_DATAGRAM_ERROR, whether the
//! application uses their ends, only holds them, or took them out of the
//! reader and the writer. For that it shares the ends of the streams, which
//! the QUIC layer has to support
//! ([`IntoShared`](nitori_sync::IntoShared)). A read or write reports
//! [`ReadRequestStreamError::DatagramWithoutSemantics`](hatate_connection::ReadRequestStreamError::DatagramWithoutSemantics)
//! or [`WriteRequestStreamError::DatagramWithoutSemantics`](hatate_connection::WriteRequestStreamError::DatagramWithoutSemantics).
//! A DATA payload already lent to the application checks for the abort
//! before it reads or skips stream bytes. Its frame payload error carries
//! the request read error. Inspecting the header or the remaining length
//! does not touch the stream.
//! Acquiring a new sender or receiver fails with [`NoDatagramSemanticsError`].
//! An earlier datagram still counts if the application declares only afterwards
//! that the request has no datagram semantics.
//!
//! The complete reader and writer implement `IsExclusive` separately: keeping a
//! copy of the datagram receiver makes the reader shared but leaves the writer
//! unaffected. Checking either end does not declare datagram semantics. Once
//! nobody can receive datagrams on a request, its queued payloads no longer
//! compete with those of other requests.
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
mod decision;
mod driver;
mod ownership;
mod receiver;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "a connection receives and sends datagrams through the readers and writers of its request streams"
    )
)]
mod request;
mod sender;
mod split;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the connection keeps the datagrams of its streams in `streams`"
    )
)]
mod store;
mod streams;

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

#[doc(hidden)]
pub use connection::{DatagramConnection, DatagramNeeds};
pub use connection::{
    DatagramUseError, DatagramsRejectedError, NoDatagramSemanticsError, TakeDatagramsError,
};
pub use decision::{DatagramDecision, DatagramDecisionError, DatagramDeclaration};
#[doc(hidden)]
pub use driver::DatagramDriverArgs;
#[doc(hidden)]
pub use receiver::delivery::{DeferredDatagrams, Delivery, DeliveryNeeds, read_response_with};
pub use receiver::{DatagramReceiveExt, DatagramReceiver};
pub use sender::{
    DatagramLimits, DatagramLimitsError, DatagramSendExt, DatagramSender, SendHttpDatagramError,
};
pub use split::{DatagramParts, ReuniteDatagramsError, SplitDatagramsError, SplitStream};
#[doc(hidden)]
pub use streams::{DatagramAuthority, StreamDatagramsRemains};

/// The connection part of HTTP Datagrams: SETTINGS_H3_DATAGRAM, and the
/// datagrams of the request streams. It brings a driver part, which receives
/// the datagrams. It adds no request form: it may follow any part.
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
    /// Per-request limits after a positive declaration. An arriving
    /// datagram that does not fit is dropped.
    pub stream_queue: QueueBounds,
    /// Connection-wide limits before declaration. The oldest datagrams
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
