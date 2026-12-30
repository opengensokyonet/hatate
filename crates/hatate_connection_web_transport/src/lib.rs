//! WebTransport over HTTP/3 ([draft-ietf-webtrans-http3-17]) provides
//! sessions, data streams, datagrams and capsules on extended CONNECT requests.
//!
//! Select [`Part`] after extended CONNECT
//! ([`hatate_connection_extended_connect::Part`]) and include HTTP Datagrams
//! ([`hatate_connection_datagram::Part`]) in the same composition. Supply
//! [`Config`] for the WebTransport part. Its [`Settings`] go on the wire.
//! [`EarlyStreams`] limits buffering on the local connection.
//! The transport must implement [`hatate_connection::quic::WtLayer`],
//! including datagrams, shared stream ends, reliable resets and confirmation
//! of the sending direction. A session keeps a handle of each data stream to
//! end it with the session;
//! [`ConnectionChoices::StreamShare`]
//! says whether these handles must be able to move between threads.
//! Draft-17 requires extended CONNECT, HTTP and QUIC datagrams, and the `reset_stream_at`
//! transport parameter ([draft §3.1]).
//! For the browser draft-02/07 handshake see [`Session::declare_draft02`]. That server-only
//! entry point uses plain resets and does not preserve stream headers on reset.
//!
//! ```
//! use hatate_connection::{
//!     ConnectionConfig, ConnectionDriver, Http, LayerChoices,
//!     test_support::{MemoryLayer, memory_layers},
//! };
//! use hatate_wire::Role;
//!
//! /// HTTP/3 with WebTransport.
//! struct Mine;
//! hatate_connection::composition!(
//!     impl for Mine: LayerChoices<MemoryLayer>,
//!     [
//!         Http,
//!         hatate_connection_extended_connect::Part,
//!         hatate_connection_datagram::Part,
//!         hatate_connection_web_transport::Part,
//!     ]
//! );
//!
//! let (_, layer) = memory_layers();
//! let mut locals = ConnectionDriver::<Mine>::default_locals();
//! *locals.part_mut::<hatate_connection_extended_connect::Part, _>() =
//!     hatate_connection_extended_connect::Settings::enabled();
//! *locals.part_mut::<hatate_connection_datagram::Part, _>() =
//!     hatate_connection_datagram::Config::enabled();
//! *locals.part_mut::<hatate_connection_web_transport::Part, _>() =
//!     hatate_connection_web_transport::Config::enabled();
//! let driver = ConnectionDriver::<Mine>::with_settings(
//!     layer,
//!     Role::Server,
//!     ConnectionConfig::default(),
//!     locals,
//! ).unwrap();
//! ```
//!
//! Both endpoints omit SETTINGS_WT_ENABLED by default. Use [`Config::enabled`]
//! on each endpoint to send the value 1.
//! The server advertises support ([draft §3.1]), which a client requires of
//! it, and the client identifies its draft version ([draft §7.1]), which a
//! server does not require of it ([draft §3.1]). WebTransport flow control
//! is disabled and the connection admits one session at a time ([draft §5.1]).
//!
//! # Handshake
//!
//! Check that the extended CONNECT request names the intended protocol.
//! Call [`Session::declare`] after sending the request head on a client or
//! receiving it on a server, before the final response ([draft §3.2]).
//! Supply the reader and the writer of the same request, and drop any copy of
//! their components first: [`DeclareSessionError::SharedRequest`] returns
//! the pair for a retry. The session takes over the datagrams of the request,
//! which the application must not have used
//! ([`DeclareDatagramError::AlreadyOpen`]).
//!
//! Exchange one response head at a time with [`Session::write_response`]
//! on the server and [`Session::read_response`] on the client. Only a
//! rejected session lends the HTTP stream through [`RejectedSession::connect_stream`].
//! Keep the session movable on the success path. Use [`Session::share`] to
//! give a business task a [`SharedSession`] without sharing the handshake.
//!
//! # Data streams
//!
//! An application can open streams and send datagrams from declaration. A
//! session whose CONNECT stream had a closed side before has no datagrams
//! ([`Session::declare`]).
//! The peer may refuse early streams or drop early datagrams ([draft §4.6]).
//! Incoming streams, datagrams and replies on locally opened streams wait
//! for the local endpoint to establish the session. Advance the handshake
//! concurrently or before waiting for any of them.
//!
//! Opening uses stream credit only. The stream header goes before the
//! application data: if QUIC does not take it whole at once, the connection
//! driver writes the rest, and what the application asks of the stream
//! waits for it. In draft-17 every reset keeps the header, for which the transport has
//! [`RequirePrefix`](hatate_connection::quic::RequirePrefix). Use [`SharedSession::open_bidirectional_with`] or
//! [`SharedSession::open_unidirectional_with`] to supply the options of the
//! header.
//! The peer's initiating direction has a [`Receive::header`]. The reply
//! direction starts at the first application byte.
//!
//! ```
//! # use std::{cell::RefCell, rc::Rc};
//! # use hatate_connection::{Http, LayerChoices, ConnectionDriver, test_support::MemoryLayer};
//! # struct Mine;
//! # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [
//! #     Http, hatate_connection_extended_connect::Part,
//! #     hatate_connection_datagram::Part, hatate_connection_web_transport::Part,
//! # ]);
//! # type Connection = Rc<RefCell<ConnectionDriver<Mine>>>;
//! use hatate_connection_web_transport::{Commitment, SharedSession};
//! use nitori_io::prelude::*;
//!
//! // Run this task alongside both drivers.
//! async fn send_one(session: SharedSession<Connection>)
//!     -> Result<Commitment, Box<dyn std::error::Error>>
//! {
//!     let mut stream = session.open_unidirectional().await?;
//!     stream.write_all_unpin(&b"hello"[..], ()).await?;
//!     stream.finish()?;
//!     Ok(stream.all_data_committed().await?)
//! }
//! ```
//!
//! The application can also drop a finished writer without waiting for
//! confirmation. The connection driver takes over that wait. A reliable
//! reset leaves the transport responsible for the required prefix.
//!
//! Read metadata, write options, write reports and the supported chunk and
//! lending operations of a data stream pass through to the underlying ends, and
//! payload options and write reports are independent of the first write. An
//! open direction abandoned without a code uses application code zero.
//! Termination stops or resets the remaining directions with WT_SESSION_GONE;
//! reliable resets already accepted stay with QUIC. A layer implementing
//! [`StreamCredit`](hatate_connection::quic::StreamCredit) lets the session ask
//! whether an open can proceed without consuming stream numbers.
//!
//! An early data stream can arrive before its CONNECT request; [`EarlyStreams`]
//! limits how many are kept, and a refused arrival gets
//! WT_BUFFERED_STREAM_REJECTED. Establishment releases its places immediately.
//! A later stream can finish classification while a lower request ID is still
//! pending; the connection keeps the lower request eligible until it learns its
//! disposition. HTTP datagrams have separate limits.
//!
//! # Running a session
//!
//! Use [`Session::read_response_with`] or [`Session::write_response_with`] to
//! select a [`nitori_sync::Synchronization`] other than the single-threaded default.
//! [`RunningSession`] gives the application a cloneable session for streams
//! and datagrams, and a driver, a reader and a writer for CONNECT.
//! Poll [`SessionDriver`] to completion alongside the HTTP/3 connection
//! driver, even between application calls. It returns a [`SessionEnd`]. After
//! [`SessionWriter::close`] or [`SessionWriter::finish`] it first waits until the peer
//! ended the CONNECT stream too. Close the connection after that, or after a timeout.
//!
//! In the read loop, await [`SessionReader::next_event`] for each drain
//! request, application capsule or peer close. Import [`FinishCapsule`]
//! and call `capsule.finish()` on every application capsule, even an empty
//! one. Dropping an outstanding payload ends the session. The writer can
//! send a capsule while the reader is processing another one.
//!
//! Use [`SessionWriter::request_drain`] and [`SessionWriter::close`] for
//! the session's own notifications, and [`SessionWriter::write_capsule`]
//! for types the session leaves to the application. See [`Session`] for
//! cancellation, datagram delivery and termination ([draft §6]).
//!
//! [draft-ietf-webtrans-http3-17]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17
//! [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
//! [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
//! [draft §4.6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.6
//! [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
//! [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
//! [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
#![no_std]
#![forbid(unsafe_code)]
#![feature(impl_trait_in_assoc_type)]
#![warn(
    missing_docs,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

extern crate alloc;
mod arrivals;
mod relay;
mod streams;
pub use hatate_connection::quic::StreamDirection;
pub use streams::opening::{OpenError, SharedUnidirectionalStreamError, StreamAccessError};
pub use streams::{
    AwaitCommitError, Commitment, Receive, ResetError, Send, SharedSession, StoppedError,
    StreamError, StreamsEndedError,
};
mod connection;
mod driver;
mod session;
mod sessions;

use hatate_connection::{
    ConnectionChoices, LayerOf, StreamShareOf,
    protocol::PartStart,
    quic::{DatagramLayer, LocalTransportError, ResetStreamAtLayer, WtLayer},
};
use hatate_wire::{
    Role,
    settings::{
        Keyed,
        set::{SettingList, SettingsPart},
    },
};
use hatate_wire_web_transport::WtEnabled;
use nitori_driver::id::Numbered;

#[doc(hidden)]
pub use connection::{SessionNeeds, WebTransportConnection};
use session::SessionState;
pub use session::{
    CapsuleValue, ClientRequirement, CloseSessionError, ClosingSession, ConnectStream,
    ConnectStreamReader, ConnectStreamWriter, DeclareDatagramError, DeclareSessionError,
    FinishCapsule, FinishSessionError, ForbiddenSessionStatusError, Handshake, NextEventError,
    ReadCapsuleValueError, ReadResponse, ReadResponseError, ReceivedClose, RejectedSession,
    RequestDrainError, ResponseError, ResponseHeaders, RunningSession, ServerRequirement, Session,
    SessionDriver, SessionEnd, SessionEvent, SessionReader, SessionWriter, TerminatedSessionError,
    UninterpretedCapsule, WriteCapsuleError, WriteCloseSessionCapsuleError, WriteResponseError,
    WtDatagramReceiver, WtDatagramSender,
};
#[doc(hidden)]
pub use sessions::{WebTransportAuthority, WebTransportSessionsRemains};

/// The connection part of WebTransport over HTTP/3: SETTINGS_WT_ENABLED,
/// and the session of the connection. It brings a driver part, which keeps
/// the session. It adds no request form, and follows extended CONNECT.
///
/// External callers cannot forge [`WebTransportAuthority`] to borrow
/// `driver_declarations::WebTransportSessions` mutably
/// via
/// [`ConnectionHandle::lend_connection_with`](hatate_connection::ConnectionHandle::lend_connection_with):
///
/// ```compile_fail,E0423
/// use std::{cell::RefCell, rc::Rc};
/// use hatate_connection::{
///     ConnectionDriver, ConnectionHandle, Http, LayerChoices, test_support::MemoryLayer,
/// };
/// use hatate_connection_datagram as dg;
/// use hatate_connection_extended_connect as ext;
/// use hatate_connection_web_transport::{
///     Part, WebTransportAuthority, WebTransportSessionsRemains,
///     driver_declarations::WebTransportSessions,
/// };
/// use nitori_driver::need::Mut;
///
/// struct Mine;
/// hatate_connection::composition!(
///     impl for Mine: LayerChoices<MemoryLayer>,
///     [Http, ext::Part, dg::Part, Part]
/// );
/// type Shared = Rc<RefCell<ConnectionDriver<Mine>>>;
///
/// fn forge(handle: &ConnectionHandle<Shared>) {
///     handle.lend_connection_with::<Mut<WebTransportSessions<MemoryLayer, nitori_sync::SyncShare>>, WebTransportSessionsRemains, _>(
///         WebTransportAuthority(()),
///         WebTransportAuthority(()),
///         |_| (),
///     );
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Numbered)]
pub struct Part;

/// What `hatate_connection::composition!` writes for WebTransport: the
/// driver part, and its declarations. The hidden macro of [`Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __web_transport_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [ext { use $crate::driver_declarations::*; } [WebTransportDriverPart<T>]]
        }
    };
}

/// What `hatate_connection::composition!` writes for WebTransport.
#[doc(hidden)]
pub use crate::__web_transport_part_entry as Part;

/// The declarations of the driver part of WebTransport, for what
/// `hatate_connection::composition!` writes. Not for use otherwise; nothing
/// here is stable.
///
/// WebTransport requires extended CONNECT.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_datagram as dg;
/// use hatate_connection_web_transport as wt;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, dg::Part, wt::Part]
/// );
/// ```
///
/// Extended CONNECT must precede WebTransport.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_datagram as dg;
/// use hatate_connection_extended_connect as ext;
/// use hatate_connection_web_transport as wt;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, dg::Part, wt::Part, ext::Part]
/// );
/// ```
///
/// WebTransport requires HTTP Datagrams.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_extended_connect as ext;
/// use hatate_connection_web_transport as wt;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, ext::Part, wt::Part]
/// );
/// ```
///
/// Without WebTransport the driver cannot track sessions.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_datagram as dg;
/// use hatate_connection_extended_connect as ext;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, ext::Part, dg::Part]
/// );
/// use hatate_connection::protocol::TrackRequestStreams;
/// use hatate_connection_web_transport as wt;
/// let _ = <wt::Part as TrackRequestStreams<Host>>::TRACKS;
/// ```
///
/// A loan cannot borrow the sessions exclusively twice.
///
/// ```compile_fail,E0277
/// use hatate_connection::{Http, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_datagram as dg;
/// use hatate_connection_extended_connect as ext;
/// use hatate_connection_web_transport as wt;
/// struct Host;
/// hatate_connection::composition!(
///     impl for Host: LayerChoices<MemoryLayer>, [Http, ext::Part, dg::Part, wt::Part]
/// );
/// use hatate_connection::ConnectionDriver;
/// use wt::driver_declarations::WebTransportSessions;
/// use nitori_driver::{need::Mut, nitori_hetero::List};
/// fn borrow(driver: &mut ConnectionDriver<Host>) {
///     driver.lend::<List![Mut<WebTransportSessions<MemoryLayer, nitori_sync::SyncShare>>, Mut<WebTransportSessions<MemoryLayer, nitori_sync::SyncShare>>], _>(|_| ());
/// }
/// ```
///
/// Plain HTTP/3 has no extended CONNECT setting to query.
///
/// ```compile_fail,E0277
/// use std::{cell::RefCell, rc::Rc};
/// use hatate_connection::{ConnectionDriver, ConnectionHandle, LayerChoices, test_support::MemoryLayer};
/// use hatate_connection_extended_connect::ConnectProtocolExt;
/// type Plain = Rc<RefCell<ConnectionDriver<LayerChoices<MemoryLayer>>>>;
/// fn query(handle: &ConnectionHandle<Plain>) {
///     let _ = ConnectProtocolExt::peer_enable_connect_protocol(handle);
/// }
/// ```
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::driver::DriveStreams;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::driver::RetireRequest;
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver::WebTransportDriverPart;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::driver::WhenReady;
    #[nitori_driver::reexport_declarations(Build, Component, from = crate::driver)]
    pub use crate::sessions::WebTransportSessions;
}

/// WebTransport follows extended CONNECT, on a layer that sends and
/// receives datagrams and tells whether the peer takes RESET_STREAM_AT
/// frames ([draft §3.1]), and leaves the request forms as extended CONNECT
/// made them. HTTP Datagrams are required as well, by the driver part
/// (`hatate_connection_datagram::Part` listed before or after it).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
impl<C: ConnectionChoices>
    hatate_connection::protocol::Part<C, hatate_connection_extended_connect::Part> for Part
where
    LayerOf<C>: WtLayer<StreamShareOf<C>>,
{
    type Output = hatate_connection_extended_connect::Part;
}

impl<Y: DatagramLayer + ResetStreamAtLayer> hatate_connection::protocol::CheckTransport<Y, Config>
    for Part
{
    fn check_transport(layer: &Y, local: &Config) -> Result<(), LocalTransportError<Y::Error>> {
        if local
            .settings
            .wt_enabled
            .is_some_and(|setting| setting.enabled())
        {
            check_local_transport(layer, streams::StreamResets::Reliable)?;
        }
        Ok(())
    }
}

fn check_local_transport<Y: DatagramLayer + ResetStreamAtLayer>(
    layer: &Y,
    resets: streams::StreamResets,
) -> Result<(), LocalTransportError<Y::Error>> {
    let ended = |error| LocalTransportError::LayerEnded { error };
    if !layer.local_advertises_datagrams().map_err(ended)? {
        return Err(LocalTransportError::DatagramsDisabled);
    }
    if resets == streams::StreamResets::Reliable
        && !layer.local_advertises_reset_stream_at().map_err(ended)?
    {
        return Err(LocalTransportError::ResetStreamAtDisabled);
    }
    Ok(())
}

/// The setting this endpoint sends when WebTransport is selected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// SETTINGS_WT_ENABLED, which both endpoints send while WebTransport is
    /// a draft ([draft §7.1]): `None` leaves it out, and a value of 0 says
    /// that this endpoint does not support it. A client requires the value 1
    /// of its server; a server ignores what its client sent.
    ///
    /// [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
    pub wt_enabled: Option<WtEnabled>,
}

/// Parameters for WebTransport. Only the settings travel on the wire.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Config {
    /// The local endpoint's HTTP/3 settings.
    pub settings: Settings,
    /// The connection-wide limit before establishment.
    pub early: EarlyStreams,
}

impl Config {
    /// Advertise SETTINGS_WT_ENABLED = 1 with the default early stream limits.
    pub fn enabled() -> Self {
        Self {
            settings: Settings {
                wt_enabled: Some(WtEnabled::new(true)),
            },
            ..Self::default()
        }
    }
}

/// Limits on peer streams received before local establishment (draft §4.6).
/// Both directions share one allowance, including arrivals that precede
/// the CONNECT request. Establishing a session immediately releases its
/// entries. The default is four streams, refusing new arrivals at the limit.
/// HTTP datagrams have a separate allowance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EarlyStreams {
    /// Count unidirectional and bidirectional streams together.
    /// Zero rejects all streams received before establishment.
    pub limit: usize,
    /// At the limit, allow a declared session to displace the oldest stream
    /// that has no corresponding session yet. Otherwise refuse the new arrival.
    pub prefer_declared: bool,
}

impl Default for EarlyStreams {
    fn default() -> Self {
        Self {
            limit: 4,
            prefer_declared: false,
        }
    }
}

impl hatate_connection::protocol::DivideLocal<Settings, EarlyStreams> for Config {
    fn divide_local(self) -> hatate_connection::protocol::DividedLocal<Settings, EarlyStreams> {
        hatate_connection::protocol::DividedLocal {
            settings: self.settings,
            driver_args: self.early,
        }
    }
}

/// Both roles fill the slot of SETTINGS_WT_ENABLED from
/// [`Settings::wt_enabled`]: a server to say that it supports WebTransport
/// ([draft §3.1]), and a client to name the version of the draft it uses
/// ([draft §7.1]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
/// [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
impl PartStart for Part {
    type Wire = hatate_wire_web_transport::Part;
    type Local = Config;
    type TransportCheck = Self;
    type SettingsLocal = Settings;
    type DriverArgs = EarlyStreams;
    fn local_slots(
        local: Settings,
        _role: Role,
    ) -> <<hatate_wire_web_transport::Part as SettingsPart>::Settings as SettingList>::Slots {
        // Sessions do no flow control yet. An initial limit above zero would
        // promise it to the peer (draft-ietf-webtrans-http3-17 §5.1).
        nitori_driver::nitori_hetero::list![local.wt_enabled.map(Keyed::new), None, None, None]
    }
}

#[test]
fn both_roles_omit_wt_enabled_unless_enabled() {
    use nitori_driver::nitori_hetero::list::list;
    for role in [Role::Client, Role::Server] {
        assert_eq!(
            Part::local_slots(Config::default().settings, role),
            list![None, None, None, None]
        );
        assert_eq!(
            Part::local_slots(Config::enabled().settings, role),
            list![Some(Keyed::new(WtEnabled::new(true))), None, None, None]
        );
    }
}
