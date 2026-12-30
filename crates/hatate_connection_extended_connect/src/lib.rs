//! Extended CONNECT for HTTP/3 connections (RFC 9220).
//!
//! A host selects it by listing [`Part`] after `Http` in the protocol parts
//! of its composition, and gives the part its [`Settings`]:
//!
//! ```
//! use hatate_connection::{
//!     ConnectionConfig, ConnectionDriver, Http, LayerChoices,
//!     test_support::{MemoryLayer, memory_layers},
//! };
//! use hatate_connection_extended_connect::{Part, Settings};
//! use hatate_wire::Role;
//!
//! /// HTTP/3 with extended CONNECT.
//! struct Mine;
//! hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http, Part]);
//!
//! let (_, layer) = memory_layers();
//! let mut locals = ConnectionDriver::<Mine>::default_locals();
//! *locals.part_mut::<Part, _>() = Settings::enabled();
//! let driver = ConnectionDriver::<Mine>::with_settings(
//!     layer,
//!     Role::Server,
//!     ConnectionConfig::default(),
//!     locals,
//! ).unwrap();
//! ```
//!
//! Servers omit the setting by default. Use [`Settings::enabled`] to advertise
//! extended CONNECT. A client never
//! sends the setting, whatever it is given. The server accepts an extended
//! request only after writing its enabling SETTINGS frame.
//!
//! A client can query [`ConnectProtocolExt::peer_enable_connect_protocol`] and
//! `peer_settings_received`. Writing an extended request checks the current
//! permission before changing the QPACK table or writing any bytes.
//! `SettingsPending` means the peer's SETTINGS frame has yet to arrive in full.
//! `ExtendedConnectNotEnabled` means the complete frame omitted the setting or
//! disabled it. The same open stream can be used for a later attempt.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use hatate_wire_extended_connect::EnableConnectProtocol;
use nitori_driver::{id::Numbered, nitori_hetero::sum::Sum0};

/// The connection part that contributes the extended CONNECT request form
/// and SETTINGS_ENABLE_CONNECT_PROTOCOL. It brings no driver part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Numbered)]
pub struct Part;

/// What `hatate_connection::composition!` writes for extended CONNECT: the
/// part brings no driver part. The hidden macro of [`Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __extended_connect_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {} []] }
    };
}

/// What `hatate_connection::composition!` writes for extended CONNECT.
#[doc(hidden)]
pub use crate::__extended_connect_part_entry as Part;

/// The setting a server sends when extended CONNECT is selected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Omit the setting with `None`. An explicit zero disables the extension.
    pub enable_connect_protocol: Option<EnableConnectProtocol>,
}

impl Settings {
    /// Advertise SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 on a server.
    pub fn enabled() -> Self {
        Self {
            enable_connect_protocol: Some(EnableConnectProtocol::new(true)),
        }
    }
}

mod control;
mod request;
pub use control::*;

use hatate_connection::{
    ConnectionComposition, ConnectionHandle, Http, SharedConnection,
    protocol::{
        Fold, PartKeeps, PartStart, Selection,
        stream_ends::PartStreamEnds,
        streams::{Class, Receive, StreamExtension},
    },
    quic::QuicLayer,
};
use hatate_wire::{
    Role,
    settings::{
        Keyed,
        set::{SettingList, Settings as ReceivedSettings, SettingsPart},
    },
};
impl<C: hatate_connection::ConnectionChoices> hatate_connection::protocol::Part<C, Http> for Part {
    type Output = Self;
}

/// Extended CONNECT keeps nothing of the request streams.
impl<T: hatate_connection::ConnectionComposition>
    hatate_connection::protocol::TrackRequestStreams<T> for Part
{
}

/// Extended CONNECT keeps no record outside the connection tree once ended.
impl<T: ConnectionComposition> PartKeeps<T> for Part {}

/// Extended CONNECT puts nothing in the ends of a request stream.
impl<T: ConnectionComposition> PartStreamEnds<T> for Part {}

impl<Y: QuicLayer> StreamExtension<Y> for Part {
    type Item = Sum0;
    const BIDIRECTIONAL: bool = false;
}

impl<Y: QuicLayer, C: Class, L> Receive<Y, C, L> for Part {
    fn receive(stream: Sum0, _: C::Other<Y>) -> Sum0 {
        match stream {}
    }
}

/// A server fills the slot of SETTINGS_ENABLE_CONNECT_PROTOCOL from
/// [`Settings`]; a client leaves it empty, for a client's setting has no
/// effect ([RFC 8441 §3]).
///
/// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
impl PartStart for Part {
    type Wire = hatate_wire_extended_connect::Part;
    type Local = Settings;
    fn local_slots(
        local: Settings,
        role: Role,
    ) -> <<hatate_wire_extended_connect::Part as SettingsPart>::Settings as SettingList>::Slots
    {
        let setting = match role {
            Role::Server => local.enable_connect_protocol,
            Role::Client => None,
        };
        nitori_driver::nitori_hetero::list![setting.map(Keyed::new)]
    }
}

/// Whether the setting is present and 1.
fn enabled<L: SettingList>(settings: &ReceivedSettings<L>) -> bool {
    settings
        .find::<EnableConnectProtocol>()
        .is_some_and(|setting| setting.enabled())
}

/// A server accepts extended CONNECT once it has sent
/// SETTINGS_ENABLE_CONNECT_PROTOCOL 1, and a client sends it when the peer's
/// setting is 1.
impl Selection for Part {
    fn advertises_extended_connect<L: SettingList>(sent: &ReceivedSettings<L>) -> bool {
        enabled(sent)
    }
    fn peer_permits_extended_connect<L: SettingList>(peer: &ReceivedSettings<L>) -> bool {
        enabled(peer)
    }
}

hatate_connection::__composition! {
    @capability
    #[diagnostic::on_unimplemented(
        message = "connection `{Self}` does not select the extended CONNECT request form"
    )]
    trait SelectsExtendedConnect: ConnectionComposition<
        Protocol: Fold<Self::Choices, (), Output = Part>,
    >
}

/// Query the peer's permission without waiting for its control stream.
pub trait ConnectProtocolExt {
    /// The peer's setting, once the entire SETTINGS frame has arrived.
    /// Use [`ConnectionHandle::peer_settings_received`] to distinguish
    /// absence from a frame that has not finished arriving.
    fn peer_enable_connect_protocol(&self) -> Option<EnableConnectProtocol>;
}
impl<S: SharedConnection> ConnectProtocolExt for ConnectionHandle<S>
where
    S::Composition: SelectsExtendedConnect,
{
    fn peer_enable_connect_protocol(&self) -> Option<EnableConnectProtocol> {
        self.with_peer_settings(
            |settings: &ReceivedSettings<
                hatate_connection::protocol::SettingList<S::Composition>,
            >| { settings.find::<EnableConnectProtocol>() },
        )
        .flatten()
    }
}

#[test]
fn only_an_enabled_server_fills_the_connect_slot() {
    use nitori_driver::nitori_hetero::list::list;
    assert_eq!(
        Part::local_slots(Settings::default(), Role::Server),
        list![None]
    );
    assert_eq!(
        Part::local_slots(Settings::enabled(), Role::Client),
        list![None]
    );
    assert_eq!(
        Part::local_slots(Settings::enabled(), Role::Server),
        list![Some(Keyed::new(EnableConnectProtocol::new(true)))]
    );
}
