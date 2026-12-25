//! HTTP Datagrams as components of the two ends of a request stream: the
//! receiving end has a [`DatagramReceive`](receive::DatagramReceive) and the
//! sending end a [`DatagramSend`](send::DatagramSend), which give out copies
//! for other tasks.
//!
//! - `driver`: the driver part, and what it is told of the request streams.
//! - `streams`: the datagrams of the connection, in its tree and after it.
//! - `connection`: how a component reaches them.
//! - `share`: whether a component has copies.
//! - `control`: who answers for the datagrams of a request.
//! - `ends`: the components in the ends of a stream.
//! - `protocol`: for a protocol that takes over the datagrams of a request.
use hatate_connection::{
    ConnectionChoices, LayerOf,
    protocol::{
        PartStart,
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
use nitori_driver::{id::Numbered, nitori_hetero::sum::Sum0};

use crate::{Config, DatagramDriverArgs};

mod connection;
mod control;
mod driver;
mod ends;
mod protocol;
mod receive;
mod send;
mod share;
mod streams;
#[cfg(test)]
mod tests;

/// The connection part of HTTP Datagrams that puts components in the ends of
/// the request streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Numbered)]
pub struct Part;

/// What `composition!` writes for this part. The hidden macro of [`Part`].
#[cfg(test)]
macro_rules! part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [ext { use crate::request::driver_declarations::*; } [DatagramDriverPart<T>]]
        }
    };
}
#[cfg(test)]
pub(crate) use part_entry as Part;

/// HTTP Datagrams follow any part, and leave the request forms as they
/// were.
impl<C: ConnectionChoices, Previous> hatate_connection::protocol::Part<C, Previous> for Part
where
    LayerOf<C>: DatagramLayer,
{
    type Output = Previous;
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

/// The declarations of the driver part, for what `composition!` writes.
#[cfg(test)]
pub(crate) mod driver_declarations {
    #[nitori_driver::reexport_declarations(part)]
    pub(crate) use crate::request::driver::DatagramDriverPart;
    #[nitori_driver::reexport_declarations(CallKind)]
    pub(crate) use crate::request::driver::ReceiveDatagrams;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub(crate) use crate::request::driver::RemovePending;
    #[nitori_driver::reexport_declarations(Build, Component, from = crate::request::driver)]
    pub(crate) use crate::request::streams::StreamDatagrams;
}
