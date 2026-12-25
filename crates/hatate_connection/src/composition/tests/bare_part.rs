//! A protocol part for tests, which brings no setting, stream or driver part.

/// The hidden macro of such a part: the module of the part imports it with the
/// name of the part.
macro_rules! bare_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {} []] }
    };
}
pub(crate) use bare_part_entry;

/// Implements what a composition takes of the protocol part `$part` besides
/// what the part does with requests. The part claims the values of HTTP
/// Datagrams, so a composition can have only one. It leaves the ends of the
/// requests to the QUIC layer unless it is given `ends`, and keeps nothing once
/// the connection ended unless it is given `keeps`.
macro_rules! bare_part {
    ($part:ident) => {
        $crate::composition::tests::bare_part::bare_part!(
            $part,
            ends = $crate::protocol::request_ends::ExclusiveRequestEnds
        );
    };
    ($part:ident, ends = $ends:ty) => {
        $crate::composition::tests::bare_part::bare_part!($part, ends = $ends, keeps = ());
    };
    ($part:ident, ends = $ends:ty, keeps = $kept:ty) => {
        impl<C: $crate::ConnectionChoices, P> $crate::protocol::Part<C, P> for $part {
            type Output = P;
        }

        impl<T: $crate::ConnectionComposition> $crate::protocol::PartKeeps<T> for $part {
            type Kept = $kept;
        }

        impl<Y: $crate::quic::QuicLayer> $crate::protocol::streams::StreamExtension<Y> for $part {
            type Item = nitori_driver::nitori_hetero::sum::Sum0;
            const BIDIRECTIONAL: bool = false;
        }

        impl<Y, C, L> $crate::protocol::streams::Receive<Y, C, L> for $part
        where
            Y: $crate::quic::QuicLayer,
            C: $crate::protocol::streams::Class,
        {
            fn receive(
                stream: nitori_driver::nitori_hetero::sum::Sum0,
                _: C::Other<Y>,
            ) -> nitori_driver::nitori_hetero::sum::Sum0 {
                match stream {}
            }
        }

        impl $crate::protocol::PartStart for $part {
            type Wire = hatate_wire_datagram::Part;
            type Local = ();
            type RequestEnds = $ends;

            fn local_slots(
                (): (),
                _: hatate_wire::Role,
            ) -> $crate::composition::tests::bare_part::Slots {
                $crate::composition::tests::bare_part::no_settings()
            }
        }
    };
}
pub(crate) use bare_part;

use hatate_wire::settings::set::{SettingList, SettingsPart};

type Settings = <hatate_wire_datagram::Part as SettingsPart>::Settings;
pub(crate) type Slots = <Settings as SettingList>::Slots;

pub(crate) fn no_settings() -> Slots {
    Settings::empty()
}
