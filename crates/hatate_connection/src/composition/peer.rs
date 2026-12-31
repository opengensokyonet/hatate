use hatate_wire::frame::GoawayId;

use super::ConnectionOp;
use crate::{
    ConnectionComposition,
    protocol::{Selected, Selection, SettingList},
    state::PeerView,
};

impl<T: ConnectionComposition> ConnectionOp<'_, T> {
    /// Reads the peer summary, whether from the live `PeerSide` component or
    /// from the `PeerSummary` retained outside the tree after ending.
    pub(crate) fn read_peer<R>(&mut self, read: impl FnOnce(PeerView<'_, T>) -> R) -> R {
        let mut read = Some(read);
        if let Some(res) = self.try_enter(|core| read.take().map(|f| f(core.peer.view()))) {
            return res.expect("read runs once");
        }
        let read = read.take().expect("read runs once");
        let Some(outside) = &self.tree else {
            unreachable!("try_enter failed only by ending the tree");
        };
        read(outside.peer.view())
    }

    pub(crate) fn connect_advertised(&mut self) -> bool {
        // The table is read first: a client, and a server that does not
        // advertise, do not enter the driver.
        Selected::<T>::advertises_extended_connect(&self.local_settings)
            && self
                .try_enter(|core| core.local.settings_sent())
                .unwrap_or(false)
    }

    pub(crate) fn with_settings_received<R>(
        &mut self,
        read: impl FnOnce(Option<&hatate_wire::settings::set::Settings<SettingList<T>>>) -> R,
    ) -> R {
        self.read_peer(|peer| read(peer.settings))
    }

    pub(crate) fn peer_goaway(&mut self) -> Option<GoawayId> {
        self.read_peer(|peer| peer.goaway)
    }

    /// The highest Push ID the peer allowed with MAX_PUSH_ID ([RFC 9114
    /// §7.2.7]), or `None` if it sent none.
    ///
    /// [RFC 9114 §7.2.7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7
    pub(crate) fn peer_max_push_id(&mut self) -> Option<hatate_wire::frame::PushId> {
        self.read_peer(|peer| peer.max_push_id)
    }

    /// Whether the peer's SETTINGS frame arrived.
    pub(crate) fn peer_settings_received(&mut self) -> bool {
        self.read_peer(|peer| peer.settings.is_some())
    }

    // The next three settings are found by their identifiers, because the
    // list of the settings depends on the host's parts. The composition
    // always starts with `Http` (`composition!` and the blanket
    // implementation both ensure it), so the list holds `hatate_wire::Part`,
    // which claims these types: a setting is `None` only when the peer did
    // not send it.

    /// The peer's SETTINGS_MAX_FIELD_SECTION_SIZE, if its SETTINGS frame
    /// arrived and had one.
    pub(crate) fn peer_max_field_section_size(
        &mut self,
    ) -> Option<hatate_wire::settings::MaxFieldSectionSize> {
        self.read_peer(|peer| {
            peer.settings?
                .find::<hatate_wire::settings::MaxFieldSectionSize>()
        })
    }

    /// The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY, if its SETTINGS frame
    /// arrived and had one.
    pub(crate) fn peer_qpack_max_table_capacity(
        &mut self,
    ) -> Option<hatate_wire_qpack::QpackMaxTableCapacity> {
        self.read_peer(|peer| {
            peer.settings?
                .find::<hatate_wire_qpack::QpackMaxTableCapacity>()
        })
    }

    /// The peer's SETTINGS_QPACK_BLOCKED_STREAMS, if its SETTINGS frame
    /// arrived and had one.
    pub(crate) fn peer_qpack_blocked_streams(
        &mut self,
    ) -> Option<hatate_wire_qpack::QpackBlockedStreams> {
        self.read_peer(|peer| {
            peer.settings?
                .find::<hatate_wire_qpack::QpackBlockedStreams>()
        })
    }
}
