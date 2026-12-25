//! What the application can still ask for once the connection ended.
use alloc::vec::Vec;

use hatate_connection::{RemainsOfPart, driver_declarations::Wakes, quic::DatagramLayer};
use nitori_driver::driver::ExternalAuthority;

use super::StreamDatagrams;
use crate::{
    store::{DatagramStore, Effects},
    streams::DatagramAuthority,
};

/// What [`StreamDatagrams`] leaves outside the tree of a connection that
/// ended: the datagrams that wait for a receiver, and what was settled of the
/// requests that the application still holds something of.
pub struct StreamDatagramsRemains<Y: DatagramLayer>(DatagramStore<Y::DatagramMetadata>);

impl<Y: DatagramLayer> Default for StreamDatagramsRemains<Y> {
    fn default() -> Self {
        Self(DatagramStore::default())
    }
}

impl<Y: DatagramLayer + 'static> ExternalAuthority for StreamDatagramsRemains<Y> {
    type Authority = DatagramAuthority;
}

impl<Y: DatagramLayer + 'static> RemainsOfPart for StreamDatagramsRemains<Y> {
    type Part = crate::request::Part;
}

impl<Y: DatagramLayer> StreamDatagramsRemains<Y> {
    pub(in crate::request) fn with_store<R>(
        &mut self,
        op: impl FnOnce(&mut DatagramStore<Y::DatagramMetadata>, &mut Effects) -> R,
    ) -> R {
        // The store of a connection that ended aborts nothing and keeps no
        // waker, so there is nothing to carry out.
        let mut effects = Effects {
            aborts: Vec::new(),
            wakes: Wakes::default(),
        };
        op(&mut self.0, &mut effects)
    }

    /// Whether nothing is left.
    #[cfg(test)]
    pub(in crate::request) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<Y: DatagramLayer> StreamDatagrams<Y> {
    /// Takes out what is left, just before the tree of the connection is taken
    /// away, and wakes every receiver.
    pub(in crate::request) fn take_remains(&mut self) -> StreamDatagramsRemains<Y> {
        StreamDatagramsRemains(self.store.end(&mut self.effects))
    }
}
