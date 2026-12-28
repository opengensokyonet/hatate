//! What the tests of the connection see of the store.
use alloc::vec::Vec;

use hatate_connection::{protocol::StreamSide, quic::StreamId};

use super::{
    DatagramStore,
    state::{Automatic, Place, State},
};

impl<M> DatagramStore<M> {
    /// How many datagrams wait in the queue of `stream`, and how many payload bytes,
    /// or `None` for a stream that is not kept.
    pub(crate) fn queued(&self, stream: StreamId) -> Option<(usize, usize)> {
        let state = &self.streams.get(&stream)?.state;
        Some(match state {
            State::Automatic(Automatic {
                place: Place::Stream(queue),
                ..
            })
            | State::SelfManaged {
                place: Place::Stream(queue),
            }
            | State::Open { queue, .. } => (
                queue.iter().count(),
                queue.iter().map(|item| item.value.len()).sum(),
            ),
            State::Automatic(_) | State::SelfManaged { .. } | State::Forbidden { .. } => (0, 0),
        })
    }

    /// The payloads in the queue of `stream`, whose datagrams were used.
    pub(crate) fn payloads(&self, stream: StreamId) -> Vec<Vec<u8>> {
        match &self.streams[&stream].state {
            State::Open { queue, .. } => queue.iter().map(|item| item.value.to_vec()).collect(),
            _ => panic!("the datagrams were not used"),
        }
    }

    /// The streams of the datagrams that wait unclaimed, and their payload bytes.
    pub(crate) fn unclaimed(&self) -> (Vec<StreamId>, usize) {
        let streams = self.unclaimed.iter().map(|entry| entry.stream).collect();
        (
            streams,
            self.unclaimed
                .iter()
                .map(|entry| entry.item.value.len())
                .sum(),
        )
    }

    /// Whether an abort was left for `side` of `stream`, which this takes.
    pub(crate) fn take_abort(&self, stream: StreamId, side: StreamSide) -> bool {
        match &self.streams[&stream].state {
            State::Automatic(Automatic { abort, .. }) | State::Forbidden { abort } => {
                abort.test_take(side).is_some()
            }
            State::SelfManaged { .. } | State::Open { .. } => false,
        }
    }
}
