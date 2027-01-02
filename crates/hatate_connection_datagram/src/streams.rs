//! The datagrams of the request streams of a connection: those the driver
//! keeps ([`StreamDatagrams`]), and those it leaves when it ends
//! ([`StreamDatagramsRemains`]).
use alloc::{collections::BTreeMap, vec::Vec};

use bytes::Bytes;
use hatate_connection::{
    driver_declarations::Wakes,
    protocol::{RequestAbortHandle, StreamSide},
    quic::{DatagramLayer, StreamId},
};
use nitori_driver::{driver::ExternalAuthority, id::Numbered};
use nitori_io::Value;

use crate::{
    DatagramDriverArgs,
    store::{DatagramStore, Effects, RequestHead, StoreBounds},
};

mod remains;

pub use remains::StreamDatagramsRemains;

/// Whether the server can still hand a request stream to the application.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    Unseen,
    Pending,
    Retired,
}

/// Authority proof granting external mutable access to [`StreamDatagrams`] and
/// [`StreamDatagramsRemains`].
#[derive(Clone, Copy)]
pub struct DatagramAuthority(());

impl DatagramAuthority {
    pub(crate) const fn grant() -> Self {
        Self(())
    }
}

#[derive(Numbered)]
pub struct StreamDatagramsTag;

/// The HTTP datagrams of the request streams of a connection on the layer
/// `Y`, on the connection node: what waits for the application, and who
/// answers for a request that has no use for datagrams.
///
/// When this endpoint did not send SETTINGS_H3_DATAGRAM with the value 1,
/// every datagram is dropped after validating its Quarter Stream ID.
pub struct StreamDatagrams<Y: DatagramLayer> {
    store: DatagramStore<Y::DatagramMetadata>,
    /// The highest request stream ID given to the application, if any.
    delivered: Option<StreamId>,
    /// How many datagrams were dropped of each stream that may still reach
    /// the application, even before its first stream bytes arrive.
    /// Only servers keep counts. The advertised stream count bounds the
    /// ordinals, and delivery or refusal removes the entry permanently.
    lost_before_accept: BTreeMap<StreamId, u64>,
    /// Payloads retired by GOAWAY or protocol close, released outside the loan.
    retired: Vec<Value<Bytes, Y::DatagramMetadata>>,
    sent_h3_datagram: bool,
    /// A sender submits a datagram through this layer while it still holds
    /// the connection operation that checked its sending side.
    layer: Y,
    effects: Effects,
}

impl<Y: DatagramLayer> Numbered for StreamDatagrams<Y> {
    type Number = <StreamDatagramsTag as Numbered>::Number;
}

impl<Y: DatagramLayer> ExternalAuthority for StreamDatagrams<Y> {
    type Authority = DatagramAuthority;
}

impl<Y: DatagramLayer> Drop for StreamDatagrams<Y> {
    fn drop(&mut self) {
        self.store.wake_all_receivers(&mut self.effects);
    }
}

impl<Y: DatagramLayer> StreamDatagrams<Y> {
    /// Nothing kept yet.
    pub(crate) fn new(args: DatagramDriverArgs, layer: Y, wakes: Wakes) -> Self {
        let DatagramDriverArgs {
            stream_queue,
            unclaimed,
            sent_h3_datagram,
        } = args;
        Self {
            store: DatagramStore::new(StoreBounds {
                stream_queue,
                unclaimed,
            }),
            delivered: None,
            lost_before_accept: BTreeMap::new(),
            retired: Vec::new(),
            sent_h3_datagram,
            layer,
            effects: Effects {
                aborts: Vec::new(),
                wakes,
            },
        }
    }

    pub(crate) const fn layer(&self) -> &Y {
        &self.layer
    }

    /// Whether this endpoint sends SETTINGS_H3_DATAGRAM with the value 1.
    pub(crate) const fn sent_h3_datagram(&self) -> bool {
        self.sent_h3_datagram
    }

    pub(crate) const fn store(&self) -> &DatagramStore<Y::DatagramMetadata> {
        &self.store
    }

    pub(crate) fn with_store<R>(
        &mut self,
        op: impl FnOnce(&mut DatagramStore<Y::DatagramMetadata>, &mut Effects) -> R,
    ) -> R {
        op(&mut self.store, &mut self.effects)
    }

    /// A datagram whose Quarter Stream ID was checked and removed.
    pub(crate) fn received(
        &mut self,
        stream: StreamId,
        datagram: Value<Bytes, Y::DatagramMetadata>,
        admit: impl Fn(StreamId) -> Admission,
        reading_ended: impl FnOnce(StreamId) -> bool,
    ) {
        if !self.sent_h3_datagram {
            return;
        }
        let eligible = |id| match admit(id) {
            Admission::Pending => true,
            Admission::Unseen => self.delivered.is_none_or(|last| id > last),
            Admission::Retired => false,
        };
        self.store.receive(
            stream,
            datagram,
            || reading_ended(stream),
            || eligible(stream),
            |dropped| {
                if eligible(dropped) {
                    let lost = self.lost_before_accept.entry(dropped).or_default();
                    *lost = lost.saturating_add(1);
                }
            },
            &mut self.effects,
        );
    }

    /// The application was given the request stream `stream`.
    pub(crate) fn delivered(&mut self, stream: StreamId, abort: RequestAbortHandle) {
        self.delivered = self.delivered.max(Some(stream));
        let lost = self.lost_before_accept.remove(&stream).unwrap_or_default();
        self.store.deliver(stream, lost, abort);
    }

    /// The application will not be given `stream`, which carries no request.
    pub(crate) fn refused(&mut self, stream: StreamId) {
        self.lost_before_accept.remove(&stream);
        self.store.refuse(stream);
    }

    pub(crate) fn refused_from(&mut self, first: StreamId) {
        drop(self.lost_before_accept.split_off(&first));
        self.store.refuse_from(first, &mut self.retired);
        if !self.retired.is_empty() {
            self.effects.wakes.note_later();
        }
    }

    pub(crate) fn close_for_protocol(&mut self, stream: StreamId, drain: bool) {
        if self.store.close(stream, false, &mut self.effects).is_ok() && drain {
            self.store.retire_queue(stream, &mut self.retired);
            if !self.retired.is_empty() {
                self.effects.wakes.note_later();
            }
        }
    }

    pub(crate) fn release_retired(&mut self, later: &mut Vec<Value<Bytes, Y::DatagramMetadata>>) {
        later.extend(core::mem::take(&mut self.retired));
    }

    pub(crate) fn request_head_settled(&mut self, stream: StreamId, head: RequestHead) {
        self.store.head_settled(stream, head, &mut self.effects);
    }

    pub(crate) fn side_closed(&mut self, stream: StreamId, side: StreamSide) {
        self.store.side_closed(stream, side, &mut self.effects);
    }

    /// The directions of requests to abort, noted since this was asked last.
    pub(crate) fn take_aborts(&mut self) -> Vec<(StreamId, StreamSide)> {
        core::mem::take(&mut self.effects.aborts)
    }

    /// Moves the wakers this is done with into `wakes`.
    #[doc(hidden)]
    pub fn give_wakes(&mut self, wakes: &mut Wakes) {
        wakes.collect(&mut self.effects.wakes);
    }

    /// How many streams have a count of the datagrams they lost.
    #[cfg(test)]
    pub(crate) fn counted(&self) -> usize {
        self.lost_before_accept.len()
    }

    #[cfg(test)]
    pub(crate) fn queued(&self, stream: StreamId) -> Option<(usize, usize)> {
        self.store.queued(stream)
    }

    #[cfg(test)]
    pub(crate) fn unclaimed(&self) -> (Vec<StreamId>, usize) {
        self.store.unclaimed()
    }
}

#[cfg(test)]
mod tests;
