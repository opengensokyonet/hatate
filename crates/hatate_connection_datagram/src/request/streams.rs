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
use hatate_wire_datagram::{ReadDatagramError, read_datagram};
use iku_semantics::{protocol::Protocol, status::StatusCode};
use nitori_driver::{driver::ExternalAuthority, id::Numbered};
use nitori_io::Value;

use crate::{
    DatagramDriverArgs,
    store::{DatagramStore, Effects, RequestHead, StoreBounds},
    streams::{Admission, DatagramAuthority},
};

mod remains;

pub use remains::StreamDatagramsRemains;

#[derive(Numbered)]
pub struct StreamDatagramsTag;

/// The HTTP datagrams of the request streams of a connection on the layer
/// `Y`, on the connection node: what waits for the application, and who
/// answers for a request that has no use for datagrams.
///
/// When this endpoint did not send SETTINGS_H3_DATAGRAM with the value 1,
/// every datagram is dropped once read.
pub struct StreamDatagrams<Y: DatagramLayer> {
    store: DatagramStore<Y::DatagramMetadata>,
    /// The last request stream the application was given, if any.
    delivered: Option<StreamId>,
    /// How many datagrams were dropped of each stream that is open and may
    /// still reach the application. An entry goes when the stream is delivered
    /// or found to carry something else, so there are no more of them than of
    /// streams that the peer may have open.
    lost_before_accept: BTreeMap<StreamId, u64>,
    sent_h3_datagram: bool,
    datagram_protocols: Vec<Protocol>,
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
    pub(super) fn new(args: DatagramDriverArgs, layer: Y, wakes: Wakes) -> Self {
        let DatagramDriverArgs {
            stream_queue,
            unclaimed,
            sent_h3_datagram,
            datagram_protocols,
        } = args;
        Self {
            store: DatagramStore::new(StoreBounds {
                stream_queue,
                unclaimed,
            }),
            delivered: None,
            lost_before_accept: BTreeMap::new(),
            sent_h3_datagram,
            datagram_protocols,
            layer,
            effects: Effects {
                aborts: Vec::new(),
                wakes,
            },
        }
    }

    pub(super) const fn layer(&self) -> &Y {
        &self.layer
    }

    /// Whether this endpoint sends SETTINGS_H3_DATAGRAM with the value 1.
    pub(super) const fn sent_h3_datagram(&self) -> bool {
        self.sent_h3_datagram
    }

    /// Whether the application listed `protocol` as one that uses datagrams.
    pub(super) fn lists(&self, protocol: &Protocol) -> bool {
        self.datagram_protocols.contains(protocol)
    }

    pub(super) const fn store(&self) -> &DatagramStore<Y::DatagramMetadata> {
        &self.store
    }

    pub(super) fn with_store<R>(
        &mut self,
        op: impl FnOnce(&mut DatagramStore<Y::DatagramMetadata>, &mut Effects) -> R,
    ) -> R {
        op(&mut self.store, &mut self.effects)
    }

    /// A datagram the peer sent, whole: kept for its stream, or dropped.
    /// `admit` tells what is known of a stream that the application was not
    /// given, and `reading_ended` whether one that it was given was read to
    /// its end.
    ///
    /// # Errors
    ///
    /// [`ReadDatagramError`]: the datagram is too short for its Quarter
    /// Stream ID, or the Quarter Stream ID exceeds 2^60 − 1, which is a
    /// connection error of type H3_DATAGRAM_ERROR ([RFC 9297 §2.1]).
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    pub(super) fn received(
        &mut self,
        datagram: Value<Bytes, Y::DatagramMetadata>,
        admit: impl Fn(StreamId) -> Admission,
        reading_ended: impl FnOnce(StreamId) -> bool,
    ) -> Result<(), ReadDatagramError> {
        let Value { value, metadata } = datagram;
        let datagram = read_datagram(value)?;
        if !self.sent_h3_datagram {
            // The peer may not send any ([RFC 9297 §2.1.1]).
            //
            // [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
            return Ok(());
        }
        let stream = StreamId::new(datagram.quarter_stream_id().get().stream_id());
        let delivered = self.delivered;
        self.store.receive(
            stream,
            Value {
                value: datagram.into_payload(),
                metadata,
            },
            || reading_ended(stream),
            || match admit(stream) {
                Admission::Pending => true,
                // A lower one was given to the application, and is not kept
                // any more.
                Admission::Unseen => delivered.is_none_or(|id| stream > id),
                Admission::Retired => false,
            },
            |dropped| {
                if admit(dropped) == Admission::Pending {
                    let lost = self.lost_before_accept.entry(dropped).or_default();
                    *lost = lost.saturating_add(1);
                }
            },
            &mut self.effects,
        );
        Ok(())
    }

    /// The application was given the request stream `stream`.
    pub(super) fn delivered(&mut self, stream: StreamId, abort: RequestAbortHandle) {
        self.delivered = self.delivered.max(Some(stream));
        let lost = self.lost_before_accept.remove(&stream).unwrap_or_default();
        self.store.deliver(stream, lost, abort);
    }

    /// The application will not be given `stream`, which carries no request.
    pub(super) fn refused(&mut self, stream: StreamId) {
        self.lost_before_accept.remove(&stream);
        self.store.refuse(stream);
    }

    pub(super) fn request_head_settled(&mut self, stream: StreamId, head: RequestHead) {
        self.store.head_settled(stream, head, &mut self.effects);
    }

    pub(super) fn request_head_given_up(&mut self, stream: StreamId) {
        self.store.head_given_up(stream);
    }

    pub(super) fn final_response(&mut self, stream: StreamId, status: StatusCode) {
        self.store.final_response(stream, status, &mut self.effects);
    }

    pub(super) fn side_closed(&mut self, stream: StreamId, side: StreamSide) {
        self.store.side_closed(stream, side, &mut self.effects);
    }

    /// The directions of requests to abort, noted since this was asked last.
    pub(super) fn take_aborts(&mut self) -> Vec<(StreamId, StreamSide)> {
        core::mem::take(&mut self.effects.aborts)
    }

    /// Moves the wakers this is done with into `wakes`.
    pub(super) fn give_wakes(&mut self, wakes: &mut Wakes) {
        wakes.collect(&mut self.effects.wakes);
    }

    /// How many streams have a count of the datagrams they lost.
    #[cfg(test)]
    pub(super) fn counted(&self) -> usize {
        self.lost_before_accept.len()
    }
}
