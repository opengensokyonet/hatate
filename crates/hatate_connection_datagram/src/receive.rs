//! The component of a receiving end that receives datagrams, and its copies.
use core::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use hatate_connection::{
    ConnectionHandle,
    driver_declarations::{ConnectionIdentity, Steps},
    protocol::{
        StreamSide,
        stream_ends::{StreamEndPart, finish_part},
    },
    quic::StreamId,
};
use hatate_wire_datagram::QuarterStreamId;
use nitori_call::{BorrowedReceiver, family_receiver};
use nitori_io::{ReceiveItem, Value};
use nitori_sync::IsExclusive;
use sakuya_var_int::VarIntField;

use crate::{
    NoDatagramSemanticsError,
    connection::{
        DatagramConnection, MetadataOf, let_go, quarter_stream_id, stream_of, with_store,
    },
    control::StopReceivingDatagrams,
    driver::with_store_of,
    share::{CopyShare, Share},
    store::WaiterKey,
};

/// Receives the HTTP datagrams of a request stream ([RFC 9297 §2.1]): the
/// payloads the connection kept for the stream, in the order they came. It is
/// the component of the receiving end of the stream.
///
/// The first poll of a [`ReceiveItem`] is a use of the datagrams, also when
/// its future is dropped after that: the connection no longer answers for a
/// request without datagram semantics ([RFC 9297 §2]), and no other protocol
/// can take the datagrams over. This includes a use before the head of the
/// request is known. `None` is given once the receiving side of the stream is
/// closed or datagrams were stopped, and nothing waits.
///
/// Datagrams are kept within the bounds of [`Config`](crate::Config), for this
/// component and its copies together. Once they are all gone, those that wait
/// are dropped, and those that come are too.
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
/// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
///
/// Only the component's destructor can surrender its share.
///
/// ```compile_fail,E0061
/// use hatate_connection::protocol::stream_ends::StreamEndPart;
/// use hatate_connection_datagram::{DatagramConnection, DatagramReceive};
/// fn settle<S: DatagramConnection>(part: &mut DatagramReceive<S>) {
///     StreamEndPart::<S>::needs_driver(part);
/// }
/// ```
///
/// ```compile_fail,E0451
/// use hatate_connection::protocol::stream_ends::{StreamEndPart, finish_part};
/// use hatate_connection_datagram::{DatagramConnection, DatagramReceive};
/// type Key<S> = <DatagramReceive<S> as StreamEndPart<S>>::DropKey;
/// fn release<S: DatagramConnection>(part: &mut DatagramReceive<S>) {
///     finish_part::<S, _>(part, Key::<S> { 0: () });
/// }
/// ```
///
/// The default key cannot release a borrowed component either.
///
/// ```compile_fail,E0308
/// use hatate_connection::protocol::stream_ends::finish_part;
/// use hatate_connection_datagram::{DatagramConnection, DatagramReceive};
/// fn release<S: DatagramConnection>(part: &mut DatagramReceive<S>) {
///     finish_part::<S, _>(part, ());
/// }
/// ```
#[must_use = "dropping this handle releases its datagram endpoint"]
pub struct DatagramReceive<S: DatagramConnection> {
    pub(crate) connection: ConnectionHandle<S>,
    identity: ConnectionIdentity,
    quarter_stream_id: VarIntField<QuarterStreamId>,
    share: Share,
    /// What it registered when it last had to wait. A view keeps nothing, for
    /// an end makes one for each poll.
    waiter: Option<WaiterKey>,
}

/// A copy of [`DatagramReceive`], to receive in another task. Each datagram
/// goes to one of the holders.
///
/// A copy receives and stops, and leaves it to the component to decide who
/// answers for the request.
#[must_use = "dropping this handle releases its datagram endpoint"]
pub struct DatagramReceiver<S: DatagramConnection> {
    pub(crate) connection: ConnectionHandle<S>,
    quarter_stream_id: VarIntField<QuarterStreamId>,
    share: CopyShare,
    pub(crate) waiter: Option<WaiterKey>,
}

impl<S: DatagramConnection> DatagramReceive<S> {
    /// The component of the request stream `stream` of the `connection`,
    /// which is that of `identity`.
    pub(crate) fn new(
        connection: ConnectionHandle<S>,
        identity: ConnectionIdentity,
        stream: StreamId,
    ) -> Self {
        Self {
            connection,
            identity,
            quarter_stream_id: quarter_stream_id(stream),
            share: Share::Sole,
            waiter: None,
        }
    }

    pub(crate) const fn stream(&self) -> StreamId {
        stream_of(self.quarter_stream_id)
    }

    /// Shares the ability to receive on this request.
    pub fn share_receiver(&mut self) -> DatagramReceiver<S> {
        DatagramReceiver {
            connection: self.connection.clone(),
            quarter_stream_id: self.quarter_stream_id,
            share: self.share.copy(),
            waiter: None,
        }
    }
}

impl<S: DatagramConnection> DatagramReceiver<S> {
    pub(crate) const fn stream(&self) -> StreamId {
        stream_of(self.quarter_stream_id)
    }
}

/// The clone waits on its own.
impl<S: DatagramConnection> Clone for DatagramReceiver<S> {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            quarter_stream_id: self.quarter_stream_id,
            share: self.share.clone(),
            waiter: None,
        }
    }
}

/// Withdraws what it registered, and drops the datagrams that wait if nobody
/// else can take them.
impl<S: DatagramConnection> Drop for DatagramReceiver<S> {
    fn drop(&mut self) {
        let last = self.share.release();
        let waiter = self.waiter.take();
        if last || waiter.is_some() {
            let stream = self.stream();
            with_store(&self.connection, |store, effects| {
                let_go(store, effects, stream, StreamSide::Receive, last, waiter);
            });
        }
    }
}

/// Only this module can initiate standalone cleanup.
pub struct DatagramDrop(());

impl<S: DatagramConnection> Drop for DatagramReceive<S> {
    fn drop(&mut self) {
        finish_part(self, DatagramDrop(()));
    }
}

impl<S: DatagramConnection> StreamEndPart<S> for DatagramReceive<S> {
    type Part = crate::Part;
    type DropKey = DatagramDrop;
    type LocalDrop = ();

    fn connection(&self) -> &ConnectionHandle<S> {
        &self.connection
    }
    fn stream_id(&self) -> StreamId {
        self.stream()
    }
    fn connection_identity(&self) -> Option<ConnectionIdentity> {
        Some(self.identity)
    }
    fn is_exclusive(&self) -> bool {
        self.share.is_exclusive()
    }
    fn needs_driver(
        &mut self,
        _: hatate_connection::protocol::stream_ends::Dropping<Self>,
    ) -> bool {
        self.share.settle();
        matches!(self.share, Share::Sole) || self.waiter.is_some()
    }
    fn prepare_in_driver(
        &mut self,
        _: hatate_connection::protocol::stream_ends::Dropping<Self>,
        driver: Option<&mut hatate_connection::ConnectionOp<'_, S::Composition>>,
        (): &mut (),
    ) {
        let last = self.share.release();
        let waiter = self.waiter.take();
        if let Some(driver) = driver
            && (last || waiter.is_some())
        {
            let stream = self.stream();
            with_store_of::<S>(driver, |store, effects| {
                let_go(store, effects, stream, StreamSide::Receive, last, waiter);
            });
        }
    }
    fn finish_outside_driver((): (), _: &mut Steps) {}
}

macro_rules! receives {
    ($receiver:ident) => {
        /// Nothing of it is pinned structurally.
        impl<S: DatagramConnection> Unpin for $receiver<S> {}

        family_receiver!(impl [S: DatagramConnection] for $receiver<S>);

        impl<S: DatagramConnection> ReceiveItem for $receiver<S> {
            type Item = Bytes;
            type Metadata = MetadataOf<S>;
            type Error = NoDatagramSemanticsError;

            fn poll_receive_item<'v>(
                host: Pin<&mut BorrowedReceiver<'v, Self>>,
                cx: &mut Context<'_>,
            ) -> Poll<Result<Option<Value<Bytes, MetadataOf<S>>>, NoDatagramSemanticsError>>
            where
                Self: 'v,
            {
                let this = host.get_pin_mut().get_mut();
                let stream = this.stream();
                let waiter = &mut this.waiter;
                with_store(&this.connection, |store, effects| {
                    store.poll_receive(stream, waiter, cx.waker(), true, effects)
                })
            }
        }

        impl<S: DatagramConnection> IsExclusive for $receiver<S> {
            fn is_exclusive(&self) -> bool {
                self.share.is_exclusive()
            }
        }

        impl<S: DatagramConnection> StopReceivingDatagrams for $receiver<S> {
            type Error = NoDatagramSemanticsError;

            fn stop_receiving(&self) -> Result<(), NoDatagramSemanticsError> {
                with_store(&self.connection, |store, effects| {
                    store.stop_receiving(self.stream(), false, effects)
                })
            }
            fn drain(&self) -> Result<(), NoDatagramSemanticsError> {
                with_store(&self.connection, |store, effects| {
                    store.stop_receiving(self.stream(), true, effects)
                })
            }
        }
    };
}
receives!(DatagramReceive);
receives!(DatagramReceiver);

impl<S: DatagramConnection> DatagramReceive<S> {
    /// Number lost from the shared buffer before the application accepted
    /// this request, including losses before the stream arrived.
    pub fn lost_before_accept(&self) -> u64 {
        with_store(&self.connection, |store, _| {
            store.lost_before_accept(self.stream())
        })
    }
}
