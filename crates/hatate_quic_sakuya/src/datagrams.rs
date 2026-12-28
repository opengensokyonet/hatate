//! The datagrams of the layer.
use core::{
    future::Future,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use hatate_connection::quic::{DatagramFrameLimits, DatagramLayer, QuicLayer, SendDatagramError};
use nitori_call::Receiver;
use nitori_io::{
    ReceiveItem, Value,
    calls::{SendError, SendHostExt as _},
};
use sakuya_connection_datagram::application::{self as sakuya, DatagramWriter, Datagrams};
use sakuya_stream_v1::connection::LayerEndedError;

use crate::layer::LayerAdapter;

/// What a layer sends and receives datagrams through: a writer with the
/// default send options, and a reader. `L` is the handle of the layer.
pub struct DatagramHandles<L: Datagrams> {
    writer: DatagramWriter<L::SendCapability>,
    reader: L::Reader,
}

impl<L> Clone for DatagramHandles<L>
where
    L: Datagrams,
    DatagramWriter<L::SendCapability>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            writer: self.writer.clone(),
            reader: self.reader.clone(),
        }
    }
}

impl<L: Datagrams> core::fmt::Debug for DatagramHandles<L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DatagramHandles").finish_non_exhaustive()
    }
}

impl<L: Datagrams> LayerAdapter<L, DatagramHandles<L>> {
    /// The layer of `layer`, with its datagrams: for a composition that
    /// announces a `max_datagram_frame_size` other than 0 itself.
    pub fn with_datagrams(layer: L) -> Self {
        let datagrams = DatagramHandles {
            writer: layer.datagram_writer(),
            reader: layer.datagram_reader(),
        };
        Self { layer, datagrams }
    }
}

impl<L, C> DatagramLayer for LayerAdapter<L, DatagramHandles<L>>
where
    Self: QuicLayer<Error = LayerEndedError<C>>,
    L: Datagrams<CloseCause = C> + sakuya_connection::prelude::PeerStreamLimit,
    DatagramWriter<L::SendCapability>: Clone,
{
    /// What the side reads of a datagram: a server, whether it came in 0-RTT.
    type DatagramMetadata = <L::Reader as ReceiveItem>::Metadata;
    type ReceiveDatagram<'a>
        = ReceiveDatagram<L::Reader>
    where
        Self: 'a;

    /// Preserve support for datagrams even when the advertised frame
    /// size leaves no room for a positive payload.
    fn datagram_frame_limits(&self) -> Result<Option<DatagramFrameLimits>, Self::Error> {
        Ok(self
            .datagrams
            .writer
            .datagram_limits()?
            .map(|limits| DatagramFrameLimits {
                guaranteed: limits.guaranteed,
                peer: limits.peer,
            }))
    }

    fn send_datagram(&self, payload: Bytes) -> Result<(), SendDatagramError<Self::Error>> {
        // a writer sends through `&mut`: each datagram has a clone of its own
        let mut writer = self.datagrams.writer.clone();
        match writer.sync_send_unpin(payload, ()) {
            // the ticket is dropped: the datagram goes all the same
            Ok(_) => Ok(()),
            Err(SendError::Receiver { source }) => Err(match source {
                sakuya::SendDatagramError::NotSupportedByPeer => {
                    SendDatagramError::NotSupportedByPeer
                }
                sakuya::SendDatagramError::TooLarge { limit } => {
                    SendDatagramError::TooLarge { limit }
                }
                sakuya::SendDatagramError::QueueFull => SendDatagramError::QueueFull,
                sakuya::SendDatagramError::LayerEnded { source } => {
                    SendDatagramError::LayerEnded { error: source }
                }
            }),
            Err(SendError::SendZero) => {
                unreachable!("a datagram writer takes the datagram or tells why not")
            }
        }
    }

    fn receive_datagram(&self) -> Self::ReceiveDatagram<'_> {
        ReceiveDatagram {
            reader: self.datagrams.reader.clone(),
        }
    }
}

/// The next datagram of `reader`, with its metadata. The reader is a clone that
/// only this wait has: a wait that is dropped takes its waker along.
#[must_use = "futures do nothing unless polled"]
pub struct ReceiveDatagram<R> {
    reader: R,
}

impl<R> Future for ReceiveDatagram<R>
where
    R: Receiver<Family = R> + ReceiveItem + Unpin,
{
    type Output = Result<Value<R::Item, R::Metadata>, R::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let reader = pin!(Pin::new(&mut self.get_mut().reader).view());
        let datagram = ready!(R::poll_receive_item(reader, cx))?;
        Poll::Ready(Ok(datagram.expect("a datagram reader never ends")))
    }
}
