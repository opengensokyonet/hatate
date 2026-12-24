//! The datagrams of the layer.
use core::{
    pin::pin,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::quic::{DatagramFrameLimits, DatagramLayer, QuicLayer, SendDatagramError};
use sakuya_connection::prelude::AwaitLayerEnd;
use sakuya_connection_datagram::application::{
    self as sakuya, DatagramReader, DatagramSend, DatagramWriter, Datagrams,
};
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
    L: Datagrams<
            SendCapability: DatagramSend<CloseCause = C>,
            Reader: DatagramReader<CloseCause = C>,
        > + AwaitLayerEnd<CloseCause = C>,
{
    type ReceivedDatagram = <L::Reader as DatagramReader>::Received;
    type ReceiveDatagram<'a>
        = <L::Reader as DatagramReader>::Recv<'a>
    where
        Self: 'a;

    /// The layer is asked whether it ended, as the writer tells of that in its
    /// limits at most: they may be 0 then, as for a peer that takes no datagrams,
    /// or stay as they were. A peer whose limit leaves no room for a payload is
    /// taken for one without datagrams.
    fn datagram_frame_limits(&self) -> Result<Option<DatagramFrameLimits>, Self::Error> {
        // before the question, as the layer may end between the two
        let limits = self.datagrams.writer.datagram_limits();
        let ended = pin!(self.layer.ended()).poll(&mut Context::from_waker(Waker::noop()));
        if let Poll::Ready(end) = ended {
            return Err(LayerEndedError::new(end));
        }
        Ok((limits.peer != 0).then_some(DatagramFrameLimits {
            guaranteed: limits.guaranteed,
            peer: limits.peer,
        }))
    }

    fn send_datagram(&self, payload: Bytes) -> Result<(), SendDatagramError<Self::Error>> {
        self.datagrams
            .writer
            .send_and_release(payload)
            .map_err(|error| match error {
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
            })
    }

    fn receive_datagram(&self) -> Self::ReceiveDatagram<'_> {
        self.datagrams.reader.recv()
    }
}
