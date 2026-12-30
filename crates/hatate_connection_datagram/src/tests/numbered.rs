//! A memory layer that numbers the datagrams it receives, from 1.
use hatate_connection::quic::{DatagramFrameLimits, DatagramLayer, QuicLayer, SendDatagramError};

use super::*;

#[derive(Clone)]
pub(super) struct Numbering {
    layer: MemoryLayer,
    received: Rc<Cell<u64>>,
}

impl Numbering {
    pub(super) fn new(layer: MemoryLayer) -> Self {
        Self {
            layer,
            received: Rc::default(),
        }
    }
}

impl QuicLayer for Numbering {
    type Error = <MemoryLayer as QuicLayer>::Error;
    type DefaultShare = nitori_sync::LocalShare;
    type SendStream = <MemoryLayer as QuicLayer>::SendStream;
    type ReceiveStream = <MemoryLayer as QuicLayer>::ReceiveStream;
    type AcceptUnidirectional<'a> = <MemoryLayer as QuicLayer>::AcceptUnidirectional<'a>;
    type OpenUnidirectional<'a> = <MemoryLayer as QuicLayer>::OpenUnidirectional<'a>;
    type AcceptBidirectional<'a> = <MemoryLayer as QuicLayer>::AcceptBidirectional<'a>;
    type OpenBidirectional<'a> = <MemoryLayer as QuicLayer>::OpenBidirectional<'a>;
    type Ended<'a> = <MemoryLayer as QuicLayer>::Ended<'a>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        QuicLayer::accept_unidirectional(&self.layer)
    }
    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        QuicLayer::open_unidirectional(&self.layer)
    }
    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        QuicLayer::accept_bidirectional(&self.layer)
    }
    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        QuicLayer::open_bidirectional(&self.layer)
    }
    fn close(&self, code: ErrorCode) {
        self.layer.close(code);
    }
    fn ended(&self) -> Self::Ended<'_> {
        self.layer.ended()
    }
}

impl hatate_connection::quic::PeerStreamLimit for Numbering {
    fn peer_limit(
        &self,
        direction: hatate_connection::quic::StreamDirection,
    ) -> Result<sakuya_var_int::VarInt, Self::Error> {
        self.layer.peer_limit(direction)
    }
}

impl DatagramLayer for Numbering {
    type DatagramMetadata = u64;
    type ReceiveDatagram<'a> = impl Future<Output = Result<Value<Bytes, u64>, Self::Error>> + 'a;

    fn local_advertises_datagrams(&self) -> Result<bool, Self::Error> {
        self.layer.local_advertises_datagrams()
    }
    fn datagram_frame_limits(&self) -> Result<Option<DatagramFrameLimits>, Self::Error> {
        self.layer.datagram_frame_limits()
    }
    fn send_datagram(&self, payload: Bytes) -> Result<(), SendDatagramError<Self::Error>> {
        self.layer.send_datagram(payload)
    }
    fn receive_datagram(&self) -> Self::ReceiveDatagram<'_> {
        async {
            let datagram = self.layer.receive_datagram().await?;
            self.received.set(self.received.get() + 1);
            Ok(Value {
                value: datagram.value,
                metadata: self.received.get(),
            })
        }
    }
}
