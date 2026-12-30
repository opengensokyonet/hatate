use super::*;

impl DatagramLayer for MemoryLayer {
    type DatagramMetadata = ();

    type ReceiveDatagram<'a> = MemoryLayerFuture<'a, Result<Value<Bytes, ()>, MemoryLayerError>>;

    fn local_advertises_datagrams(&self) -> Result<bool, MemoryLayerError> {
        let world = lock(&self.world);
        if Self::over(&world, self.end) {
            return Err(MemoryLayerError);
        }
        Ok(world.datagram_limits[1 - self.end].is_some())
    }

    fn datagram_frame_limits(&self) -> Result<Option<DatagramFrameLimits>, MemoryLayerError> {
        let world = lock(&self.world);
        if Self::over(&world, self.end) {
            return Err(MemoryLayerError);
        }
        Ok(world.datagram_limits[self.end])
    }

    fn send_datagram(&self, payload: Bytes) -> Result<(), SendDatagramError<MemoryLayerError>> {
        let mut world = lock(&self.world);
        let end = self.end;
        if Self::over(&world, end) {
            return Err(SendDatagramError::LayerEnded {
                error: MemoryLayerError,
            });
        }
        let Some(DatagramFrameLimits { peer: limit, .. }) = world.datagram_limits[end] else {
            return Err(SendDatagramError::NotSupportedByPeer);
        };
        if payload.len() > limit {
            return Err(SendDatagramError::TooLarge { limit });
        }
        if world.datagram_send_queue_full[end] {
            return Err(SendDatagramError::QueueFull);
        }
        let peer = 1 - end;
        if world.datagram_queue_bound[peer]
            .is_some_and(|bound| world.received_datagrams[peer].len() >= bound)
        {
            world.dropped_datagrams[peer] += 1;
        } else {
            world.received_datagrams[peer].push_back(payload);
            let mut waiting = core::mem::take(&mut world.receiving_datagrams[peer]);
            drop(world);
            wake(&mut waiting);
        }
        Ok(())
    }

    fn receive_datagram(&self) -> Self::ReceiveDatagram<'_> {
        self.future(
            |world, end| {
                if let Some(value) = world.received_datagrams[end].pop_front() {
                    return Poll::Ready(Ok(Value {
                        value,
                        metadata: (),
                    }));
                }
                if Self::over(world, end) {
                    return Poll::Ready(Err(MemoryLayerError));
                }
                Poll::Pending
            },
            |world, end| &mut world.receiving_datagrams[end],
        )
    }
}

impl ResetStreamAtLayer for MemoryLayer {
    fn local_advertises_reset_stream_at(&self) -> Result<bool, MemoryLayerError> {
        let world = lock(&self.world);
        if Self::over(&world, self.end) {
            return Err(MemoryLayerError);
        }
        Ok(world.peer_reset_stream_at[1 - self.end])
    }

    fn peer_advertises_reset_stream_at(&self) -> Result<bool, MemoryLayerError> {
        let world = lock(&self.world);
        if Self::over(&world, self.end) {
            return Err(MemoryLayerError);
        }
        Ok(world.peer_reset_stream_at[self.end])
    }
}
