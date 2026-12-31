pub(crate) mod bare_part;
mod held_wakes;
mod parts_told;

use alloc::vec::Vec;
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use hatate_wire::error_code::ErrorCode;

use super::*;
use crate::test_support::Driven;
use crate::{
    config::LayerChoices,
    quic::StreamIdentity,
    test_support::{MemoryLayer, MemorySendStream, memory_layers},
};

type Choices = LayerChoices<MemoryLayer>;

fn settle(driver: &Driven<Choices>) {
    for _ in 0..30 {
        let polled = Pin::new(&mut *driver.driver()).poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(polled, Poll::Pending, "the connection goes on");
    }
}

/// Whether the node of the peer's stream `stream` is in the tree.
fn live(driver: &Driven<Choices>, stream: &MemorySendStream) -> bool {
    let at = KeyAddress::<Connection<Choices>, Connection<Choices>>::child::<
        PeerUnidirectional<Choices>,
        _,
    >(stream.stream_id());
    driver
        .borrow_mut()
        .direct(|op| op.enter_driver(|driver| driver.operate(&at, |_| ())))
        .flatten()
        .is_some()
}

#[test]
fn the_nodes_of_streams_that_are_done_with_end() {
    const STREAMS: usize = 64;
    let (client, server) = memory_layers();
    let driver = Driven::new(ConnectionCore::<Choices>::new(server, Role::Server));
    // The control stream of the peer is read as long as the connection
    // lasts.
    let control = client.open_unidirectional();
    control.write(&[0x00, 0x04, 0x00]);
    let streams: Vec<MemorySendStream> =
        (0..STREAMS).map(|_| client.open_unidirectional()).collect();
    settle(&driver);
    // Nothing of a type has arrived: every stream keeps its node.
    assert!(streams.iter().all(|stream| live(&driver, stream)));

    // Unknown types are stopped, and a stream that ends before its type
    // is no error: each of them is done with.
    for (index, stream) in streams.iter().enumerate() {
        if index % 2 == 0 {
            stream.write(&[0x2a, b'a']);
        } else {
            stream.end();
        }
    }
    settle(&driver);
    for (index, stream) in streams.iter().enumerate() {
        assert!(!live(&driver, stream), "the node of stream {index} ended");
        if index % 2 == 0 {
            assert_eq!(stream.stopped(), Some(ErrorCode::H3_STREAM_CREATION_ERROR));
        }
    }
    assert!(live(&driver, &control), "the control stream is still read");
    assert!(driver.borrow_mut().direct(|op| op.peer_settings_received()));
}

impl<T: ConnectionComposition> Driven<T> {
    pub(crate) fn send_goaway(&self, id: GoawayId) -> Result<(), SendGoawayError> {
        self.borrow_mut().direct(|op| op.send_goaway(id))
    }
    /// The request stream queued first, without waiting, as the application
    /// takes it over.
    pub(crate) fn take_request(&mut self) -> Option<AcceptedRequest<T>> {
        let polled = self.borrow_mut().direct(|op| op.poll_request());
        match polled {
            Poll::Ready(Ok(request)) => Some(request),
            Poll::Ready(Err(_)) | Poll::Pending => None,
        }
    }

    /// Whether the node of the request stream `id` is in the tree.
    pub(crate) fn request_node_live(&mut self, id: StreamId) -> bool
    where
        T::Driver: Composition<Root = Connection<T>>
            + nitori_driver::driver::OperationView<RequestStream<T>>,
    {
        let at = KeyAddress::<Connection<T>, Connection<T>>::child::<RequestStream<T>, _>(id);
        self.borrow_mut()
            .direct(|op| op.enter_driver(|driver| driver.operate(&at, |_| ())))
            .flatten()
            .is_some()
    }
}

#[test]
fn driver_is_claimed_once_before_handles() {
    use crate::{ConnectionDriver, ConnectionHandle, DriverClaimedError, DriverUnclaimedError};
    let (_, server) = memory_layers();
    let core = core::cell::RefCell::new(ConnectionCore::<Choices>::new(server, Role::Server));
    assert!(matches!(
        ConnectionHandle::new(&core),
        Err(DriverUnclaimedError)
    ));
    let driver = ConnectionDriver::new(&core).unwrap();
    let handle = ConnectionHandle::new(&core).unwrap();
    assert!(matches!(
        ConnectionDriver::new(&core),
        Err(DriverClaimedError)
    ));
    drop(driver);
    assert_eq!(handle.end(), Some(ConnectionEnd::DriverDropped));
    assert!(matches!(
        ConnectionDriver::new(&core),
        Err(DriverClaimedError)
    ));
}

#[test]
fn exclusive_storage_uses_the_same_driver() {
    let (_peer, layer) = memory_layers();
    let core = ConnectionCore::<Choices>::new(layer, Role::Server);
    let mut driver = crate::ConnectionDriver::new(nitori_sync::Exclusive::new(core)).unwrap();
    assert!(
        Pin::new(&mut driver)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}
