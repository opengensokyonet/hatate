//! The ends of a request stream made of components that note what is done with
//! them, on a connection that counts how often it is borrowed.
use alloc::{rc::Rc, vec::Vec};
use core::cell::{Cell, RefCell};
use std::panic::panic_any;

use hatate_wire::Role;

use crate::{
    ConnectionComposition, ConnectionCore, ConnectionHandle, LayerChoices,
    composition::DriverComposition,
    protocol::stream_ends::{ReceiveStart, SendStart, StartedStream},
    quic::StreamIdentity as _,
    request_record::RequestRecord,
    state::KeptRequestEnds,
    test_support::{MemoryLayer, memory_layers},
};

mod composed;

mod let_go;
mod positions;

pub(crate) type Choices = LayerChoices<MemoryLayer>;

/// A wrapper that counts how often it is borrowed.
pub(crate) struct Counted<T: ConnectionComposition = Choices> {
    driver: Rc<RefCell<ConnectionCore<T>>>,
    pub(crate) borrows: Rc<Cell<usize>>,
    /// Whether the wrapper panics instead of being borrowed.
    pub(crate) refuses: Rc<Cell<bool>>,
}

impl<T: ConnectionComposition> Clone for Counted<T> {
    fn clone(&self) -> Self {
        Self {
            driver: self.driver.clone(),
            borrows: self.borrows.clone(),
            refuses: self.refuses.clone(),
        }
    }
}

impl<T: ConnectionComposition> nitori_sync::MutState for Counted<T> {
    type State = ConnectionCore<T>;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl<T: ConnectionComposition> nitori_sync::SharedState for Counted<T> {
    fn with<R>(&self, op: impl FnOnce(&mut ConnectionCore<T>) -> R) -> R {
        if self.refuses.get() {
            panic_any("refused");
        }
        self.borrows.set(self.borrows.get() + 1);
        op(&mut self.driver.borrow_mut())
    }
}

impl<T: ConnectionComposition> Counted<T> {
    pub(crate) fn is_borrowed(&self) -> bool {
        self.driver.try_borrow_mut().is_err()
    }
}

/// A server connection, and the layer of its peer.
pub(crate) fn connection<T>() -> (Counted<T>, MemoryLayer, MemoryLayer)
where
    T: ConnectionComposition<Choices = Choices, Driver: DriverComposition<T>>,
{
    let (peer, own) = memory_layers();
    let connection = Counted {
        driver: Rc::new(RefCell::new(ConnectionCore::new(own.clone(), Role::Server))),
        borrows: Rc::default(),
        refuses: Rc::default(),
    };
    (connection, own, peer)
}

pub(crate) fn handle<T: ConnectionComposition>(
    connection: &Counted<T>,
) -> ConnectionHandle<Counted<T>> {
    ConnectionHandle::from_claimed(connection.clone())
}

/// What the ends of a new stream of `connection` on the layer `own` are made
/// from.
fn starts<T>(
    connection: &Counted<T>,
    own: &MemoryLayer,
) -> (ReceiveStart<Counted<T>>, SendStart<Counted<T>>)
where
    T: ConnectionComposition<Choices = Choices>,
{
    let stream = own.open_bidirectional();
    let id = stream.receive.stream_id();
    let request = RequestRecord::new();
    let identity = connection.driver.borrow().identity();
    let (receive, send, _) = KeptRequestEnds::<T>::share(stream.receive, stream.send);
    (
        ReceiveStart::new(
            handle(connection),
            identity,
            id,
            StartedStream::Unread(receive),
            request.clone(),
        ),
        SendStart::new(handle(connection), identity, send, request),
    )
}

/// What was done, in order.
pub(crate) type Log<E> = Rc<RefCell<Vec<E>>>;
