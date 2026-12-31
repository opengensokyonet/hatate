//! In-memory test doubles for a connection: a pair of QUIC layers whose
//! streams, unidirectional and bidirectional, are in-memory pipes.
//!
//! The two ends of a [`memory_layers`] pair are the endpoints of one QUIC
//! connection: what one opens, the other accepts. A test either runs a
//! driver on each end, or runs one on one end and plays the peer on the
//! other through the methods of [`MemoryLayer`] and its streams.
//!
//! [`decode_headers`] and [`encode_headers`] read and write the field section
//! of a HEADERS frame as the reader and the writer of a request stream do,
//! against a table that the caller gives.
mod head;
mod memory;

pub use head::{HeadersFailure, HeadersOutcome, decode_headers, encode_headers};
pub use memory::{
    Interruption, MemoryBidirectionalStream, MemoryLayer, MemoryLayerError, MemoryLayerFuture,
    MemoryPrefixError, MemoryReadError, MemoryReceiveStream, MemoryResetError, MemorySendStream,
    MemoryWriteError, closed_by_peer, closed_here, memory_layers,
};

use crate::{ConnectionComposition, ConnectionCore, ConnectionDriver};
use alloc::rc::Rc;
use core::cell::{BorrowMutError, RefCell, RefMut};

/// Single-threaded test fixture retaining the sole driver between polls.
pub struct Driven<T: ConnectionComposition> {
    state: Rc<RefCell<ConnectionCore<T>>>,
    driver: RefCell<Option<LocalDriver<T>>>,
}
/// The polling future owned by [`Driven`].
pub type LocalDriver<T> = ConnectionDriver<Rc<RefCell<ConnectionCore<T>>>>;
impl<T: ConnectionComposition> Driven<T> {
    /// Claim a fresh core.
    pub fn new(core: ConnectionCore<T>) -> Self {
        let state = Rc::new(RefCell::new(core));
        let driver = ConnectionDriver::new(state.clone()).expect("fresh connection");
        Self {
            state,
            driver: RefCell::new(Some(driver)),
        }
    }
    /// Borrow the driver for a poll.
    pub fn driver(&self) -> RefMut<'_, LocalDriver<T>> {
        RefMut::map(self.driver.borrow_mut(), |driver| {
            driver.as_mut().expect("driver retained")
        })
    }
    /// Transfer the sole polling right to the test.
    pub fn take_driver(&self) -> LocalDriver<T> {
        self.driver.borrow_mut().take().expect("driver retained")
    }
    /// Borrow the state for direct inspection.
    pub fn borrow_mut(&self) -> RefMut<'_, ConnectionCore<T>> {
        self.state.borrow_mut()
    }
    /// Check for an outstanding state borrow.
    pub fn try_borrow_mut(&self) -> Result<RefMut<'_, ConnectionCore<T>>, BorrowMutError> {
        self.state.try_borrow_mut()
    }
}
impl<T: ConnectionComposition> nitori_sync::MutState for Driven<T> {
    type State = ConnectionCore<T>;
    fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        op(&mut self.state.borrow_mut())
    }
}
impl<T: ConnectionComposition> nitori_sync::SharedState for Driven<T> {
    fn with<R>(&self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        op(&mut self.state.borrow_mut())
    }
}
