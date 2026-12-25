//! The stream that a receiving component is done with, and when it lets go of
//! it.
use hatate_wire::error_code::ErrorCode;

use crate::{SharedConnection, state::RequestIo};

/// Lets go of the stream at once, or keeps it for the holder of the component
/// to let go of it later.
pub(super) struct GivenUp<S: SharedConnection> {
    pub(super) defers: bool,
    /// The stream, which stops the peer as it is dropped, if it is to.
    io: Option<RequestIo<S::Composition>>,
}

impl<S: SharedConnection> GivenUp<S> {
    pub(super) const fn new() -> Self {
        Self {
            defers: false,
            io: None,
        }
    }

    /// The stream that was kept, for its holder to let go of.
    pub(super) const fn take(&mut self) -> Option<RequestIo<S::Composition>> {
        self.io.take()
    }

    /// Stops the peer with `code`.
    pub(super) fn stop(&mut self, mut io: RequestIo<S::Composition>, code: ErrorCode) {
        io.stop_on_drop_with(code);
        self.leave(io);
    }

    /// Stops the peer with the code that `io` was given.
    pub(super) fn leave(&mut self, io: RequestIo<S::Composition>) {
        if self.defers {
            self.io = Some(io);
        }
    }

    /// Does not stop the peer.
    pub(super) fn done(&mut self, mut io: RequestIo<S::Composition>) {
        io.done_borrowed();
        self.leave(io);
    }
}
