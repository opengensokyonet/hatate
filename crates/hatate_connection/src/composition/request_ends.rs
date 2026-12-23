//! The ends of the request streams that the application holds: what the
//! connection does as it takes one over, lets go of it, or a part aborts it.
use crate::{
    ConnectionComposition, ConnectionDriver,
    protocol::{RequestAbort, StreamSide, TrackRequestStreams},
    quic::StreamId,
    state::{KeptRequestEnd, KeptRequestEnds},
};

impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// Keeps `ends` of the request stream `stream`, which the application
    /// took over, and tells the protocol parts
    /// ([`TrackRequestStreams::delivered`]).
    pub(crate) fn request_delivered(&mut self, stream: StreamId, ends: KeptRequestEnds<T>) {
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::delivered(self, stream);
        }
        let mut ends = Some(ends);
        if Self::TRACKS {
            self.try_enter(|core| {
                if let Some(ends) = ends.take() {
                    core.incoming.hold(stream, ends);
                }
            });
        }
        // The connection ended meanwhile, or no part tracks requests.
        if let Some(mut ends) = ends {
            for side in [StreamSide::Receive, StreamSide::Send] {
                self.released.let_go(ends.take(side));
            }
        }
    }

    /// Lets go of what is kept of `side` of the request stream `stream`, which
    /// closed, and tells the protocol parts
    /// ([`TrackRequestStreams::side_closed`]).
    pub(crate) fn request_side_closed(&mut self, stream: StreamId, side: StreamSide) {
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::side_closed(self, stream, side);
            let end = self.take_request_end(stream, side);
            self.released.let_go(end);
        }
    }

    fn take_request_end(
        &mut self,
        stream: StreamId,
        side: StreamSide,
    ) -> Option<KeptRequestEnd<T>> {
        self.try_enter(|core| core.incoming.let_go(stream, side))
            .flatten()
    }

    /// Aborts `side` of the request stream `stream`, whoever holds the end of
    /// it, once nothing borrows the connection: for a part whose
    /// [`RequestEnds`](crate::protocol::PartStart::RequestEnds) are abortable. Nothing
    /// happens when the side closed before. Not stable.
    #[doc(hidden)]
    pub fn abort_request_end(&mut self, stream: StreamId, side: StreamSide, reason: RequestAbort) {
        if let Some(end) = self.take_request_end(stream, side) {
            self.released.abort(end, reason);
        }
    }
}
