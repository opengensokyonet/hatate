//! The ends of the request streams that the application holds: what the
//! connection does as it takes one over, lets go of it, or a part aborts it,
//! and what it tells the parts of the request.
use iku_semantics::status::StatusCode;

use crate::{
    ConnectionComposition, ConnectionDriver,
    protocol::{ContentField, RequestAbort, StreamSide, TrackRequestStreams},
    quic::StreamId,
    request_record::{RequestFacts, RequestRecord},
    state::{KeptRequestEnd, KeptRequestEnds},
};

impl<T: ConnectionComposition> ConnectionDriver<T> {
    /// Keeps `ends` of the request stream `stream`, which the application
    /// took over, and tells the protocol parts, which can leave an abort in
    /// `request` ([`TrackRequestStreams::delivered`]).
    pub(crate) fn request_delivered(
        &mut self,
        stream: StreamId,
        ends: KeptRequestEnds<T>,
        request: &RequestRecord,
    ) {
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::delivered(
                self,
                stream,
                request.abort_handle(),
            );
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

    /// Tells the protocol parts what the head of the request on `stream` says
    /// ([`TrackRequestStreams::request_head_settled`]). The caller noted the
    /// facts in the record of the request before.
    pub(crate) fn request_head_settled(&mut self, stream: StreamId, facts: &RequestFacts) {
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::request_head_settled(
                self,
                stream,
                facts.settled(),
            );
        }
    }

    /// Tells the protocol parts that the application took the raw stream
    /// `stream` before the head of its request settled
    /// ([`TrackRequestStreams::request_head_given_up`]).
    pub(crate) fn request_head_given_up(&mut self, stream: StreamId) {
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::request_head_given_up(self, stream);
        }
    }

    /// Tells the protocol parts that `side` of the request stream `stream`
    /// reached the final response ([`TrackRequestStreams::final_response`]),
    /// which the caller noted in `request` before. Gives the abort that is
    /// left for `side` then, unless the connection ended, for the caller to
    /// carry out.
    pub(crate) fn final_response(
        &mut self,
        stream: StreamId,
        side: StreamSide,
        status: StatusCode,
        content_field: Option<ContentField>,
        request: &RequestRecord,
    ) -> Option<RequestAbort> {
        if !Self::TRACKS {
            return None;
        }
        <T::Protocol as TrackRequestStreams<T>>::final_response(
            self,
            stream,
            side,
            status,
            content_field,
        );
        if self.end_mut().is_some() {
            return None;
        }
        request.take_abort(side)
    }

    /// Tells the protocol parts that the application no longer holds the
    /// reader or the writer of the request stream `stream`, as `side` names
    /// it ([`TrackRequestStreams::released`]).
    pub(crate) fn request_released(&mut self, stream: StreamId, side: StreamSide) {
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::released(self, stream, side);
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
            if side == StreamSide::Send {
                self.discard_waiting_writes(stream);
            }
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
    /// it, once nothing borrows the connection, and wakes the operation that
    /// waits there, which finds the reason that the part left before with its
    /// [`RequestAbortHandle`](crate::protocol::RequestAbortHandle): for a part whose
    /// [`RequestEnds`](crate::protocol::PartStart::RequestEnds) are abortable. Nothing
    /// happens when the side closed before, nor in
    /// [`TrackRequestStreams::delivered`], when the connection does not keep
    /// the ends yet. Not stable.
    #[doc(hidden)]
    pub fn abort_request_end(&mut self, stream: StreamId, side: StreamSide, reason: RequestAbort) {
        if let Some(end) = self.take_request_end(stream, side) {
            self.released.abort(end, reason);
            if side == StreamSide::Send {
                self.wake_aborted_writes(stream);
            }
        }
    }
}
