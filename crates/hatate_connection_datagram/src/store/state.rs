//! What is kept of the datagrams of one request stream, and how it changes.
use bytes::Bytes;
use hatate_connection::{
    protocol::{RequestAbort, RequestAbortHandle, StreamSide},
    quic::StreamId,
};
use nitori_io::Value;

use super::{
    Effects, RequestHead,
    queue::{Queue, Unclaimed},
    waiters::Waiters,
};
use crate::{NoDatagramSemanticsError, QueueBounds};

/// The datagrams of one request stream that was handed to the application.
pub(super) struct StoredStream<M> {
    pub(super) state: State<M>,
    pub(super) receive: Side,
    pub(super) send: Side,
    /// Whether anything can still take the datagrams that come.
    pub(super) holds_receive: bool,
    /// Whether anything can still send datagrams.
    pub(super) holds_send: bool,
    /// How many datagrams were dropped before the application had the stream.
    /// Does not change.
    pub(super) lost_before_accept: u64,
}

/// Who answers for the datagrams of a request, and where they wait.
pub(super) enum State<M> {
    /// What the connection knows of the request tells: the application decided
    /// nothing that settles it.
    Automatic(Automatic<M>),
    /// The application does, as it decided itself, and has not sent, received
    /// or stopped yet.
    SelfManaged { place: Place<M> },
    /// The application, or a protocol on the request, uses datagrams.
    Open {
        queue: Queue<Value<Bytes, M>>,
        waiting: Waiters,
    },
    /// The request has no datagram semantics for good: the application said so,
    /// or a datagram aborted it. One that comes aborts it.
    Forbidden { abort: RequestAbortHandle },
}

/// What the connection knows of a request, from which it tells who answers. A
/// later head or final response takes the place of an earlier one.
///
/// When the answer is [`Answers::Nobody`], no datagram came: one that does, or
/// did, makes it [`State::Forbidden`].
pub(super) struct Automatic<M> {
    pub(super) place: Place<M>,
    /// Whether a datagram came, also one that was dropped since.
    pub(super) received: bool,
    /// The last head. A server can respond before it read one.
    pub(super) head: Option<RequestHead>,
    /// Whether the last final response is not a successful one.
    pub(super) refused: bool,
    pub(super) abort: RequestAbortHandle,
}

/// Who answers for the datagrams of a request that the application decided
/// nothing about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Answers {
    /// The connection: once it knows the request to have no datagram
    /// semantics, it aborts the request for a datagram ([RFC 9297 §2]).
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    Connection,
    /// The application, for the protocol of the request uses datagrams.
    Application,
    /// Nobody: the request has no datagram semantics.
    Nobody,
}

impl<M> Automatic<M> {
    pub(super) const fn answers(&self) -> Answers {
        match self.head {
            None => Answers::Connection,
            Some(RequestHead::WithoutProtocol) => Answers::Nobody,
            Some(RequestHead::ExtendedConnect { listed: true }) => Answers::Application,
            Some(RequestHead::ExtendedConnect { listed: false }) => {
                // To give the stream a queue is a decision about the request,
                // which a refusal does not undo.
                if self.refused && matches!(self.place, Place::Connection) {
                    Answers::Nobody
                } else {
                    Answers::Connection
                }
            }
        }
    }
}

/// Where the datagrams wait until the first use.
pub(super) enum Place<M> {
    /// In what all requests of the connection share, where newer datagrams of
    /// any request push out the oldest.
    Connection,
    /// In a queue of the stream alone.
    Stream(Queue<Value<Bytes, M>>),
}

/// How far one direction of a stream got, for datagrams. It only goes forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Side {
    /// Datagrams go in this direction.
    Open,
    /// No more do, and the direction of the stream itself is still open.
    Stopped,
    /// The direction of the stream is closed.
    Closed,
}

impl Side {
    /// Ends datagrams in this direction.
    pub(super) fn stop(&mut self) {
        *self = (*self).max(Self::Stopped);
    }
}

/// A stream in [`State::Open`].
pub(super) struct Opened<'a, M> {
    pub(super) queue: &'a mut Queue<Value<Bytes, M>>,
    pub(super) waiting: &'a mut Waiters,
    pub(super) receive: &'a mut Side,
}

impl<M> StoredStream<M> {
    /// Both directions are open, and nothing is known of the request.
    pub(super) const fn new(
        received: bool,
        lost_before_accept: u64,
        abort: RequestAbortHandle,
    ) -> Self {
        Self {
            state: State::Automatic(Automatic {
                place: Place::Connection,
                received,
                head: None,
                refused: false,
                abort,
            }),
            receive: Side::Open,
            send: Side::Open,
            holds_receive: true,
            holds_send: true,
            lost_before_accept,
        }
    }

    pub(super) const fn check_semantics(&self) -> Result<(), NoDatagramSemanticsError> {
        match &self.state {
            State::Forbidden { .. } => Err(NoDatagramSemanticsError),
            State::Automatic(known) => match known.answers() {
                Answers::Nobody => Err(NoDatagramSemanticsError),
                Answers::Connection | Answers::Application => Ok(()),
            },
            State::SelfManaged { .. } | State::Open { .. } => Ok(()),
        }
    }

    /// Has the datagrams wait in a queue of the stream. When the application
    /// already answers for them, this is its own decision to.
    pub(super) fn move_to_stream_queue(
        &mut self,
        stream: StreamId,
        unclaimed: &mut Queue<Unclaimed<M>>,
        bounds: QueueBounds,
    ) -> Result<(), NoDatagramSemanticsError> {
        self.check_semantics()?;
        if let State::Automatic(known) = &self.state
            && known.answers() == Answers::Application
        {
            self.leave_fallback();
        }
        if let State::Automatic(Automatic { place, .. }) | State::SelfManaged { place } =
            &mut self.state
            && matches!(place, Place::Connection)
        {
            *place = Place::Stream(unclaimed.claim(stream, bounds));
        }
        Ok(())
    }

    /// Notes the first use: the datagrams that wait are in a queue of the
    /// stream from then on.
    pub(super) fn open(
        &mut self,
        stream: StreamId,
        unclaimed: &mut Queue<Unclaimed<M>>,
        bounds: QueueBounds,
    ) -> Result<Opened<'_, M>, NoDatagramSemanticsError> {
        self.check_semantics()?;
        if let State::Automatic(Automatic { place, .. }) | State::SelfManaged { place } =
            &mut self.state
        {
            let queue = match core::mem::replace(place, Place::Connection) {
                Place::Connection => unclaimed.claim(stream, bounds),
                Place::Stream(queue) => queue,
            };
            self.state = State::Open {
                queue,
                waiting: Waiters::new(),
            };
        }
        match &mut self.state {
            State::Open { queue, waiting } => Ok(Opened {
                queue,
                waiting,
                receive: &mut self.receive,
            }),
            // The first two became the third.
            State::Automatic(_) | State::SelfManaged { .. } | State::Forbidden { .. } => {
                Err(NoDatagramSemanticsError)
            }
        }
    }

    /// The application answers for the datagrams from now on, whatever the
    /// connection comes to know. They stay where they wait.
    pub(super) fn leave_fallback(&mut self) {
        if let State::Automatic(Automatic { place, .. }) = &mut self.state {
            let place = core::mem::replace(place, Place::Connection);
            self.state = State::SelfManaged { place };
        }
    }

    /// Acts on what the connection knows, after that changed: a datagram that
    /// came for a request without datagram semantics aborts it.
    pub(super) fn settle(
        &mut self,
        stream: StreamId,
        unclaimed: &mut Queue<Unclaimed<M>>,
        effects: &mut Effects,
    ) {
        if let State::Automatic(known) = &self.state
            && known.received
            && known.answers() == Answers::Nobody
        {
            self.forbid(stream, unclaimed, effects);
        }
    }

    /// The request has no datagram semantics for good, unless the application
    /// decided or used something: the datagrams that came are dropped, and
    /// abort it.
    pub(super) fn forbid(
        &mut self,
        stream: StreamId,
        unclaimed: &mut Queue<Unclaimed<M>>,
        effects: &mut Effects,
    ) {
        // Any state serves while the handle moves from one to the other.
        let between = State::SelfManaged {
            place: Place::Connection,
        };
        match core::mem::replace(&mut self.state, between) {
            State::Automatic(Automatic {
                received, abort, ..
            }) => {
                self.state = State::Forbidden { abort };
                unclaimed.discard(stream);
                if received {
                    self.abort(stream, effects);
                }
            }
            other => self.state = other,
        }
    }

    /// Aborts the directions that are not closed, for a datagram without
    /// semantics.
    pub(super) fn abort(&mut self, stream: StreamId, effects: &mut Effects) {
        let State::Forbidden { abort } = &self.state else {
            return;
        };
        for (side, state) in [
            (StreamSide::Receive, &mut self.receive),
            (StreamSide::Send, &mut self.send),
        ] {
            if *state != Side::Closed {
                *state = Side::Closed;
                abort.abort(side, RequestAbort::DatagramWithoutSemantics);
                effects.aborts.push((stream, side));
                effects.wakes.note_later();
            }
        }
    }

    /// The direction of the stream closed.
    pub(super) fn close(&mut self, side: StreamSide, effects: &mut Effects) {
        match side {
            StreamSide::Receive => {
                self.receive = Side::Closed;
                self.wake_receivers(effects);
            }
            StreamSide::Send => self.send = Side::Closed,
        }
    }

    pub(super) fn wake_receivers(&mut self, effects: &mut Effects) {
        if let State::Open { waiting, .. } = &mut self.state {
            waiting.wake_all(&mut effects.wakes);
        }
    }

    /// Nothing takes datagrams any more: drops those that wait. That one came
    /// stays known.
    pub(super) fn drop_datagrams(&mut self, stream: StreamId, unclaimed: &mut Queue<Unclaimed<M>>) {
        match &mut self.state {
            State::Automatic(Automatic { place, .. }) | State::SelfManaged { place } => match place
            {
                Place::Connection => unclaimed.discard(stream),
                Place::Stream(queue) => queue.clear(),
            },
            State::Open { queue, .. } => queue.clear(),
            State::Forbidden { .. } => {}
        }
    }

    /// Whether its datagrams wait in what the connection shares.
    pub(super) const fn waits_unclaimed(&self) -> bool {
        matches!(
            self.state,
            State::Automatic(Automatic {
                place: Place::Connection,
                ..
            }) | State::SelfManaged {
                place: Place::Connection
            }
        )
    }

    /// Whether nothing uses the stream, and nothing about it can matter.
    pub(super) fn is_done(&self) -> bool {
        self.receive == Side::Closed
            && self.send == Side::Closed
            && !self.holds_receive
            && !self.holds_send
    }
}
