//! A declaration permits sending immediately. A protocol that needs a
//! successful response before delivery can hold back the receive queue.
use super::{
    DatagramLayer, NoDatagramSemanticsError, Side, StreamDatagrams, StreamDatagramsRemains,
    StreamId,
};
use crate::{
    DatagramDecision, DatagramDecisionError as Error, DatagramDeclaration, decision::Action,
};

/// Whether the request has semantics for HTTP datagrams ([RFC 9297 §2]).
///
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
pub(super) enum Semantics<A = ()> {
    /// The payloads still compete for the connection's shared allowance.
    /// Remember receipt even when that allowance evicts the payload.
    Undecided {
        received: bool,
        notification: Option<A>,
    },
    /// Delivery may still depend on an extension's negotiation.
    Declared { delivery: Delivery },
    /// Only a request without semantics can be stopped for a late datagram.
    Without(A),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Delivery {
    Immediate,
    Waiting,
    Shared,
    Rejected,
    Final,
}

impl<A> Semantics<A> {
    pub(super) fn has_semantics(&self) -> bool {
        matches!(self, Self::Declared { .. })
    }
    pub(super) fn may_have_unclaimed(&self) -> bool {
        matches!(self, Self::Undecided { received: true, .. })
    }

    pub(super) fn ended(self) -> Semantics {
        match self {
            Self::Undecided { received, .. } => Semantics::Undecided {
                received,
                notification: None,
            },
            Self::Declared { delivery } => Semantics::Declared { delivery },
            Self::Without(_) => Semantics::Without(()),
        }
    }

    pub(super) fn require_declared(&self) -> Result<(), crate::DatagramUseError> {
        match self {
            Self::Undecided { .. } => Err(crate::DatagramUseError::Undeclared),
            Self::Without(_) => Err(NoDatagramSemanticsError.into()),
            Self::Declared { .. } => Ok(()),
        }
    }

    pub(super) fn available(&self) -> Result<(), NoDatagramSemanticsError> {
        if matches!(self, Self::Without(_)) {
            return Err(NoDatagramSemanticsError);
        }
        Ok(())
    }

    pub(super) fn declare(&mut self) -> Result<(), NoDatagramSemanticsError> {
        match self {
            Self::Undecided { .. } => {
                *self = Self::Declared {
                    delivery: Delivery::Immediate,
                };
            }
            Self::Declared { .. } => {}
            Self::Without(_) => return Err(NoDatagramSemanticsError),
        }
        Ok(())
    }

    /// Whether the requested operation needs to change the record. An
    /// incompatible decision never alters the queue or either side.
    fn needs_update(&self, action: Action) -> Result<bool, Error> {
        use Action::{Decide, Declare};
        use DatagramDecision::{Accept, Reject};
        use DatagramDeclaration::{Defer, Use, WithoutSemantics};
        match self {
            Self::Undecided { .. } => match action {
                Declare(_) => Ok(true),
                Decide(_) => Err(crate::DatagramUseError::Undeclared.into()),
            },
            Self::Without(_) => match action {
                Declare(WithoutSemantics) => Ok(false),
                _ => Err(crate::DatagramUseError::from(NoDatagramSemanticsError).into()),
            },
            Self::Declared {
                delivery: Delivery::Shared,
            } => match action {
                Declare(Defer) => Ok(false),
                Decide(_) => Ok(true),
                Declare(_) => Err(Error::Deferred),
            },
            Self::Declared {
                delivery: Delivery::Immediate,
            } => match action {
                Declare(Use) | Decide(Accept) => Ok(false),
                _ => Err(Error::Accepted),
            },
            Self::Declared {
                delivery: Delivery::Rejected,
            } => match action {
                Decide(Reject) => Ok(false),
                _ => Err(crate::DatagramsRejectedError.into()),
            },
            Self::Declared {
                delivery: Delivery::Waiting | Delivery::Final,
            } => Err(Error::ProtocolControlled),
        }
    }

    pub(super) fn waits_for_protocol(&self) -> bool {
        matches!(
            self,
            Self::Declared {
                delivery: Delivery::Waiting
            }
        )
    }

    pub(super) fn waiting(&self) -> bool {
        matches!(
            self,
            Self::Undecided { .. }
                | Self::Declared {
                    delivery: Delivery::Waiting | Delivery::Shared,
                    ..
                }
        )
    }
}

impl<Y: DatagramLayer> StreamDatagrams<Y> {
    pub(crate) fn require_declared(&self, stream: StreamId) -> Result<(), crate::DatagramUseError> {
        self.streams
            .get(&stream)
            .map_or(Ok(()), |tracked| tracked.semantics.require_declared())
    }

    pub(crate) fn apply(&mut self, stream: StreamId, action: Action) -> Result<(), Error> {
        use Action::{Decide, Declare};
        use DatagramDecision::{Accept, Reject};
        use DatagramDeclaration::{Defer, Use, WithoutSemantics};

        let tracked = self
            .streams
            .get_mut(&stream)
            .ok_or(Error::RequestReleased)?;
        if !tracked.semantics.needs_update(action)? {
            return Ok(());
        }
        match action {
            Declare(Use | Defer) => {
                let delivery = if matches!(action, Declare(Defer)) {
                    Delivery::Shared
                } else {
                    Delivery::Immediate
                };
                tracked.semantics = Semantics::Declared { delivery };
                // Nothing aborts a request with semantics.
                tracked.ends.let_both_go(&mut self.wakes);
                self.unclaimed
                    .transfer(stream, &mut tracked.queue, self.bounds.stream_queue);
                if delivery == Delivery::Immediate && !tracked.queue.is_empty() {
                    tracked.wake_receivers(&mut self.wakes);
                }
                self.forget_if_done(stream);
            }
            Declare(WithoutSemantics) => {
                if !self.without_semantics(stream) {
                    return Err(Error::RequestReleased);
                }
            }
            Decide(Accept) => {
                tracked.semantics = Semantics::Declared {
                    delivery: Delivery::Immediate,
                };
                if !tracked.queue.is_empty() {
                    tracked.wake_receivers(&mut self.wakes);
                }
            }
            Decide(Reject) => {
                tracked.semantics = Semantics::Declared {
                    delivery: Delivery::Rejected,
                };
                self.discard(stream);
            }
        }
        Ok(())
    }

    /// Hold back delivery for a declared request until its response.
    pub(crate) fn defer(&mut self, stream: StreamId) {
        if let Some(tracked) = self.streams.get_mut(&stream)
            && let Semantics::Declared { delivery, .. } = &mut tracked.semantics
            && matches!(*delivery, Delivery::Immediate | Delivery::Shared)
        {
            // A receiver may have stopped admitting new datagrams while
            // retaining the existing queue. Only a refusal clears it.
            *delivery = Delivery::Waiting;
        }
    }

    #[cfg(test)]
    pub(crate) fn awaits_response(&self, stream: StreamId) -> bool {
        self.streams
            .get(&stream)
            .is_some_and(|tracked| tracked.semantics.waiting() && tracked.receive == Side::Open)
    }

    /// Only the first acquisition for an undecided request needs to
    /// bind its notification channel. An acquisition is not a decision.
    pub(crate) fn acquire(
        &mut self,
        stream: StreamId,
        notify: impl FnOnce() -> super::RequestAbortHandle,
    ) -> Result<(), NoDatagramSemanticsError> {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        tracked.semantics.available()?;
        if let Semantics::Undecided { notification, .. } = &mut tracked.semantics {
            notification.get_or_insert_with(notify);
        }
        Ok(())
    }

    /// The application determined that this request has no semantics
    /// for HTTP datagrams. Both stream ends own their respective signals.
    pub(crate) fn without_semantics(&mut self, stream: StreamId) -> bool {
        let Some(tracked) = self.streams.get_mut(&stream) else {
            return false;
        };
        if matches!(tracked.semantics, Semantics::Without(_)) {
            return true;
        }
        let Semantics::Undecided {
            received,
            ref mut notification,
        } = tracked.semantics
        else {
            return false;
        };
        let Some(notice) = notification.take() else {
            return false;
        };
        tracked.semantics = Semantics::Without(notice);
        if received {
            self.unclaimed.extract(stream, |_, _| {});
            tracked.abort(stream, &mut self.aborts, &mut self.wakes);
        } else {
            // Receivers are finished, but an arriving datagram must
            // still be judged while the request stream is open.
            tracked.wake_receivers(&mut self.wakes);
        }
        true
    }

    /// Stop only the HTTP datagram receiving side. The HTTP stream and
    /// the ability to send HTTP datagrams are unchanged.
    pub(crate) fn stop_receiving(
        &mut self,
        stream: StreamId,
        discard: bool,
    ) -> Result<(), crate::DatagramUseError> {
        self.require_declared(stream)?;
        if let Some(tracked) = self.streams.get_mut(&stream) {
            // Closing admission is independent of delivery. A deferred
            // backlog remains unavailable until the decision is made.
            tracked.receive = Side::Closed;
            if discard {
                tracked.queue.clear();
            }
            if !tracked.semantics.waiting() || tracked.queue.is_empty() {
                tracked.wake_receivers(&mut self.wakes);
            }
            self.forget_if_done(stream);
        }
        Ok(())
    }

    /// The protocol owning the request has accepted the response.
    pub(crate) fn deliver(&mut self, stream: StreamId) {
        if let Some(tracked) = self.streams.get_mut(&stream)
            && let Semantics::Declared { delivery, .. } = &mut tracked.semantics
            && *delivery == Delivery::Waiting
        {
            *delivery = Delivery::Final;
            if !tracked.queue.is_empty() {
                tracked.wake_receivers(&mut self.wakes);
            }
        }
    }
}

impl<Y: DatagramLayer> StreamDatagramsRemains<Y> {
    pub(crate) fn require_declared(&self, stream: StreamId) -> Result<(), crate::DatagramUseError> {
        self.streams
            .get(&stream)
            .map_or(Ok(()), |kept| kept.semantics.require_declared())
    }

    /// The receive side may still have data that arrived before shutdown.
    /// A dead connection cannot sustain a new handshake.
    pub(crate) fn apply(
        &mut self,
        stream: StreamId,
        action: Action,
        end: hatate_connection::error::ConnectionEnd,
    ) -> Result<(), Error> {
        use Action::Declare;
        use DatagramDeclaration::{Defer, Use, WithoutSemantics};
        let ended =
            || Error::from(hatate_connection::error::ConnectionEndedError { end: end.clone() });
        let kept = self.streams.get_mut(&stream).ok_or_else(ended)?;
        if !kept.semantics.needs_update(action)? {
            return Ok(());
        }
        match action {
            Declare(Use) => self
                .declare(stream)
                .map_err(|source| crate::DatagramUseError::from(source).into()),
            Declare(WithoutSemantics) => {
                kept.semantics = Semantics::Without(());
                self.unclaimed.extract(stream, |_, _| {});
                Ok(())
            }
            Declare(Defer) | Action::Decide(_) => Err(ended()),
        }
    }

    /// The connection ended before delivery could be authorized.
    pub(crate) fn defer(&mut self, stream: StreamId) {
        if self.streams.get(&stream).is_some_and(|kept| {
            matches!(
                kept.semantics,
                Semantics::Declared {
                    delivery: Delivery::Immediate,
                    ..
                }
            )
        }) {
            self.discard(stream);
        }
    }
}
