//! The sessions of a connection, as the driver part of WebTransport keeps it
//! on the connection node ([`WebTransportSessions`]) and outside the tree
//! once ended ([`WebTransportSessionsRemains`]).
use alloc::{collections::BTreeMap, vec::Vec};
use core::num::NonZeroUsize;

use hatate_connection::{
    RemainsOfPart,
    driver_declarations::Wakes,
    protocol::{RequestAbort, RequestAbortHandle, StreamSide},
    quic::StreamId,
};
use iku_semantics::status::{StatusClass, StatusCode};
use nitori_driver::{driver::ExternalAuthority, id::Numbered};

use crate::{
    SessionEnd, SessionState,
    arrivals::{Arrivals, Arrived, OpenSides},
};
use hatate_connection::quic::WtLayer;

/// Authority proof granting external mutable access to [`WebTransportSessions`]
/// and [`WebTransportSessionsRemains`].
#[derive(Clone, Copy)]
pub struct WebTransportAuthority(());

impl WebTransportAuthority {
    pub(crate) const fn grant() -> Self {
        Self(())
    }
}

/// Component identifier shared by all transport layer choices.
#[derive(Numbered)]
pub struct SessionsTag;
impl<Y: WtLayer<R>, R> Numbered for WebTransportSessions<Y, R> {
    type Number = <SessionsTag as Numbered>::Number;
}
/// The WebTransport sessions of a connection, as the driver part of
/// WebTransport keeps it on the connection node. Concurrent sessions require
/// negotiated flow control ([draft §5.1]). Not stable.
///
/// A session is kept from when the application declares it until its
/// final response rejects it, it is terminated ([draft §6]), or the
/// application holds neither end of its CONNECT stream.
///
/// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
pub struct WebTransportSessions<Y: WtLayer<R>, R> {
    pub(crate) streams: Arrivals<Y, R>,
    pub(crate) layer: Y,
    pub(crate) max_sessions: NonZeroUsize,
    sessions: BTreeMap<StreamId, KeptSession>,
    /// The sides of CONNECT streams to abort once nothing borrows the
    /// connection. Their ends find the reason already.
    flow_control_aborts: Vec<(StreamId, StreamSide)>,
    /// Datagram cleanup requires a joint loan with the datagram part.
    pub(crate) close_datagrams: Vec<CloseDatagrams>,
}

pub(crate) struct CloseDatagrams {
    pub(crate) stream: StreamId,
    pub(crate) discard: bool,
}
impl<Y: WtLayer<R>, R> ExternalAuthority for WebTransportSessions<Y, R> {
    type Authority = WebTransportAuthority;
}

/// What [`WebTransportSessions`] keeps outside the connection tree once the
/// connection ends cleanly: all sessions still kept. Not stable.
#[derive(Debug, Default)]
pub struct WebTransportSessionsRemains {
    sessions: BTreeMap<StreamId, KeptSession>,
}

impl ExternalAuthority for WebTransportSessionsRemains {
    type Authority = WebTransportAuthority;
}

impl RemainsOfPart for WebTransportSessionsRemains {
    type Part = crate::Part;
}

/// A session that was declared, and not rejected.
#[derive(Debug)]
struct KeptSession {
    /// Legacy sessions cannot share the connection.
    pooled: bool,
    /// Whether its final response was reached.
    phase: Phase,
    /// Whether the application holds the reader of the CONNECT stream.
    reader_held: bool,
    /// Whether the application holds the writer of the CONNECT stream.
    writer_held: bool,
    /// The sides of the CONNECT stream that can still be aborted.
    open: OpenSides,
    /// Leaves the reason of an abort for the ends of the CONNECT stream.
    abort: RequestAbortHandle,
}

/// Where a kept session is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Before its final response.
    Declared,
    /// Before its final response, which can no longer be written or read whole.
    /// The application still ends the session.
    Unanswered,
    /// Its final response had a 2xx status.
    Established,
}

/// No slot is available for this declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnotherSession;

/// Maps a final response status code to the resulting [`SessionState`].
pub(crate) fn state_for_final_response(status: StatusCode) -> SessionState {
    if status.class() == StatusClass::Successful && !matches!(status.get(), 204..=206) {
        SessionState::Established
    } else {
        SessionState::Rejected
    }
}

fn session_state(session: Option<&KeptSession>) -> SessionState {
    match session {
        Some(KeptSession {
            phase: Phase::Declared,
            ..
        }) => SessionState::Declared,
        Some(KeptSession {
            phase: Phase::Established,
            ..
        }) => SessionState::Established,
        Some(KeptSession {
            phase: Phase::Unanswered,
            ..
        })
        | None => SessionState::Rejected,
    }
}

fn apply_final_response(
    sessions: &mut BTreeMap<StreamId, KeptSession>,
    stream: StreamId,
    status: StatusCode,
) -> bool {
    let Some(session) = sessions.get_mut(&stream) else {
        return false;
    };
    if session.phase == Phase::Declared
        && session.open.both()
        && state_for_final_response(status) == SessionState::Established
    {
        session.phase = Phase::Established;
        return false;
    }
    sessions.remove(&stream);
    true
}

fn apply_released(
    sessions: &mut BTreeMap<StreamId, KeptSession>,
    stream: StreamId,
    side: StreamSide,
) {
    let Some(session) = sessions.get_mut(&stream) else {
        return;
    };
    match side {
        StreamSide::Receive => session.reader_held = false,
        StreamSide::Send => session.writer_held = false,
    }
    if !session.reader_held && !session.writer_held {
        sessions.remove(&stream);
    }
}

impl<Y: WtLayer<R>, R> WebTransportSessions<Y, R> {
    /// No session.
    pub(crate) fn new(layer: Y, early: crate::EarlyStreams, wakes: impl Fn() -> Wakes) -> Self {
        Self {
            sessions: BTreeMap::new(),
            max_sessions: NonZeroUsize::MIN,
            flow_control_aborts: Vec::new(),
            close_datagrams: Vec::new(),
            layer,
            streams: Arrivals::new(early, wakes),
        }
    }

    pub(crate) fn incoming(&mut self, stream: Arrived<Y>, may_arrive: bool) {
        let id = stream.session();
        let state = self.state(id);
        let eligible = may_arrive || self.streams.may_declare(id);
        self.streams.incoming(stream, state, eligible);
        if state != SessionState::Rejected {
            self.check_flow(id, false);
        }
    }

    fn check_flow(&mut self, id: StreamId, scan: bool) {
        if let Some(streams) = self.streams.active.get_mut(&id)
            && let Some(flow) = &mut streams.live.flow
            && let Err(error) = flow.check(scan)
        {
            self.violation(id, error)
        }
    }

    pub(crate) fn drive_flow(&mut self, outer: &alloc::sync::Arc<core::task::Waker>) {
        self.streams.poll_rejected(outer);
        // Removing a failed session invalidates the iterator. Snapshot only
        // failures, at most one per admitted session in this turn.
        let mut failures = Vec::new();
        for (&id, streams) in &mut self.streams.active {
            if let Err(error) = streams.live.drive_flow(outer) {
                failures.push((id, error));
            }
        }
        for (id, error) in failures {
            self.violation(id, error);
        }
    }

    fn violation(&mut self, id: StreamId, error: crate::FlowControlError) {
        let established = self.state(id) == SessionState::Established;
        let live = &mut self.streams.active.get_mut(&id).expect("active flow").live;
        if let Some(flow) = &mut live.flow {
            flow.fail(error, &mut live.wakes)
        }
        if !established {
            self.abort_for_flow_control(id)
        }
        self.terminated(id);
        self.close_datagrams.push(CloseDatagrams {
            stream: id,
            discard: !established,
        });
    }

    pub(crate) fn unclaimed_response(&mut self, id: StreamId) {
        if self.of(id).is_none() {
            self.streams.inactive(id);
        }
    }

    /// Keeps the session that the application declares on the request
    /// stream `stream`, before its final response. `abort` is that of the
    /// request. A CONNECT side already closed ends the session immediately
    /// (draft §6), without reserving the slot.
    ///
    /// # Errors
    ///
    /// [`AnotherSession`]: the connection cannot admit another session.
    pub(crate) fn declare(
        &mut self,
        stream: StreamId,
        abort: RequestAbortHandle,
        resets: crate::streams::StreamResets,
        peer: crate::flow::Limits,
        signal: &mut crate::flow::Signal,
    ) -> Result<Option<SessionEnd>, AnotherSession> {
        let open = self.streams.open_sides(stream);
        if !open.both() {
            self.streams.inactive(stream);
            return Ok(Some(SessionEnd::ConnectClosed));
        }
        let pooled = resets == crate::streams::StreamResets::Reliable
            && self.streams.local.negotiated_with(peer);
        if self.sessions.len() >= self.max_sessions.get()
            || self.sessions.contains_key(&stream)
            // A non-poolable session is always the sole entry.
            || self.sessions.values().next().is_some_and(|other| !pooled || !other.pooled)
        {
            return Err(AnotherSession);
        }
        self.streams.claim(stream, resets, peer, signal);
        self.sessions.insert(
            stream,
            KeptSession {
                pooled,
                phase: Phase::Declared,
                reader_held: true,
                writer_held: true,
                open,
                abort,
            },
        );
        self.check_flow(stream, true);
        Ok(None)
    }

    /// `side` closed. Returns whether this ended the handshake waits.
    pub(crate) fn side_closed(&mut self, stream: StreamId, side: StreamSide) -> bool {
        self.streams.side_closed(stream, side);
        if let Some(session) = self.of(stream) {
            session.open.close(side);
        }
        self.unanswered(stream)
    }

    /// Aborts the sides of the CONNECT stream `stream` that are open, because
    /// the peer broke the flow control of the session: the ends find the reason
    /// from now on, and the QUIC stream is reset and stopped once nothing
    /// borrows the connection
    /// ([`take_flow_control_aborts`](Self::take_flow_control_aborts)). The
    /// session stays until it is terminated or released.
    pub(crate) fn abort_for_flow_control(&mut self, stream: StreamId) {
        let Some(session) = self.sessions.get_mut(&stream) else {
            return;
        };
        for side in [StreamSide::Receive, StreamSide::Send] {
            if session.open.close(side) {
                session.abort.abort(side, RequestAbort::WtFlowControl);
                self.flow_control_aborts.push((stream, side));
                self.streams.background.note_later();
            }
        }
    }

    /// The sides that are to be aborted with
    /// [`RequestAbort::WtFlowControl`] now.
    pub(crate) fn take_flow_control_aborts(&mut self) -> Vec<(StreamId, StreamSide)> {
        core::mem::take(&mut self.flow_control_aborts)
    }

    /// The final response of the declared session on `stream` can no longer be
    /// written or read whole, so the session is never established: its streams
    /// end as for one that is rejected. It still counts as the session of the
    /// connection until it is terminated or released. Whether it was declared.
    pub(crate) fn unanswered(&mut self, stream: StreamId) -> bool {
        match self.of(stream) {
            Some(session) if session.phase == Phase::Declared => {
                session.phase = Phase::Unanswered;
            }
            _ => return false,
        }
        self.streams.end(stream, true);
        true
    }

    /// The session on `stream` was terminated ([draft §6]): it no longer
    /// counts as the session of the connection, and another may be
    /// declared.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    pub(crate) fn terminated(&mut self, stream: StreamId) {
        if let Some(session) = self.sessions.remove(&stream) {
            self.streams.end(stream, session.phase == Phase::Declared);
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.sessions.len()
    }

    pub(crate) fn keeps(&self, stream: StreamId) -> bool {
        self.sessions.contains_key(&stream)
    }

    pub(crate) fn declared(&self) -> impl Iterator<Item = StreamId> + '_ {
        self.sessions
            .iter()
            .filter_map(|(&id, s)| (s.phase == Phase::Declared).then_some(id))
    }

    /// The state of the session on `stream`, which the application holds
    /// and did not see terminated: one that is not kept was rejected, and one
    /// that is never answered counts as rejected.
    pub(crate) fn state(&self, stream: StreamId) -> SessionState {
        session_state(self.sessions.get(&stream))
    }

    /// The final response of the request on `stream` was reached with
    /// `status`: a session on the stream is established by a 2xx status,
    /// and rejected by another ([draft §3.2]), or by 204, 205 and 206, which
    /// a response that uses the Capsule Protocol does not have
    /// ([RFC 9297 §3.2]). Whether it rejected a session, which is
    /// forgotten.
    ///
    /// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
    /// [RFC 9297 §3.2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-3.2
    pub(crate) fn final_response(&mut self, stream: StreamId, status: StatusCode) -> bool {
        let pending = self.state(stream) == SessionState::Declared;
        let rejected = apply_final_response(&mut self.sessions, stream, status);
        if self.state(stream) == SessionState::Established {
            self.streams.establish(stream);
        } else {
            self.streams.end(stream, pending);
        }
        rejected
    }

    /// The application no longer holds the reader or the writer of the
    /// request stream `stream`, as `side` names it: a session on the stream
    /// is forgotten once it holds neither.
    pub(crate) fn released(&mut self, stream: StreamId, side: StreamSide) {
        let pending = self.state(stream) == SessionState::Declared;
        apply_released(&mut self.sessions, stream, side);
        if self.of(stream).is_none() {
            self.streams.end(stream, pending);
        }
    }

    /// Extracts the active session record into [`WebTransportSessionsRemains`]
    /// just before the connection tree is dropped.
    pub(crate) fn take_remains(&mut self) -> WebTransportSessionsRemains {
        WebTransportSessionsRemains {
            sessions: core::mem::take(&mut self.sessions),
        }
    }

    /// The session on `stream`, if it is the one kept.
    fn of(&mut self, stream: StreamId) -> Option<&mut KeptSession> {
        self.sessions.get_mut(&stream)
    }
}

impl WebTransportSessionsRemains {
    /// The state of the retained session on `stream`, if any.
    pub(crate) fn state(&self, stream: StreamId) -> SessionState {
        session_state(self.sessions.get(&stream))
    }

    /// Forgets the retained session on `stream` once terminated.
    pub(crate) fn terminated(&mut self, stream: StreamId) {
        self.sessions.remove(&stream);
    }

    /// Records a final response reached on `stream` after the connection ended,
    /// returning whether it rejected a retained session.
    pub(crate) fn final_response(&mut self, stream: StreamId, status: StatusCode) -> bool {
        apply_final_response(&mut self.sessions, stream, status)
    }

    /// Records that the reader or writer of `stream` was released after the
    /// connection ended, forgetting the session once neither end is held.
    pub(crate) fn released(&mut self, stream: StreamId, side: StreamSide) {
        apply_released(&mut self.sessions, stream, side);
    }
}

#[cfg(test)]
mod tests;
