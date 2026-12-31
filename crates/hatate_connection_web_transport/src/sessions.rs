//! The session of a connection, as the driver part of WebTransport keeps it
//! on the connection node ([`WebTransportSessions`]) and outside the tree
//! once ended ([`WebTransportSessionsRemains`]).
use alloc::vec::Vec;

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
    arrivals::{Arrived, OpenSides, SessionStreams},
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
/// The WebTransport session of a connection, as the driver part of
/// WebTransport keeps it on the connection node. At most one is active
/// even with flow control ([draft §5.1]). Not stable.
///
/// A session is kept from when the application declares it until its
/// final response rejects it, it is terminated ([draft §6]), or the
/// application holds neither end of its CONNECT stream.
///
/// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
pub struct WebTransportSessions<Y: WtLayer<R>, R> {
    pub(crate) streams: SessionStreams<Y, R>,
    pub(crate) layer: Y,
    /// The session of the connection, if there is one.
    session: Option<KeptSession>,
    /// The sides of CONNECT streams to abort once nothing borrows the
    /// connection. Their ends find the reason already.
    flow_control_aborts: Vec<(StreamId, StreamSide)>,
    /// Datagram cleanup requires a joint loan with the datagram part.
    pub(crate) close_datagrams: Option<CloseDatagrams>,
}

pub(crate) struct CloseDatagrams {
    pub(crate) stream: StreamId,
    pub(crate) discard: bool,
}
impl<Y: WtLayer<R>, R> ExternalAuthority for WebTransportSessions<Y, R> {
    type Authority = WebTransportAuthority;
}

/// What [`WebTransportSessions`] keeps outside the connection tree once the
/// connection ends cleanly: the active session that had not yet been
/// forgotten, if any. Not stable.
#[derive(Debug, Default)]
pub struct WebTransportSessionsRemains {
    session: Option<KeptSession>,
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
    /// Its CONNECT stream.
    stream: StreamId,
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

/// Another session is kept: the connection has at most one.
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

fn session_state(session: Option<&KeptSession>, stream: StreamId) -> SessionState {
    match session.filter(|session| session.stream == stream) {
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
    slot: &mut Option<KeptSession>,
    stream: StreamId,
    status: StatusCode,
) -> bool {
    let Some(session) = slot.as_mut().filter(|session| session.stream == stream) else {
        return false;
    };
    if session.phase == Phase::Declared
        && session.open.both()
        && state_for_final_response(status) == SessionState::Established
    {
        session.phase = Phase::Established;
        return false;
    }
    *slot = None;
    true
}

fn apply_released(slot: &mut Option<KeptSession>, stream: StreamId, side: StreamSide) {
    let Some(session) = slot.as_mut().filter(|session| session.stream == stream) else {
        return;
    };
    match side {
        StreamSide::Receive => session.reader_held = false,
        StreamSide::Send => session.writer_held = false,
    }
    if !session.reader_held && !session.writer_held {
        *slot = None;
    }
}

impl<Y: WtLayer<R>, R> WebTransportSessions<Y, R> {
    /// No session.
    pub(crate) fn new(layer: Y, early: crate::EarlyStreams, wakes: impl Fn() -> Wakes) -> Self {
        Self {
            session: None,
            flow_control_aborts: Vec::new(),
            close_datagrams: None,
            layer,
            streams: SessionStreams::new(early, wakes),
        }
    }

    pub(crate) fn incoming(&mut self, stream: Arrived<Y>, may_arrive: bool) {
        let state = self.state(stream.session());
        let pending = self
            .session
            .as_ref()
            .is_some_and(|session| matches!(session.phase, Phase::Declared));
        let eligible = may_arrive || self.streams.may_declare(stream.session());
        self.streams.incoming(stream, state, eligible, pending);
        if state != SessionState::Rejected {
            self.check_flow(false);
        }
    }

    pub(crate) fn check_flow(&mut self, scan: bool) {
        if let Some(flow) = &mut self.streams.live.flow
            && let Err(error) = flow.check(scan)
        {
            self.violation(error)
        }
    }
    pub(crate) fn drive_flow(&mut self, outer: &alloc::sync::Arc<core::task::Waker>) {
        self.streams.poll_rejected(outer);
        if let Err(error) = self.streams.live.drive_flow(outer) {
            self.violation(error)
        }
    }
    fn violation(&mut self, error: crate::FlowControlError) {
        let Some(session) = &self.session else { return };
        let id = session.stream;
        let established = session.phase == Phase::Established;
        let live = &mut self.streams.live;
        if let Some(flow) = &mut live.flow {
            flow.fail(error, &mut live.wakes)
        }
        if !established {
            self.abort_for_flow_control(id)
        }
        self.terminated(id);
        self.close_datagrams = Some(CloseDatagrams {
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
    /// [`AnotherSession`]: a session is kept already.
    pub(crate) fn declare(
        &mut self,
        stream: StreamId,
        abort: RequestAbortHandle,
        resets: crate::streams::StreamResets,
    ) -> Result<Option<SessionEnd>, AnotherSession> {
        let open = self.streams.open_sides(stream);
        if !open.both() {
            if self.session.is_none() {
                self.streams.live.end();
            }
            self.streams.inactive(stream);
            return Ok(Some(SessionEnd::ConnectClosed));
        }
        if self.session.is_some() {
            return Err(AnotherSession);
        }
        self.streams.claim(stream, resets);
        self.session = Some(KeptSession {
            stream,
            phase: Phase::Declared,
            reader_held: true,
            writer_held: true,
            open,
            abort,
        });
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
        let Some(session) = self
            .session
            .as_mut()
            .filter(|session| session.stream == stream)
        else {
            return;
        };
        for side in [StreamSide::Receive, StreamSide::Send] {
            if session.open.close(side) {
                session.abort.abort(side, RequestAbort::WtFlowControl);
                self.flow_control_aborts.push((stream, side));
                self.streams.live.note_later();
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
        if self.of(stream).is_some() {
            self.streams.end(stream, true);
            self.session = None;
        }
    }

    /// Whether the session on `stream` is kept.
    pub(crate) fn occupied(&self) -> bool {
        self.session.is_some()
    }
    pub(crate) fn keeps(&self, stream: StreamId) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| session.stream == stream)
    }

    /// The CONNECT stream of a session that waits for its final response.
    pub(crate) fn declared(&self) -> Option<StreamId> {
        self.session
            .as_ref()
            .filter(|session| session.phase == Phase::Declared)
            .map(|session| session.stream)
    }

    /// The state of the session on `stream`, which the application holds
    /// and did not see terminated: one that is not kept was rejected, and one
    /// that is never answered counts as rejected.
    pub(crate) fn state(&self, stream: StreamId) -> SessionState {
        session_state(self.session.as_ref(), stream)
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
        let rejected = apply_final_response(&mut self.session, stream, status);
        if self.state(stream) == SessionState::Established {
            self.streams.establish();
        } else {
            self.streams.end(stream, rejected);
        }
        rejected
    }

    /// The application no longer holds the reader or the writer of the
    /// request stream `stream`, as `side` names it: a session on the stream
    /// is forgotten once it holds neither.
    pub(crate) fn released(&mut self, stream: StreamId, side: StreamSide) {
        let live = self.of(stream).is_some();
        apply_released(&mut self.session, stream, side);
        if self.of(stream).is_none() {
            self.streams.end(stream, live);
        }
    }

    /// Extracts the active session record into [`WebTransportSessionsRemains`]
    /// just before the connection tree is dropped.
    pub(crate) fn take_remains(&mut self) -> WebTransportSessionsRemains {
        WebTransportSessionsRemains {
            session: self.session.take(),
        }
    }

    /// The session on `stream`, if it is the one kept.
    fn of(&mut self, stream: StreamId) -> Option<&mut KeptSession> {
        self.session
            .as_mut()
            .filter(|session| session.stream == stream)
    }
}

impl WebTransportSessionsRemains {
    /// The state of the retained session on `stream`, if any.
    pub(crate) fn state(&self, stream: StreamId) -> SessionState {
        session_state(self.session.as_ref(), stream)
    }

    /// Forgets the retained session on `stream` once terminated.
    pub(crate) fn terminated(&mut self, stream: StreamId) {
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.stream == stream)
        {
            self.session = None;
        }
    }

    /// Records a final response reached on `stream` after the connection ended,
    /// returning whether it rejected a retained session.
    pub(crate) fn final_response(&mut self, stream: StreamId, status: StatusCode) -> bool {
        apply_final_response(&mut self.session, stream, status)
    }

    /// Records that the reader or writer of `stream` was released after the
    /// connection ended, forgetting the session once neither end is held.
    pub(crate) fn released(&mut self, stream: StreamId, side: StreamSide) {
        apply_released(&mut self.session, stream, side);
    }
}

#[cfg(test)]
mod tests;
