//! The shared session and the three owners of CONNECT.
use super::{
    ConnectReader, ConnectWriter, MetadataOf, NextEventError, ReceiveErrorOf, ReceivedClose,
    Session, SessionEnd, TerminatedSessionError, WebTransportConnection, WtDatagramReceiver,
    WtDatagramSender, event::Progress, forget,
};
use alloc::boxed::Box;
use core::{
    pin::Pin,
    task::{Context, Poll, ready},
};
use hatate_connection::{
    ConnectionHandle, ContentView, HttpReceive, ReadRequestStreamError, RequestStreamRole,
    driver_declarations::{HeldWakes, Steps, Wakes, catch},
    quic::StreamId,
};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::{CapsuleHeader, CapsuleType};
use nitori_sync::{MutState, SharedState, TurnQueue};
use sakuya_var_int::VarInt;

mod automatic;
mod closing;
mod given_up;
#[cfg(test)]
mod tests;
mod tree;
mod waits;
use closing::Closing;
pub(super) use given_up::WriterEnd;
use given_up::{GivenUpConnect, StoppedReader};
use tree::Resident;
pub(super) use waits::{Task, Waits};

/// The shared session and the three owners of CONNECT. Poll the driver until it
/// returns, even when neither application direction currently needs work.
#[must_use = "poll the session driver to process the CONNECT stream"]
pub struct RunningSession<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: SessionStorage<S, R>,
> {
    /// Clone this to open and accept data streams and exchange datagrams.
    pub session: crate::SharedSession<S>,
    /// Drives the CONNECT stream between transfers to the application.
    pub driver: SessionDriver<S, R, Y>,
    /// Receives events in order, one at a time.
    pub reader: SessionReader<S, R, Y>,
    /// Sends one capsule at a time.
    pub writer: SessionWriter<S, R, Y>,
}

/// The single resident driver of an established session.
///
/// It returns when the session has ended. If this endpoint closed or finished the
/// session, that is once the peer ended its side of the CONNECT stream too, or the
/// connection ended: a client that closes the connection after that does not take
/// the close of the session from the peer ([draft §6]). The other handles tell the
/// end of the session right away.
///
/// While it waits it drops what the peer still sends, and does not ask it to stop:
/// a transport can answer that with a reset before the application there has read
/// the close. A peer that leaves its side open keeps the driver waiting, so give
/// the wait a timeout. Dropping the driver ends the wait and stops the peer with
/// WT_SESSION_GONE.
///
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
#[must_use = "the CONNECT stream needs its session driver to be polled"]
pub struct SessionDriver<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: MutState<State = SessionCore<S, R>>,
> {
    state: Y,
    connection: ConnectionHandle<S>,
    role: core::marker::PhantomData<fn() -> R>,
    /// This endpoint closed the session, and the peer did not yet.
    enabled: bool,
    closing: Option<Closing<S>>,
    automatic: Option<automatic::Automatic<S, R>>,
}
impl<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: MutState<State = SessionCore<S, R>>,
> Unpin for SessionDriver<S, R, Y>
{
}
/// The application reader of an established session.
#[must_use = "dropping the reader skips future capsule deliveries"]
pub struct SessionReader<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: SessionStorage<S, R>,
>(pub(super) Shared<S, R, Y>);
/// The application writer of an established session.
#[must_use = "use this writer to send session control capsules"]
pub struct SessionWriter<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: SessionStorage<S, R>,
>(pub(super) Shared<S, R, Y>);

impl<S: WebTransportConnection + 'static, R: RequestStreamRole> Session<S, R> {
    pub(super) fn start(self) -> SessionCore<S, R> {
        debug_assert_eq!(self.phase, super::SessionState::Established);
        let session = self.share();
        let ConnectReader {
            reader: Some(mut reader),
        } = self.reader
        else {
            unreachable!("only a rejected session can have lent its body")
        };
        // The driver reads while the state of the session is borrowed. A stop of
        // the peer, or the release of the stream, may wake a task that uses the
        // session, so the reader keeps both until it is dropped, which is when
        // nothing borrows the state ([`GivenUpConnect`]).
        reader.defer_stops();
        let connection = self.connection;
        let enabled = self.signal.enabled();
        let work = Work {
            enabled,
            signal: self.signal,
            automatic: false,
            reader: BodyReader::Ready(reader),
            writer: self.writer,
            delivery: self.datagram_receiver,
            _sender: self.datagram_sender,
            life: Life::Live,
            read: ReadTurn::Driver,
            unread: VarInt::ZERO,
            waits: Waits::new(),
            driven: true,
            skip: false,
            writing: false,
        };
        SessionCore {
            session,
            connection,
            enabled,
            state: State::Running(Resident::new(work)),
            claimed: false,
            reader: ReaderSlot::Unclaimed,
            writers: TurnQueue::new(),
        }
    }
}

#[derive(PartialEq, Eq)]
enum ReaderSlot {
    Unclaimed,
    Taken,
    Skipped,
}

/// Passive CONNECT state returned by a successful handshake.
#[must_use = "claim the session driver before using the session"]
pub struct SessionCore<S: WebTransportConnection + 'static, R: RequestStreamRole> {
    /// Access to streams and datagrams.
    pub session: crate::SharedSession<S>,
    connection: ConnectionHandle<S>,
    state: State<S, R>,
    enabled: bool,
    claimed: bool,
    reader: ReaderSlot,
    pub(super) writers: TurnQueue,
}

/// Caller-selected shared storage of the session.
pub trait SessionStorage<S: WebTransportConnection + 'static, R: RequestStreamRole>:
    SharedState<State = SessionCore<S, R>> + Clone
{
}
impl<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: SharedState<State = SessionCore<S, R>> + Clone,
> SessionStorage<S, R> for Y
{
}

/// Single-threaded storage for a session.
pub type LocalSession<S, R> = alloc::rc::Rc<core::cell::RefCell<SessionCore<S, R>>>;

/// A role was requested outside its construction window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, snafu::Snafu)]
#[snafu(module)]
pub enum SessionClaimError {
    /// Only a single driver can poll CONNECT.
    #[snafu(display("session driver already claimed"))]
    DriverClaimed,
    /// Writers need a driver to advance the session.
    #[snafu(display("claim the session driver first"))]
    DriverUnclaimed,
    /// The reader was already claimed or skipped.
    #[snafu(display("session reader unavailable"))]
    ReaderUnavailable,
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole> SessionCore<S, R> {
    /// Start all roles using single-threaded storage.
    pub fn run_local(self) -> RunningSession<S, R, LocalSession<S, R>> {
        self.run_with(|core| alloc::rc::Rc::new(core::cell::RefCell::new(core)))
            .expect("fresh local session")
    }
    /// Wrap the core and claim the roles in delivery order.
    pub fn run_with<Y: SessionStorage<S, R>>(
        self,
        wrap: impl FnOnce(Self) -> Y,
    ) -> Result<RunningSession<S, R, Y>, SessionClaimError> {
        let session = self.session.clone();
        let state = wrap(self);
        let reader = SessionReader::new(state.clone())?;
        let driver = SessionDriver::new(state.clone())?;
        let writer = SessionWriter::new(state)?;
        Ok(RunningSession {
            session,
            driver,
            reader,
            writer,
        })
    }
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>>
    Shared<S, R, Y>
{
    fn attach(
        state: Y,
        check: impl FnOnce(&mut SessionCore<S, R>) -> Result<(), SessionClaimError>,
    ) -> Result<Self, SessionClaimError> {
        let connection = state.with(|core| {
            check(core)?;
            Ok::<_, SessionClaimError>(core.connection.clone())
        })?;
        Ok(Self {
            state,
            connection,
            role: core::marker::PhantomData,
        })
    }
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>>
    SessionReader<S, R, Y>
{
    /// Claim ordered delivery before constructing the driver.
    pub fn new(state: Y) -> Result<Self, SessionClaimError> {
        Shared::attach(state, |core| {
            if core.claimed || core.reader != ReaderSlot::Unclaimed {
                return Err(SessionClaimError::ReaderUnavailable);
            }
            core.reader = ReaderSlot::Taken;
            Ok(())
        })
        .map(Self)
    }
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>> Drop
    for SessionReader<S, R, Y>
{
    fn drop(&mut self) {
        operate(&self.0.state, |core, later| {
            core.reader = ReaderSlot::Skipped;
            let _ = core.state.visit(later, |work| {
                work.skip = true;
                work.read = ReadTurn::Driver;
                work.waits.forget(Task::Reading);
                work.waits.forget(Task::AdvanceData);
                work.waits.wake(Task::Resident);
            });
        });
    }
}
impl<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: MutState<State = SessionCore<S, R>>,
> SessionDriver<S, R, Y>
{
    /// Claim the driver once. Omitted application reads are skipped.
    pub fn new(mut state: Y) -> Result<Self, SessionClaimError> {
        let mut skip = false;
        let mut enabled = false;
        let connection = state.with_mut(|core| {
            if core.claimed {
                return Err(SessionClaimError::DriverClaimed);
            }
            core.claimed = true;
            enabled = core.enabled;
            if core.reader == ReaderSlot::Unclaimed {
                core.reader = ReaderSlot::Skipped;
                skip = true;
            }
            Ok(core.connection.clone())
        })?;
        if skip {
            operate(&mut state, |core, later| {
                let _ = core.state.visit(later, |work| work.skip = true);
            });
        }
        Ok(Self {
            state,
            connection,
            role: core::marker::PhantomData,
            enabled,
            closing: None,
            automatic: None,
        })
    }

    fn with_connection<'a, T>(
        &'a mut self,
        op: impl FnOnce(&mut State<S, R>, &mut Later<'a, S, R>) -> T,
    ) -> T {
        let connection = &self.connection;
        operate(&mut self.state, |core, later| {
            if matches!(core.state, State::Running(_)) {
                later.held = Some(HeldWakes::new(connection));
            }
            op(&mut core.state, later)
        })
    }
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>>
    SessionWriter<S, R, Y>
{
    /// Attach another writer. Complete capsules take FIFO turns.
    pub fn new(state: Y) -> Result<Self, SessionClaimError> {
        Shared::attach(state, |core| {
            if core.claimed {
                Ok(())
            } else {
                Err(SessionClaimError::DriverUnclaimed)
            }
        })
        .map(Self)
    }
}

pub(super) struct Work<S: WebTransportConnection, R: RequestStreamRole> {
    pub(super) reader: BodyReader<S, R>,
    pub(super) writer: ConnectWriter<S, R>,
    delivery: WtDatagramReceiver<S>,
    _sender: WtDatagramSender<S>,
    pub(super) life: Life<S>,
    pub(super) read: ReadTurn<MetadataOf<S>>,
    pub(super) unread: VarInt,
    pub(super) waits: Waits,
    /// The driver is there, to wait for the peer after a close.
    driven: bool,
    pub(super) skip: bool,
    pub(super) writing: bool,
    pub(super) automatic: bool,
    enabled: bool,
    signal: crate::flow::Signal,
}

// A poll of the capsule payload may call application code. While the
// poll holds the reader, the driver can still accept a termination and
// record which STOP_SENDING to issue on return.
pub(super) enum BodyReader<S: WebTransportConnection, R: RequestStreamRole> {
    Ready(HttpReceive<S, R>),
    Polling {
        id: StreamId,
        stop: Option<ErrorCode>,
    },
    /// The session ended. The operation that borrows it stops the peer when
    /// it no longer does, or leaves that to the driver after a close of this
    /// endpoint.
    Stopping {
        reader: HttpReceive<S, R>,
        code: ErrorCode,
    },
    /// The reader was taken, to stop the peer or to wait for its end.
    Stopped {
        id: StreamId,
    },
}

impl<S: WebTransportConnection, R: RequestStreamRole> BodyReader<S, R> {
    fn id(&self) -> StreamId {
        match self {
            Self::Ready(reader) | Self::Stopping { reader, .. } => reader.id(),
            Self::Polling { id, .. } | Self::Stopped { id } => *id,
        }
    }

    pub(super) fn content(&mut self) -> ContentView<'_, S, R> {
        let Self::Ready(reader) = self else {
            unreachable!("only the owner of the read turn can lend DATA")
        };
        reader.content_view()
    }

    pub(super) fn take_for_poll(&mut self) -> HttpReceive<S, R> {
        let loan = Self::Polling {
            id: self.id(),
            stop: None,
        };
        let Self::Ready(reader) = core::mem::replace(self, loan) else {
            unreachable!("there is a single application reader")
        };
        reader
    }

    /// Takes the reader back after a poll, to be stopped if the session ended
    /// meanwhile.
    pub(super) fn returned(&mut self, reader: HttpReceive<S, R>) {
        let Self::Polling { stop, .. } = self else {
            unreachable!("only the current poll can return the reader")
        };
        *self = match *stop {
            Some(code) => Self::Stopping { reader, code },
            None => Self::Ready(reader),
        };
    }

    /// Has the operation stop the peer with `code`, or leave that to the driver,
    /// when it no longer borrows the session. The session ends, and reads no
    /// more.
    pub(super) fn stop_later(&mut self, code: ErrorCode) {
        let stopped = Self::Stopped { id: self.id() };
        *self = match core::mem::replace(self, stopped) {
            Self::Ready(reader) => Self::Stopping { reader, code },
            Self::Polling { id, .. } => Self::Polling {
                id,
                stop: Some(code),
            },
            done => done,
        };
    }
}

pub(super) enum ReadTurn<M> {
    Driver,
    Offered(CapsuleHeader<CapsuleType, M>),
    Drain(CapsuleHeader<CapsuleType, M>),
    // A blocked application read can ask the resident for the next frame
    // ([`Task::AdvanceData`]).
    Taken,
}

pub(super) enum Life<S: WebTransportConnection> {
    Live,
    LocalClose,
    PeerClose,
    Done(Outcome<S>),
}

// Only the reader takes a detail, once. The cause stays for everyone.
pub(super) enum Outcome<S: WebTransportConnection> {
    // The session ended when the close was received. The tail check
    // decides what the reader gets, even when the peer resets before FIN.
    PeerClose(Result<ReceivedClose<MetadataOf<S>>, ReadRequestStreamError<ReceiveErrorOf<S>>>),
    Failure(NextEventError<ReceiveErrorOf<S>>),
    End(SessionEnd),
}
impl<S: WebTransportConnection> Outcome<S> {
    pub(super) fn end(&self) -> SessionEnd {
        match self {
            Self::PeerClose(_) => SessionEnd::PeerClosed,
            Self::Failure(NextEventError::FlowControl { source }) => {
                SessionEnd::FlowControl { source: *source }
            }
            Self::Failure(_) => SessionEnd::ReadFailed,
            Self::End(end) => *end,
        }
    }
    pub(super) fn take(&mut self) -> Self {
        let end = self.end();
        core::mem::replace(self, Self::End(end))
    }
}
impl<S: WebTransportConnection, R: RequestStreamRole> Work<S, R> {
    pub(super) fn end(&self) -> Option<SessionEnd> {
        match &self.life {
            Life::Live => self
                .signal
                .error()
                .map(|source| SessionEnd::FlowControl { source }),
            Life::PeerClose => Some(SessionEnd::PeerClosed),
            Life::LocalClose => Some(SessionEnd::LocallyClosed),
            Life::Done(out) => Some(out.end()),
        }
    }
    pub(super) fn polling(&self) -> bool {
        matches!(self.reader, BodyReader::Polling { .. }) || self.writer.polling()
    }

    pub(super) fn close_directions(&mut self) {
        if matches!(self.life, Life::Live) {
            forget(&self.delivery, self.reader.id());
        }
    }
    pub(super) fn done(&mut self, result: Outcome<S>) {
        self.life = Life::Done(result);
        for task in [
            Task::AdvanceData,
            Task::Reading,
            Task::Writing,
            Task::Resident,
        ] {
            self.waits.wake(task);
        }
    }
    pub(super) fn interrupt(&mut self, result: Outcome<S>, code: ErrorCode) {
        self.close_directions();
        self.reader.stop_later(code);
        self.writer.reset_later(code);
        self.done(result);
    }
}

enum State<S: WebTransportConnection + 'static, R: RequestStreamRole> {
    Running(Resident<S, R>),
    Ended {
        outcome: Outcome<S>,
        /// After a close of this endpoint, for the driver, which waits for the peer.
        reader: Option<Box<StoppedReader<S, R>>>,
    },
}
pub(super) struct Shared<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: SessionStorage<S, R>,
> {
    pub(super) state: Y,
    role: core::marker::PhantomData<fn() -> R>,
    connection: ConnectionHandle<S>,
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>> Clone
    for Shared<S, R, Y>
{
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            role: core::marker::PhantomData,
            connection: self.connection.clone(),
        }
    }
}

/// What an operation leaves to do when nothing borrows the session, in this
/// order.
struct Later<'a, S: WebTransportConnection + 'static, R: RequestStreamRole> {
    /// The ends of the CONNECT stream, to stop, finish or reset.
    connect: GivenUpConnect<S, R>,
    /// What the connection keeps for later.
    held: Option<HeldWakes<'a, S>>,
    /// The tree of a session that ended, to drop.
    tree: Option<Resident<S, R>>,
    notify_driver: bool,
    outer: nitori_driver::driver::OuterWake,
    wakes: Wakes,
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>>
    Shared<S, R, Y>
{
    /// Waking a task may run it there and then, and dropping a waker may drop
    /// its task, which uses the session. So neither happens while the session
    /// is borrowed, nor does what has the QUIC layer wake a task.
    fn with<'a, T>(&'a self, op: impl FnOnce(&mut State<S, R>, &mut Later<'a, S, R>) -> T) -> T {
        operate(&self.state, |core, later| op(&mut core.state, later))
    }
    /// As [`with`](Self::with), for an operation that uses the connection,
    /// whose wakers wait as well.
    fn with_connection<'a, T>(
        &'a self,
        op: impl FnOnce(&mut State<S, R>, &mut Later<'a, S, R>) -> T,
    ) -> T {
        self.with(|state, later| {
            if let State::Running(_) = state {
                later.held = Some(HeldWakes::new(&self.connection));
            }
            op(state, later)
        })
    }

    pub(super) fn visit<T>(
        &self,
        action: impl FnOnce(&mut Work<S, R>) -> T,
    ) -> Result<T, TerminatedSessionError> {
        self.with_connection(|state, later| {
            state
                .visit(later, action)
                .map_err(|out| TerminatedSessionError { end: out.end() })
        })
    }

    /// As [`visit`](Self::visit), for an `action` that does not use the
    /// connection, which then need not be fit for use.
    pub(super) fn visit_only<T>(
        &self,
        action: impl FnOnce(&mut Work<S, R>) -> T,
    ) -> Result<T, TerminatedSessionError> {
        self.with(|state, later| {
            state
                .visit(later, action)
                .map_err(|out| TerminatedSessionError { end: out.end() })
        })
    }

    /// As [`visit_only`](Self::visit_only), with `last` for a session that
    /// ended, which may take its outcome.
    pub(super) fn read_only<T>(
        &self,
        action: impl FnOnce(&mut Work<S, R>) -> T,
        last: impl FnOnce(&mut Outcome<S>) -> T,
    ) -> T {
        self.with(|state, later| state.visit(later, action).unwrap_or_else(last))
    }
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole> State<S, R> {
    // Never return a borrow into the tree. Transfer the single result to
    // the outside before the tree and both of its stream ends are dropped.
    fn visit<T>(
        &mut self,
        later: &mut Later<'_, S, R>,
        action: impl FnOnce(&mut Work<S, R>) -> T,
    ) -> Result<T, &mut Outcome<S>> {
        if let Self::Running(driver) = self {
            let result = driver.lend(&mut later.outer, |work| {
                let value = action(work);
                let finished = if !work.polling()
                    && let Life::Done(out) = &mut work.life
                {
                    later.notify_driver = work.driven;
                    let out = out.take();
                    let reader = match out.end() {
                        SessionEnd::LocallyClosed if work.driven => {
                            StoppedReader::take_from(work).map(Box::new)
                        }
                        _ => None,
                    };
                    Some((out, reader))
                } else {
                    None
                };
                later.wakes.collect(work.waits.wakes_mut());
                later.connect.take_from(work);
                (value, finished)
            });
            if let Some((value, done)) = result {
                if let Some((outcome, reader)) = done {
                    self.end(outcome, reader, later);
                }
                return Ok(value);
            }
            // The root has no removal requests. Its only other exit is
            // the driver's recovery after unwinding through an operation.
            self.end(Outcome::End(SessionEnd::DriverDropped), None, later);
        }
        let Self::Ended { outcome, .. } = self else {
            unreachable!("the only running arm returned above")
        };
        Err(outcome)
    }

    fn end(
        &mut self,
        outcome: Outcome<S>,
        reader: Option<Box<StoppedReader<S, R>>>,
        later: &mut Later<'_, S, R>,
    ) {
        if let Self::Running(tree) = core::mem::replace(self, Self::Ended { outcome, reader }) {
            later.tree = Some(tree);
        }
    }
}

impl<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: MutState<State = SessionCore<S, R>>,
> Future for SessionDriver<S, R, Y>
{
    type Output = SessionEnd;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(closing) = &mut this.closing {
            ready!(closing.poll_ended(cx));
            this.closing = None;
            return Poll::Ready(SessionEnd::LocallyClosed);
        }
        if this.enabled {
            this.check_flow(cx);
        }
        let mut waker = Some(cx.waker().clone());
        let mut resident = Some(cx.waker().clone());
        let ended = this.with_connection(|state, later| {
            if let State::Running(driver) = state {
                driver.advance(&mut waker, &mut later.outer);
                let _ = state.visit(later, |work| {
                    if matches!(work.life, Life::Done(_)) && work.polling() {
                        // The last poll to return must wake the task that
                        // is now driving the session.
                        work.waits
                            .wait_owned(Task::Resident, resident.take().expect("single poll"));
                    }
                });
            }
            later.notify_driver = false;
            match state {
                State::Running(_) => Poll::Pending,
                State::Ended { outcome, reader } => Poll::Ready((outcome.end(), reader.take())),
            }
        });
        if this.enabled && ended.is_pending() {
            this.send_updates(cx);
        }
        let ended = if this.enabled && ended.is_pending() {
            this.with_connection(|state, _| match state {
                State::Running(_) => Poll::Pending,
                State::Ended { outcome, reader } => Poll::Ready((outcome.end(), reader.take())),
            })
        } else {
            ended
        };
        let (end, reader) = ready!(ended);
        // Taking the stream from its reader uses the connection.
        this.closing = reader.and_then(|reader| reader.closing());
        if let Some(closing) = &mut this.closing {
            ready!(closing.poll_ended(cx));
            this.closing = None;
        }
        Poll::Ready(end)
    }
}
impl<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: MutState<State = SessionCore<S, R>>,
> Drop for SessionDriver<S, R, Y>
{
    fn drop(&mut self) {
        self.with_connection(|state, later| {
            let _ = state.visit(later, |work| {
                // The task that drives the session drops this.
                work.waits.forget(Task::Resident);
                work.driven = false;
                if matches!(work.life, Life::Live)
                    && let Some(error) = work.signal.error()
                {
                    work.violation(error);
                    return;
                }
                // A completed operation may still be waiting for an application
                // poll to return. Preserve its result and termination code.
                let cause = match work.life {
                    Life::Done(_) => return,
                    // Stop waiting for FIN without revoking the peer close
                    // that the writer can already observe.
                    Life::PeerClose => SessionEnd::PeerClosed,
                    Life::Live | Life::LocalClose => SessionEnd::DriverDropped,
                };
                work.interrupt(Outcome::End(cause), WT_SESSION_GONE);
            });
            if let State::Ended { reader, .. } = state
                && let Some(reader) = reader.take()
            {
                later.connect.stop(*reader);
            }
        });
    }
}

fn operate<'a, S: WebTransportConnection + 'static, R: RequestStreamRole, T>(
    mut storage: impl MutState<State = SessionCore<S, R>>,
    op: impl FnOnce(&mut SessionCore<S, R>, &mut Later<'a, S, R>) -> T,
) -> T {
    let mut later = Later {
        connect: GivenUpConnect::new(),
        held: None,
        tree: None,
        notify_driver: false,
        outer: nitori_driver::driver::OuterWake::new(),
        wakes: Wakes::of_connection(),
    };
    let mut result = None;
    let mut turns = nitori_sync::wakes::Wakes::new();
    storage.with_mut(|core| {
        result = Some(catch(|| op(core, &mut later)));
        // A failed entry leaves the resident unusable. Detach it now so
        // dropping its waits and closing the turn queue need no later visit.
        if matches!(&core.state, State::Running(tree) if tree.unwound()) {
            core.state
                .end(Outcome::End(SessionEnd::DriverDropped), None, &mut later);
        }
        if matches!(core.state, State::Ended { .. }) {
            core.writers.close(&mut turns)
        }
    });
    let output = result.expect("session state visited once");
    let Later {
        connect,
        held,
        tree,
        notify_driver,
        mut outer,
        wakes,
    } = later;
    let mut steps = Steps::new();
    steps.run(|| drop(connect));
    steps.run(|| drop(held));
    if let Some(mut tree) = tree {
        // Only an external operation needs to schedule the last poll.
        // A completed poll or dropped driver just retires its waker.
        if notify_driver {
            steps.run(|| tree.end(&mut outer));
        }
        steps.run(|| drop(tree));
    }
    steps.run(|| outer.notify());
    steps.run(|| drop(wakes));
    steps.run(|| turns.flush());
    steps.finish_with(output)
}
