//! A connection in a wrapper the host chooses ([`SharedConnection`]), so that
//! the application's handles reach it by borrowing it for one operation at a
//! time, and the future that drives it from there
//! ([`ConnectionDriver`]).
//!
//! The connection does not know whether it is shared, nor with what: the
//! wrapper is the host's, `Rc<RefCell<…>>` for a connection that stays on one
//! thread, `Arc<Mutex<…>>` for one whose handles are on other threads (with
//! the `std` feature). Each operation of a handle borrows the connection once
//! ([`nitori_sync::SharedState`]). The host spawns the future on the wrapper,
//! not on the connection itself.
use alloc::{
    sync::{Arc, Weak},
    task::Wake,
};
use core::{
    fmt,
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll, Waker},
};

use nitori_driver::host::{
    Deferred, DriverClaim, DriverClaimedError, DriverHost, DriverLifecycle, Termination,
};
use nitori_sync::{MutState, SharedState};

use crate::{
    ConnectionComposition, ConnectionCore, ConnectionHandle, ConnectionOp,
    composition::Released,
    config::ConnectionChoices,
    error::ConnectionEnd,
    unwinding::{Steps, catch},
    wakes::Wakes,
};

/// Storage of a passive connection, including [`nitori_sync::Exclusive`].
pub trait ConnectionState: MutState<State = ConnectionCore<Self::Protocol>> {
    /// Protocol composition stored here.
    type Protocol: ConnectionComposition;
}
impl<S, T: ConnectionComposition> ConnectionState for S
where
    S: MutState<State = ConnectionCore<T>>,
{
    type Protocol = T;
}

/// Cloneable access to the same HTTP/3 connection.
pub trait SharedConnection: SharedState<State = ConnectionCore<Self::Composition>> + Clone {
    /// Implementation choices.
    type Choices: ConnectionChoices;
    /// Protocol composition.
    type Composition: ConnectionComposition<Choices = Self::Choices> = Self::Choices;

    /// Run an operation and release its effects after returning the borrow.
    fn with_connection<R>(
        &self,
        op: impl FnOnce(&mut ConnectionOp<'_, Self::Composition>) -> R,
    ) -> R {
        self.operate(op)
    }
}
impl<S, T: ConnectionComposition> SharedConnection for S
where
    S: SharedState<State = ConnectionCore<T>> + Clone,
{
    type Choices = T::Choices;
    type Composition = T;
}

pub(crate) trait Operate: SharedConnection {
    fn operate<R>(&self, op: impl FnOnce(&mut ConnectionOp<'_, Self::Composition>) -> R) -> R {
        let mut exit = Exit::new();
        let out = SharedState::with(self, |core| exit.run(core, op));
        exit.finish(out)
    }
}
impl<S: SharedConnection> Operate for S {}

/// Ends an operation while its borrow lasts, and gives what it left for later
/// to the caller, also when it unwinds: borrowing again then could panic, as a
/// poisoned mutex does.
struct Leaving<'a, T: ConnectionComposition> {
    driver: ConnectionOp<'a, T>,
    released: &'a mut Option<Released<T>>,
    /// How many holds there were when it began.
    holds: usize,
    outcome: Outcome,
}

/// How an operation is over.
enum Outcome {
    Completed,
    /// It panicked, and the panic goes on after the borrow.
    Caught,
    /// It unwinds through the borrow.
    Unwinds,
}

impl<T: ConnectionComposition> Drop for Leaving<'_, T> {
    fn drop(&mut self) {
        *self.released = match self.outcome {
            Outcome::Completed => self.driver.leave(),
            Outcome::Caught => self.driver.leave_caught(self.holds),
            Outcome::Unwinds => self.driver.leave_unwound(),
        };
    }
}

struct Exit<T: ConnectionComposition> {
    released: Option<Released<T>>,
    deferred: Deferred<'static, T::Driver>,
}
impl<T: ConnectionComposition> Exit<T> {
    fn new() -> Self {
        Self {
            released: None,
            deferred: Deferred::new(),
        }
    }
    fn run<R>(
        &mut self,
        core: &mut ConnectionCore<T>,
        op: impl FnOnce(&mut ConnectionOp<'_, T>) -> R,
    ) -> Result<R, crate::unwinding::Panic> {
        let mut driver = ConnectionOp {
            core,
            deferred: &mut self.deferred,
        };
        let holds = driver.enter();
        let mut leaving = Leaving {
            driver,
            released: &mut self.released,
            holds,
            outcome: Outcome::Unwinds,
        };
        let output = catch(|| op(&mut leaving.driver));
        leaving.outcome = if output.is_ok() {
            Outcome::Completed
        } else {
            Outcome::Caught
        };
        output
    }
    fn finish<R>(self, out: Result<R, crate::unwinding::Panic>) -> R {
        let mut steps = Steps::new();
        steps.run(|| drop(self.released));
        steps.run(|| self.deferred.release());
        steps.finish_with(out)
    }
}

impl<T: ConnectionComposition> ConnectionCore<T> {
    /// Operate directly on an exclusively borrowed core.
    pub fn direct<R>(&mut self, op: impl FnOnce(&mut ConnectionOp<'_, T>) -> R) -> R {
        let mut exit = Exit::new();
        let out = exit.run(self, op);
        exit.finish(out)
    }
}

/// Keeps the wakers that operations on a connection are done with, and what
/// is left of a connection that ends. When the last of these is dropped, the
/// wakers are woken and dropped. For a caller that uses the connection while
/// it borrows other state, which the tasks of the wakers borrow too: it lets
/// go of that state first. Not stable.
///
/// An operation that unwinds through the borrow of the connection ends all of
/// these, and wakes what was kept there and then, although the caller may still
/// borrow its other state. To take it out later, this would borrow the
/// connection again, which may panic after that, as a poisoned mutex does. With
/// the `std` feature, the operations of this crate do not unwind through the
/// borrow, and what was kept waits for the last of these.
#[must_use = "the wakers are kept only while this lives"]
pub struct HeldWakes<'a, S: SharedConnection> {
    shared: &'a S,
    connection: Wakes,
    /// How many operations had unwound when this began.
    unwinds: usize,
}

impl<'a, S: SharedConnection> HeldWakes<'a, S> {
    /// Keeps those of the connection of `handle` from now on.
    pub fn new(handle: &'a ConnectionHandle<S>) -> Self {
        let shared = handle.shared();
        // Install the guard before returning through caller-provided storage.
        // If that wrapper panics on its way out, unwind releases this hold
        // after the borrow instead of stranding every subsequent wake.
        let mut held = None;
        shared.operate(|driver| {
            let connection = driver.hold();
            held = Some(Self {
                shared,
                unwinds: connection.unwinds(),
                connection,
            });
        });
        held.expect("storage performed the operation")
    }
}

impl<S: SharedConnection> fmt::Debug for HeldWakes<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldWakes").finish_non_exhaustive()
    }
}

impl<S: SharedConnection> Drop for HeldWakes<'_, S> {
    fn drop(&mut self) {
        if self.connection.unwinds() == self.unwinds {
            self.shared.operate(|driver| driver.let_go(self.unwinds));
        }
    }
}

#[derive(Default)]
pub(crate) struct Lifecycle {
    pub(crate) end: Option<ConnectionEnd>,
    action: Action,
}
#[derive(Default)]
enum Action {
    #[default]
    None,
    Poll,
    Abandon,
}
impl<Q: nitori_driver::call::Composition> DriverLifecycle<Q> for Lifecycle {
    fn terminated(&mut self, reason: Termination, _: &mut Deferred<'_, Q>) {
        if reason == Termination::Panicked {
            self.end = Some(ConnectionEnd::Panicked);
        }
    }
}

struct Access<S>(S);
impl<S: ConnectionState> MutState for Access<S> {
    type State = DriverHost<<S::Protocol as ConnectionComposition>::Driver, Lifecycle>;
    fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        let mut exit = Exit::new();
        let out = self.0.with_mut(|core| {
            exit.run(core, |driver| {
                driver.set_driving(true);
                let result = op(&mut driver.host);
                driver.set_driving(false);
                match core::mem::take(&mut driver.host.lifecycle_mut().action) {
                    Action::None => {}
                    Action::Poll => driver.after_poll(),
                    Action::Abandon => driver.abandon(),
                }
                result
            })
        });
        exit.finish(out)
    }
}

// Ending a live DriverHost notifies the last poll even when the caller
// ending it is the driver itself. Disarm only that notification on drop.
// Keep a weak link here so the future never holds its own task alive.
struct DriverTask {
    waker: Waker,
    active: AtomicBool,
}

impl Wake for DriverTask {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if self.active.load(Ordering::Acquire) {
            self.waker.wake_by_ref();
        }
    }
}

/// The sole polling right for an HTTP/3 connection.
#[must_use = "poll the driver, dropping it terminates the connection"]
pub struct ConnectionDriver<S: ConnectionState> {
    claim: DriverClaim<Access<S>, <S::Protocol as ConnectionComposition>::Driver, Lifecycle>,
    task: Weak<DriverTask>,
    completed: bool,
}
impl<S: ConnectionState> ConnectionDriver<S> {
    /// Claim a connection once, before constructing any handles.
    pub fn new(state: S) -> Result<Self, DriverClaimedError> {
        Ok(Self {
            claim: DriverHost::claim(Access(state))?,
            task: Weak::new(),
            completed: false,
        })
    }
}
impl<S: ConnectionState> Future for ConnectionDriver<S> {
    type Output = ConnectionEnd;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        assert!(!this.completed, "polled completed connection");
        let task = this
            .task
            .upgrade()
            .filter(|task| task.waker.will_wake(cx.waker()))
            .unwrap_or_else(|| {
                Arc::new(DriverTask {
                    waker: cx.waker().clone(),
                    active: AtomicBool::new(true),
                })
            });
        this.task = Arc::downgrade(&task);
        let waker = Waker::from(task);
        let ready = this.claim.transact_claim(|tx| {
            tx.update(|life, _| life.action = Action::Poll);
            tx.poll(waker).is_ready() || crate::composition::closing::<S::Protocol>(tx)
        });
        if !ready {
            return Poll::Pending;
        }
        this.completed = true;
        Poll::Ready(this.claim.transact(|tx| {
            tx.host()
                .lifecycle()
                .end
                .clone()
                .unwrap_or(ConnectionEnd::Panicked)
        }))
    }
}
impl<S: ConnectionState> Drop for ConnectionDriver<S> {
    fn drop(&mut self) {
        if let Some(task) = self.task.upgrade() {
            task.active.store(false, Ordering::Release);
        }
        if !self.completed {
            let mut steps = Steps::new();
            steps.run(|| {
                self.claim
                    .transact(|tx| tx.update(|life, _| life.action = Action::Abandon))
            });
        }
    }
}
