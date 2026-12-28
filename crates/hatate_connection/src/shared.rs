//! A connection in a wrapper the host chooses ([`SharedConnection`]), so that
//! the application's handles reach it by borrowing it for one operation at a
//! time, and the future that drives it from there
//! ([`SharedConnectionDriver`]).
//!
//! The connection does not know whether it is shared, nor with what: the
//! wrapper is the host's, `Rc<RefCell<…>>` for a connection that stays on one
//! thread, `Arc<Mutex<…>>` for one whose handles are on other threads (with
//! the `std` feature). Each operation of a handle borrows the connection once
//! ([`nitori_sync::SharedState`]). The host spawns the future on the wrapper,
//! not on the connection itself.
use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use nitori_sync::SharedState;

use crate::{
    ConnectionComposition, ConnectionDriver, ConnectionHandle,
    composition::Released,
    config::ConnectionChoices,
    error::ConnectionEnd,
    unwinding::{Steps, catch},
    wakes::Wakes,
};

/// A [`ConnectionDriver`] in a [`SharedState`] wrapper that is cloned for
/// each user: every `S` whose state is a driver and that is `Clone`, such as
/// `Rc<RefCell<ConnectionDriver<T>>>` and `Arc<Mutex<ConnectionDriver<T>>>`.
///
/// A clone is the same connection. An operation of a user borrows it `&mut`
/// for as long as the operation runs, and must not borrow it again in that
/// time.
pub trait SharedConnection: Clone {
    /// The type choices parameterizing the connection.
    type Choices: ConnectionChoices;
    /// The composition shared with the driver.
    type Composition: ConnectionComposition<Choices = Self::Choices> = Self::Choices;

    /// Runs `op` on the connection, borrowed for as long as it runs.
    ///
    /// With the `std` feature, the `op` of this crate's operations does not
    /// unwind: a panic in an operation goes on once this returned, so that it
    /// does not poison a lock that this holds. Without the feature, or with an
    /// `op` of the application, the panic can unwind through this. A wrapper
    /// that cannot be borrowed after that leaves the tasks that wait on the
    /// connection asleep, and dropping its [`SharedConnectionDriver`] panics.
    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<Self::Composition>) -> R) -> R;
}

impl<S, T> SharedConnection for S
where
    S: SharedState<State = ConnectionDriver<T>> + Clone,
    T: ConnectionComposition,
{
    type Choices = T::Choices;
    type Composition = T;

    /// What `op` leaves for later, such as waking tasks, is done after the
    /// wrapper gave the borrow back.
    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<T>) -> R) -> R {
        operate_through(&State(self), op)
    }
}

/// An operation of this crate on a shared connection.
pub(crate) trait Operate: SharedConnection {
    /// Runs `op` on the connection as [`with`](SharedConnection::with) does,
    /// and what it leaves for later ([`Released`]) once `with` returned: also
    /// a wrapper that the host wrote has given the borrow back then.
    fn operate<R>(&self, op: impl FnOnce(&mut ConnectionDriver<Self::Composition>) -> R) -> R {
        operate_through(&Connection(self), op)
    }
}

impl<S: SharedConnection> Operate for S {}

/// A way to borrow a shared connection.
trait Borrow {
    type Composition: ConnectionComposition;

    fn borrow<R>(&self, op: impl FnOnce(&mut ConnectionDriver<Self::Composition>) -> R) -> R;
}

/// Through the wrapper itself ([`SharedState`]).
struct State<'a, S>(&'a S);

impl<S, T> Borrow for State<'_, S>
where
    S: SharedState<State = ConnectionDriver<T>>,
    T: ConnectionComposition,
{
    type Composition = T;

    fn borrow<R>(&self, op: impl FnOnce(&mut ConnectionDriver<T>) -> R) -> R {
        self.0.with(op)
    }
}

/// Through [`SharedConnection::with`].
struct Connection<'a, S>(&'a S);

impl<S: SharedConnection> Borrow for Connection<'_, S> {
    type Composition = S::Composition;

    fn borrow<R>(&self, op: impl FnOnce(&mut ConnectionDriver<S::Composition>) -> R) -> R {
        self.0.with(op)
    }
}

/// Ends an operation while its borrow lasts, and gives what it left for later
/// to the caller, also when it unwinds: borrowing again then could panic, as a
/// poisoned mutex does.
struct Leaving<'a, T: ConnectionComposition> {
    driver: &'a mut ConnectionDriver<T>,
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

fn operate_through<B: Borrow, R>(
    shared: &B,
    op: impl FnOnce(&mut ConnectionDriver<B::Composition>) -> R,
) -> R {
    let mut released = None;
    let output = shared.borrow(|driver| {
        let holds = driver.enter();
        let mut leaving = Leaving {
            driver,
            released: &mut released,
            holds,
            outcome: Outcome::Unwinds,
        };
        let output = catch(|| op(leaving.driver));
        leaving.outcome = match output {
            Ok(_) => Outcome::Completed,
            Err(_) => Outcome::Caught,
        };
        output
    });
    let mut steps = Steps::new();
    if let Some(released) = released {
        steps.run(|| drop(released));
    }
    steps.finish_with(output)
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
        let (connection, unwinds) = shared.operate(|driver| {
            let connection = driver.hold();
            let unwinds = connection.unwinds();
            (connection, unwinds)
        });
        Self {
            shared,
            connection,
            unwinds,
        }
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

/// The future that drives a connection in a wrapper
/// (`SharedConnectionDriver`): what the host spawns. It completes with how
/// the connection ended ([RFC 9114 §8]), as a [`ConnectionDriver`] does, and
/// is not polled again after that.
///
/// Dropping it before the connection ended ends the connection: nothing
/// drives it any more, so it closes the layer with H3_INTERNAL_ERROR, and the
/// connection ends with [`ConnectionEnd::DriverDropped`], which the tasks of
/// the application that wait for it are woken to find. A host that wants
/// another end closes the connection first ([`ConnectionHandle::close`]) and
/// polls this future until it completes.
///
/// [`ConnectionEnd::DriverDropped`]: crate::error::ConnectionEnd::DriverDropped
/// [`ConnectionHandle::close`]: crate::ConnectionHandle::close
/// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
pub struct SharedConnectionDriver<S: SharedConnection> {
    connection: S,
}

impl<S: SharedConnection> SharedConnectionDriver<S> {
    /// The future that drives `connection`.
    pub const fn new(connection: S) -> Self {
        Self { connection }
    }
}

impl<S: SharedConnection> Drop for SharedConnectionDriver<S> {
    fn drop(&mut self) {
        self.connection.operate(ConnectionDriver::abandon);
    }
}

/// Nothing of it is pinned structurally.
impl<S: SharedConnection> Unpin for SharedConnectionDriver<S> {}

impl<S: SharedConnection> Future for SharedConnectionDriver<S> {
    type Output = ConnectionEnd;

    /// Polls the connection, which is borrowed while it runs.
    ///
    /// # Panics
    ///
    /// When polled again after it completed.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ConnectionEnd> {
        let waker = cx.waker().clone();
        self.connection.operate(|driver| driver.drive(waker))
    }
}
