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
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use nitori_sync::SharedState;

use crate::{ConnectionDriver, config::ConnectionChoices, error::ConnectionEnd};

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

    /// Runs `op` on the connection, borrowed for as long as it runs.
    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<Self::Choices>) -> R) -> R;
}

impl<S, T> SharedConnection for S
where
    S: SharedState<State = ConnectionDriver<T>> + Clone,
    T: ConnectionChoices,
{
    type Choices = T;

    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<T>) -> R) -> R {
        SharedState::with(self, op)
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
        self.connection.with(ConnectionDriver::abandon);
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
        self.connection.with(|driver| Pin::new(driver).poll(cx))
    }
}
