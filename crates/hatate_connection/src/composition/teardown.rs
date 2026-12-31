//! Tree lifecycle, unwind detection, and clean or panicked teardown of a
//! [`ConnectionCore`](super::ConnectionCore).

use alloc::vec::Vec;
use core::{
    mem,
    ops::{Deref, DerefMut},
};

use hatate_wire::error_code::ErrorCode;
use nitori_driver::{driver::OperateError, host::Transaction};

use super::ConnectionOp;
use crate::{
    ConnectionComposition, LayerOf,
    error::ConnectionEnd,
    protocol::{FindPartKept, PartKeeps, PartListKeeps, RequestAbort, TrackRequestStreams},
    quic::QuicLayer,
    state::{KeptRequestEnd, PeerSummary},
    unwinding::Steps,
    wakes::Wakes,
};

/// The state kept outside the live connection tree once the connection ends
/// and the tree has been dropped.
pub(crate) struct EndedOutside<T: ConnectionComposition> {
    pub(crate) end: ConnectionEnd,
    pub(crate) peer: PeerSummary<T>,
    pub(crate) parts: <T::Protocol as PartListKeeps<T>>::KeptList,
    pub(crate) unit: (),
}

impl<T: ConnectionComposition> EndedOutside<T> {
    fn panicked() -> Self {
        Self {
            end: ConnectionEnd::Panicked,
            peer: PeerSummary::empty(),
            parts: <T::Protocol as PartListKeeps<T>>::empty_kept_list(),
            unit: (),
        }
    }
}

/// Work released by the outermost operation.
pub(crate) struct Released<T: ConnectionComposition> {
    parts: Option<PartsLater<T>>,
    kept: Option<Kept<T>>,
}

impl<T: ConnectionComposition> Drop for Released<T> {
    fn drop(&mut self) {
        let parts = self.parts.take();
        let kept = self.kept.take();
        let mut steps = Steps::new();
        steps.run(|| drop(parts));
        steps.run(|| drop(kept));
        steps.finish();
    }
}

/// What the connection keeps of that until the operation is over: dropping it
/// closes the layer, drops the tree that ended, lets go of the ends of requests,
/// and wakes the tasks that wait, in this order. The parts keep theirs themselves.
pub(super) struct Kept<T: ConnectionComposition> {
    layer: Option<Closed<LayerOf<T::Choices>>>,

    /// The ends of requests to let go of, or to abort.
    ends: Vec<EndLater<T>>,
    pub(super) wakes: Wakes,
    outer: Vec<nitori_driver::driver::OuterWake>,
}

/// An end of a request that the connection kept a share of. Dropping this
/// aborts the end with the code, if there is one, and drops the share: the
/// layer may wake tasks that wait on the stream, there and then.
struct EndLater<T: ConnectionComposition> {
    end: KeptRequestEnd<T>,
    code: Option<ErrorCode>,
}

impl<T: ConnectionComposition> Drop for EndLater<T> {
    fn drop(&mut self) {
        if let Some(code) = self.code {
            self.end.abort(code);
        }
    }
}

type PartsLater<T> = <<T as ConnectionComposition>::Protocol as TrackRequestStreams<T>>::Later;

/// A layer to close with a code, which dropping this does: the tasks that wait
/// in the layer are woken there and then.
struct Closed<Y: QuicLayer> {
    layer: Y,
    code: ErrorCode,
}

impl<Y: QuicLayer> Drop for Closed<Y> {
    fn drop(&mut self) {
        self.layer.close(self.code);
    }
}

impl<T: ConnectionComposition> Drop for Kept<T> {
    fn drop(&mut self) {
        let mut steps = Steps::new();
        if let Some(layer) = self.layer.take() {
            steps.run(|| drop(layer));
        }

        for end in mem::take(&mut self.ends) {
            steps.run(|| drop(end));
        }
        for outer in mem::take(&mut self.outer) {
            steps.run(|| outer.notify());
        }
        let wakes = mem::take(&mut self.wakes);
        steps.run(|| drop(wakes));
        steps.finish();
    }
}

impl<T: ConnectionComposition> Kept<T> {
    pub(super) const fn new(wakes: Wakes) -> Self {
        Self {
            layer: None,
            outer: Vec::new(),

            ends: Vec::new(),

            wakes,
        }
    }

    /// Drops the connection's share of an end.
    pub(super) fn let_go(&mut self, end: Option<KeptRequestEnd<T>>) {
        self.ends
            .extend(end.map(|end| EndLater { end, code: None }));
    }

    /// Aborts an end, and drops the connection's share of it.
    pub(super) fn abort(&mut self, end: KeptRequestEnd<T>, reason: RequestAbort) {
        self.ends.push(EndLater {
            end,
            code: Some(reason.code()),
        });
    }

    /// Moves the outer wake slot and all deferred work outside the borrow.
    fn take(&mut self) -> Self {
        let Self {
            layer,
            ends,
            wakes,
            outer,
        } = self;
        let mut taken = Wakes::default();
        taken.collect(wakes);
        Self {
            layer: layer.take(),
            outer: mem::take(outer),

            ends: mem::take(ends),
            wakes: taken,
        }
    }
}

/// Forces panicked teardown if an unwind escapes clean teardown before
/// the end summary is settled, preventing a half-dismantled tree.
struct CleanTeardownGuard<'a, 'b, T: ConnectionComposition> {
    driver: Option<&'a mut ConnectionOp<'b, T>>,
}

impl<'a, 'b, T: ConnectionComposition> CleanTeardownGuard<'a, 'b, T> {
    fn new(driver: &'a mut ConnectionOp<'b, T>) -> Self {
        Self {
            driver: Some(driver),
        }
    }

    fn disarm(mut self) {
        self.driver = None;
    }
}

impl<'b, T: ConnectionComposition> Deref for CleanTeardownGuard<'_, 'b, T> {
    type Target = ConnectionOp<'b, T>;

    fn deref(&self) -> &Self::Target {
        self.driver
            .as_deref()
            // invariant: only disarmed when `self` is consumed.
            .expect("clean teardown guard is armed")
    }
}

impl<T: ConnectionComposition> DerefMut for CleanTeardownGuard<'_, '_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.driver
            .as_deref_mut()
            // invariant: only disarmed when `self` is consumed.
            .expect("clean teardown guard is armed")
    }
}

impl<T: ConnectionComposition> Drop for CleanTeardownGuard<'_, '_, T> {
    fn drop(&mut self) {
        if let Some(driver) = self.driver.take() {
            driver.teardown_panicked();
        }
    }
}

impl<T: ConnectionComposition> ConnectionOp<'_, T> {
    /// How the connection ended, if its tree has already been torn down.
    pub(crate) fn end(&self) -> Option<&ConnectionEnd> {
        match &self.tree {
            None => None,
            Some(outside) => Some(&outside.end),
        }
    }

    /// Probes liveness if the tree is still running, tearing it down on an
    /// earlier panic, and returns how the connection ended if it did.
    pub(crate) fn end_mut(&mut self) -> Option<&ConnectionEnd> {
        // Every entry records an unwind and every normal exit that ends
        // the driver settles the tree. A status query need not borrow it.
        if self.unwound || self.host.unwound() {
            self.teardown_panicked();
        }
        self.end()
    }

    /// Enters the live driver with deferred wakes and tears down the tree
    /// if the driver reports an earlier panic or end.
    pub(super) fn enter_driver<R>(
        &mut self,
        op: impl FnOnce(
            &mut Transaction<'_, 'static, T::Driver, super::Lifecycle>,
        ) -> Result<R, OperateError>,
    ) -> Option<R> {
        // The driver would drop its tree at once, while the connection is
        // borrowed.
        if self.unwound || self.host.unwound() {
            self.teardown_panicked();
        }
        if self.tree.is_some() {
            return None;
        }
        self.unwound = true;
        let out = self.core.host.transact_deferred(self.deferred, op);
        self.unwound = false;
        match out {
            Ok(value) => Some(value),
            Err(OperateError::Panicked | OperateError::Ended) => {
                self.teardown_panicked();
                None
            }
        }
    }

    /// Begins an operation, which ends with [`leave`](Self::leave).
    /// Gives how many holds there are.
    pub(crate) fn enter(&mut self) -> usize {
        self.entered = true;
        self.held
    }

    /// Ends an operation: gives what is left to do when nothing borrows the
    /// connection any more, if anything is.
    pub(crate) fn leave(&mut self) -> Option<Released<T>> {
        self.released.wakes.set_driving(false);
        // An operation inside this one may have ended it, also by unwinding.
        if self.entered && self.released.wakes.take_any() {
            let mut wakes = Wakes::default();
            let _ = self.try_enter(|core| {
                wakes.collect(core.closing.wakes_mut());
                wakes.collect(core.peer.wakes_mut());
                wakes.collect(core.local.wakes_mut());
                wakes.collect(core.incoming.wakes_mut());
                core.tables.give_wakes(&mut wakes);
            });
            if Self::TRACKS {
                <T::Protocol as TrackRequestStreams<T>>::collect_wakes(self, &mut wakes);
                self.parts_later = true;
            }
            self.released.wakes.collect(&mut wakes);
        }
        // While there is a hold, the parts keep it.
        let later = self.entered && self.held == 0 && mem::take(&mut self.parts_later);
        let parts = later.then(|| {
            let mut parts = PartsLater::<T>::default();
            <T::Protocol as TrackRequestStreams<T>>::collect_later(self, &mut parts);
            parts
        });
        let kept = self.over();
        (parts.is_some() || kept.is_some()).then_some(Released { parts, kept })
    }

    /// Ends an operation that unwinds through the borrow of the connection.
    pub(crate) fn leave_unwound(&mut self) -> Option<Released<T>> {
        // Who holds must not borrow the connection again to let go.
        self.released.wakes.note_unwind();
        self.leave_caught(0)
    }

    /// Ends an operation that panicked, and that began with `holds` holds:
    /// nobody lets go of one that it began itself. If the driver unwound,
    /// publish the end and detach all waiters in this same borrow. The host
    /// has retired the tree already, so do not lend it again.
    pub(crate) fn leave_caught(&mut self, holds: usize) -> Option<Released<T>> {
        self.held = self.held.min(holds);
        if !self.unwound && !self.host.unwound() {
            return self.leave();
        }
        self.teardown_panicked();
        let kept = self.over()?;
        Some(Released {
            parts: None,
            kept: Some(kept),
        })
    }

    /// Notes that no operation runs, and gives what is to be done now, if
    /// anything is.
    fn over(&mut self) -> Option<Kept<T>> {
        if self.held != 0 {
            self.core
                .released
                .outer
                .push(mem::take(self.deferred.outer()));
            self.core
                .released
                .wakes
                .batch()
                .collect(self.deferred.wakes());
        }
        self.entered = false;
        if self.held == 0 {
            Some(self.released.take())
        } else {
            None
        }
    }

    /// Keeps what operations leave for later, until every hold was
    /// [let go](Self::let_go), or an operation unwinds, which ends them all.
    /// The wakes this gives are empty, and count the unwinds.
    pub(crate) fn hold(&mut self) -> Wakes {
        self.held += 1;
        self.released.wakes.sibling()
    }

    /// Ends one [`hold`](Self::hold), which began after `unwinds` operations
    /// had unwound. The operation that calls this gives what was kept when it
    /// was the last.
    pub(crate) fn let_go(&mut self, unwinds: usize) {
        if self.released.wakes.unwinds() == unwinds {
            self.held -= 1;
        }
    }

    /// Settles `outside` as what is left of the connection. The tree is
    /// dropped, and what waits is woken, when nothing borrows the connection.
    fn settle(&mut self, outside: EndedOutside<T>) {
        self.core.queues.close(self.core.released.wakes.batch());
        self.host.lifecycle_mut().end = Some(outside.end.clone());
        self.tree = Some(outside);
        self.core
            .host
            .transact_deferred(self.deferred, |tx| tx.end());
    }

    /// Has the layer closed with `code` once nothing borrows the connection.
    /// Only the first call has an effect.
    pub(super) fn close_layer(&mut self, code: ErrorCode) {
        if let Some(layer) = self.layer.take() {
            self.released.layer = Some(Closed { layer, code });
        }
    }

    /// Takes the live tree away after an earlier panic, and has the underlying
    /// QUIC layer closed so in-flight `open_request()` futures wake and fail,
    /// and the tasks waiting on the end of the connection woken.
    pub(super) fn teardown_panicked(&mut self) {
        if self.tree.is_some() {
            return;
        }
        self.close_layer(ErrorCode::H3_INTERNAL_ERROR);
        self.settle(EndedOutside::panicked());
    }

    /// Extracts the peer summary and per-part kept records, settles
    /// the end summary, and has the live tree dropped and all waiting tasks
    /// woken. Returns the actual settled [`ConnectionEnd`].
    pub(super) fn teardown_clean(&mut self, end: ConnectionEnd) -> ConnectionEnd {
        if let Some(outside) = &self.tree {
            return outside.end.clone();
        }
        let mut guard = CleanTeardownGuard::new(self);
        let Some(peer) = guard.try_enter(|core| core.peer.take_summary()) else {
            guard.disarm();
            return ConnectionEnd::Panicked;
        };
        if Self::TRACKS {
            <T::Protocol as TrackRequestStreams<T>>::connection_ended(&mut guard);
        }
        if let Some(outside) = &guard.tree {
            let actual = outside.end.clone();
            guard.disarm();
            return actual;
        }
        let parts = <T::Protocol as PartListKeeps<T>>::take_kept_list(&mut guard);
        if let Some(outside) = &guard.tree {
            let actual = outside.end.clone();
            guard.disarm();
            return actual;
        }
        guard.layer = None;
        guard.settle(EndedOutside {
            end: end.clone(),
            peer,
            parts,
            unit: (),
        });
        guard.disarm();
        end
    }

    /// Ensures the tree has been torn down and returns mutable access to the
    /// outside state retained after ending.
    pub(crate) fn ended_outside_mut(&mut self) -> &mut EndedOutside<T> {
        if self.tree.is_none() {
            self.teardown_panicked();
        }
        match &mut self.tree {
            Some(outside) => outside,
            None => unreachable!("teardown_panicked sets Tree::Ended"),
        }
    }

    /// Mutably borrows the outside kept record of protocol part `P` once the
    /// connection tree has ended; returns `None` while the tree is still live.
    /// Not stable.
    #[doc(hidden)]
    pub fn with_part_kept_mut<P, R>(&mut self, op: impl FnOnce(&mut P::Kept) -> R) -> Option<R>
    where
        T::Protocol: FindPartKept<T, P>,
        P: PartKeeps<T>,
    {
        let Some(outside) = &mut self.tree else {
            return None;
        };
        Some(op(<T::Protocol as FindPartKept<T, P>>::get_mut(
            &mut outside.parts,
        )))
    }
}
