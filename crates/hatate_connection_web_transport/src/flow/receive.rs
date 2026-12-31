//! Only the connection driver arms offset and final-size waits. Reads
//! advance consumption independently of the shares used for detection.
use super::*;
use alloc::task::Wake;
use core::sync::atomic::AtomicBool;

struct Changed {
    dirty: AtomicBool,
    outer: Arc<Waker>,
}
impl Wake for Changed {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref()
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if !self.dirty.swap(true, Ordering::AcqRel) {
            self.outer.wake_by_ref()
        }
    }
}
#[derive(Default)]
struct Watch(Option<Arc<Changed>>);
impl Watch {
    fn poll(&mut self, outer: &Arc<Waker>) -> (Option<Waker>, Option<Waker>) {
        if let Some(mark) = &self.0
            && Arc::ptr_eq(&mark.outer, outer)
        {
            let wake = mark
                .dirty
                .swap(false, Ordering::AcqRel)
                .then(|| Waker::from(mark.clone()));
            return (wake, None);
        }
        let mark = Arc::new(Changed {
            dirty: AtomicBool::new(false),
            outer: Arc::clone(outer),
        });
        let old = self.0.replace(mark.clone()).map(Waker::from);
        (Some(Waker::from(mark)), old)
    }
    fn changed(&self) {
        if let Some(mark) = &self.0 {
            mark.dirty.store(true, Ordering::Release)
        }
    }
    fn release<Y: WtLayer<R>, R>(mut self, later: &mut GivenUp<Y, R>) {
        if let Some(old) = self.0.take() {
            later.release_waker(Waker::from(old));
        }
    }
}
pub(super) struct Tx<W> {
    io: W,
    header: u64,
    pub(super) charged: u64,
    heading_pending: bool,
    watch: Watch,
}
struct Rx<Q> {
    io: Q,
    header: u64,
    watch: Watch,
    known: Option<PeerTermination>,
    share: u64,
    read: u64,
    consumed: u64,
    ended: bool,
    peer: Option<usize>,
}
fn consumption(known: Option<PeerTermination>, header: u64, read: u64, ended: bool) -> u64 {
    match known {
        None => read,
        Some(PeerTermination::Fin { final_size }) if ended => {
            final_size.get().saturating_sub(header)
        }
        Some(PeerTermination::Fin { .. }) => read,
        Some(PeerTermination::Reset {
            final_size,
            reliable_size,
        }) => {
            let outstanding = if ended {
                0
            } else {
                reliable_size
                    .get()
                    .saturating_sub(header)
                    .saturating_sub(read)
            };
            final_size
                .get()
                .saturating_sub(header)
                .saturating_sub(outstanding)
        }
    }
}
impl<Q: LargestReceivedOffset> Rx<Q> {
    fn offset(&self) -> Option<u64> {
        self.io
            .largest_received_offset()
            .ok()
            .map(|n| n.get().saturating_sub(self.header))
    }
    fn consume(&mut self, total: &mut u64) {
        let n = consumption(self.known, self.header, self.read, self.ended);
        *total = total.saturating_add(n.saturating_sub(self.consumed));
        self.consumed = self.consumed.max(n);
    }
}
pub(crate) struct Accounts<Y: WtLayer<R>, R> {
    pub(super) send: BTreeMap<StreamId, Tx<SharedWrite<Y, R>>>,
    recv: BTreeMap<StreamId, Rx<SharedRead<Y, R>>>,
    pub(super) opened: [u64; 2],
    pub(super) consumed: [u64; 3],
    // Includes final lengths even after their records have been reclaimed.
    fixed: u64,
    assigned: u64,
    unfinished: u64,
}
impl<Y: WtLayer<R>, R> Default for Accounts<Y, R> {
    fn default() -> Self {
        Self {
            send: BTreeMap::new(),
            recv: BTreeMap::new(),
            opened: [0; 2],
            consumed: [0; 3],
            fixed: 0,
            assigned: 0,
            unfinished: 0,
        }
    }
}
impl<Y: WtLayer<R>, R> Accounts<Y, R> {
    pub(crate) fn refused(&mut self, id: StreamId, later: &mut GivenUp<Y, R>) -> bool {
        if let Some(tx) = self.send.remove(&id) {
            tx.watch.release(later);
            later.release_write(tx.io);
            true
        } else {
            false
        }
    }
    pub(crate) fn header_settled(&mut self, id: StreamId) {
        if let Some(tx) = self.send.get_mut(&id) {
            tx.heading_pending = false;
            tx.watch.changed();
        }
    }
    pub(crate) fn sending(
        &mut self,
        id: StreamId,
        io: SharedWrite<Y, R>,
        header: u64,
        heading_pending: bool,
    ) {
        self.send.insert(
            id,
            Tx {
                io,
                header,
                charged: 0,
                heading_pending,
                watch: Watch::default(),
            },
        );
    }
    pub(crate) fn receiving(
        &mut self,
        id: StreamId,
        io: SharedRead<Y, R>,
        header: u64,
        peer: Option<usize>,
        ended: bool,
    ) {
        if let Some(i) = peer {
            self.opened[i] += 1
        }
        self.unfinished += 1;
        self.recv.insert(
            id,
            Rx {
                io,
                header,
                watch: Watch::default(),
                known: None,
                share: 0,
                read: 0,
                consumed: 0,
                ended,
                peer,
            },
        );
    }
    // Before declaration only final sizes were watched. The same handles
    // must also arm offset waits even if no new final size has arrived.
    pub(super) fn claimed(&self) {
        for rx in self.recv.values() {
            rx.watch.changed()
        }
    }
    pub(crate) fn read(&mut self, id: StreamId, n: usize, ended: bool) -> bool {
        if let Some(rx) = self.recv.get_mut(&id) {
            rx.read += n as u64;
            rx.ended |= ended;
            rx.consume(&mut self.consumed[BYTES]);
            return ended || (rx.known.is_some() && rx.consumed == rx.share);
        }
        false
    }
    pub(crate) fn release(self, later: &mut GivenUp<Y, R>) {
        for rx in self.recv.into_values() {
            rx.watch.release(later);
            later.release_read(rx.io)
        }
        for tx in self.send.into_values() {
            tx.watch.release(later);
            later.release_write(tx.io)
        }
    }
    pub(super) fn scan(&self, limit: u64) -> Result<bool, FlowControlError> {
        let mut total = self.fixed;
        for rx in self.recv.values().filter(|r| r.known.is_none()) {
            let Some(n) = rx.offset() else {
                return Ok(false);
            };
            total = total.saturating_add(n);
        }
        if total > limit {
            return Err(FlowControlError::DataLimitExceeded);
        }
        Ok(true)
    }
    // Reclaim slack under the same loan. Re-arm even entries already
    // visited in this pass, including those whose threshold fell.
    fn recount(&mut self, limit: u64) -> Result<bool, FlowControlError> {
        self.assigned = self.fixed;
        for rx in self.recv.values_mut().filter(|r| r.known.is_none()) {
            let Some(n) = rx.offset() else {
                return Ok(false);
            };
            if n != rx.share {
                rx.share = n;
                rx.watch.changed()
            }
            self.assigned += n;
            if self.assigned > limit {
                return Err(FlowControlError::DataLimitExceeded);
            }
        }
        Ok(true)
    }
    fn account(
        &mut self,
        id: StreamId,
        n: u64,
        limit: u64,
    ) -> Result<Option<bool>, FlowControlError> {
        let old = self.recv[&id].share;
        let mut recount = false;
        if n > old {
            if n - old > limit - self.assigned {
                if !self.recount(limit)? {
                    return Ok(None);
                }
                recount = true;
            } else {
                self.assigned += n - old;
                self.recv.get_mut(&id).unwrap().share = n;
            }
            let extra = (limit - self.assigned) / self.unfinished;
            self.assigned += extra;
            self.recv.get_mut(&id).unwrap().share += extra;
        }
        Ok(Some(recount))
    }
    pub(super) fn drive(
        &mut self,
        outer: &Arc<Waker>,
        later: &mut GivenUp<Y, R>,
        mut credit: Option<&mut Credit>,
        mut wake: impl FnMut(StreamId),
    ) -> Result<(), FlowControlError> {
        let mut retired = alloc::vec::Vec::new();
        for (id, tx) in self.send.extract_if(.., |_, tx| {
            if tx.heading_pending {
                return false;
            }
            let (waker, old) = tx.watch.poll(outer);
            if let Some(old) = old {
                retired.push(old);
            }
            let Some(waker) = waker else {
                return false;
            };
            let Poll::Ready(Ok(size)) =
                LocalFinalSize::poll_final_size(&mut tx.io, &mut Context::from_waker(&waker))
            else {
                return false;
            };
            if let Some(c) = credit.as_deref_mut() {
                c.used[BYTES] = c.used[BYTES] - tx.charged + size.get().saturating_sub(tx.header);
            }
            true
        }) {
            wake(id);
            tx.watch.release(later);
            later.release_write(tx.io);
        }
        for old in retired {
            later.release_waker(old);
        }
        let limit = credit.as_ref().map(|c| c.advertised[BYTES]);
        loop {
            let mut again = false;
            let mut cursor = None;
            loop {
                use core::ops::Bound::{Excluded, Unbounded};
                let Some((&id, rx)) = self
                    .recv
                    .range_mut((cursor.map_or(Unbounded, Excluded), Unbounded))
                    .next()
                else {
                    break;
                };
                cursor = Some(id);
                let (waker, old) = rx.watch.poll(outer);
                if let Some(old) = old {
                    later.release_waker(old);
                }
                let Some(waker) = waker else {
                    continue;
                };
                let mut task = Context::from_waker(&waker);
                loop {
                    let rx = self.recv.get_mut(&id).unwrap();
                    if rx.known.is_some() && rx.consumed == rx.share {
                        break;
                    }
                    match PeerFinalSize::poll_final_size(&mut rx.io, &mut task, rx.known) {
                        Poll::Ready(Ok(end)) => {
                            let (PeerTermination::Fin { final_size }
                            | PeerTermination::Reset { final_size, .. }) = end;
                            let n = final_size.get().saturating_sub(rx.header);
                            if rx.known.is_none() {
                                self.unfinished -= 1;
                                self.fixed = self.fixed.saturating_add(n);
                                self.assigned =
                                    self.assigned.saturating_sub(rx.share).saturating_add(n);
                                rx.share = n;
                            }
                            rx.known = Some(end);
                            rx.consume(&mut self.consumed[BYTES]);
                            if let Some(limit) = limit
                                && self.assigned > limit
                            {
                                if self.fixed > limit {
                                    return Err(FlowControlError::DataLimitExceeded);
                                }
                                if !self.recount(limit)? {
                                    return Ok(());
                                }
                                again = true;
                            }
                        }
                        Poll::Ready(Err(_)) => break,
                        Poll::Pending => {
                            let Some(limit) = limit else { break };
                            if rx.known.is_some() {
                                break;
                            }
                            let threshold =
                                VarInt::try_from((rx.header + rx.share).min(DATA)).unwrap();
                            let Poll::Ready(Ok(offset)) =
                                rx.io.poll_received_beyond(&mut task, threshold)
                            else {
                                break;
                            };
                            let n = offset.get().saturating_sub(rx.header);
                            let Some(recounted) = self.account(id, n, limit)? else {
                                return Ok(());
                            };
                            again |= recounted;
                        }
                    }
                }
            }
            if !again {
                break;
            }
        }
        for (_, rx) in self.recv.extract_if(.., |id, r| {
            r.known.is_some()
                && r.consumed == r.share
                && (r.peer.is_none() || (r.ended && !self.send.contains_key(id)))
        }) {
            if let Some(i) = rx.peer {
                self.consumed[i] += 1
            }
            rx.watch.release(later);
            later.release_read(rx.io);
        }
        Ok(())
    }
    pub(crate) fn early(&mut self, outer: &Arc<Waker>, later: &mut GivenUp<Y, R>) {
        let _ = self.drive(outer, later, None, |_| {});
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hatate_connection::{
        quic::{FinishSending, StreamIdentity},
        test_support::{MemoryLayer, memory_layers},
    };
    use nitori_sync::SyncShare;
    fn n(v: u32) -> VarInt {
        VarInt::from_u32(v)
    }
    #[test]
    fn falling_threshold_rearms_the_other_stream() {
        let (peer, own) = memory_layers();
        let mut a = Accounts::<MemoryLayer, SyncShare>::default();
        let first = peer.open_unidirectional();
        let second = peer.open_unidirectional();
        for id in [first.stream_id(), second.stream_id()] {
            a.receiving(id, own.accept_unidirectional().unwrap(), 0, Some(0), false)
        }
        first.write(&[0; 69]);
        second.write(&[0]);
        a.recv.get_mut(&first.stream_id()).unwrap().share = 69;
        a.recv.get_mut(&second.stream_id()).unwrap().share = 25;
        a.assigned = 94;
        let mut c = Credit::new(Limits([2, 0, 100]), Limits([0; 3]));
        let mut later = GivenUp::default();
        let outer = Arc::new(Waker::noop().clone());
        a.drive(&outer, &mut later, Some(&mut c), |_| {}).unwrap();
        first.write(&[0; 7]);
        a.drive(&outer, &mut later, Some(&mut c), |_| {}).unwrap();
        assert_eq!(a.recv[&first.stream_id()].share, 87);
        assert_eq!(a.recv[&second.stream_id()].share, 1);
        second.write(&[0; 24]);
        assert_eq!(
            a.drive(&outer, &mut later, Some(&mut c), |_| {}),
            Err(FlowControlError::DataLimitExceeded)
        );
    }
    #[test]
    fn before_advertising_scan_even_without_a_driver_notification() {
        let (peer, own) = memory_layers();
        let mut a = Accounts::<MemoryLayer, SyncShare>::default();
        let first = peer.open_unidirectional();
        a.receiving(
            first.stream_id(),
            own.accept_unidirectional().unwrap(),
            3,
            Some(0),
            false,
        );
        first.write(&[0; 104]);
        a.read(first.stream_id(), 50, false);
        let mut f = Flow::new(Limits([1, 0, 100]), Limits([1, 0, 0]), Signal::default(), a);
        assert!(matches!(f.next(), Err(FlowControlError::DataLimitExceeded)));
        assert_eq!(f.credit.advertised[BYTES], 100);
    }
    #[test]
    fn final_size_reconciles_in_flight_grants_once() {
        let (own, _peer) = memory_layers();
        let mut io = own.open_unidirectional();
        let id = io.stream_id();
        let mut f = Flow::<MemoryLayer, SyncShare>::new(
            Limits([1; 3]),
            Limits([1, 0, 10]),
            Signal::default(),
            Accounts::default(),
        );
        f.accounts.sending(id, io.clone(), 3, false);
        assert_eq!(f.take_bytes(id, 15, &mut Wakes::default()), 10);
        io.write(b"hdrbody");
        io.finish().unwrap();
        let mut woken = None;
        let outer = Arc::new(Waker::noop().clone());
        f.drive(&outer, &mut GivenUp::default(), |key| woken = Some(key))
            .unwrap();
        assert_eq!(woken, Some(id));
        assert_eq!(f.credit.used[BYTES], 4);
        assert!(!f.refund_bytes(id, 6));
        assert_eq!(f.take_bytes(id, 15, &mut Wakes::default()), 15);
        assert_eq!(f.credit.used[BYTES], 4);
    }
    #[test]
    fn reliable_reset_credits_only_the_unowed_suffix() {
        let reset = Some(PeerTermination::Reset {
            final_size: n(103),
            reliable_size: n(43),
        });
        assert_eq!(consumption(reset, 3, 11, false), 71);
        assert_eq!(consumption(reset, 3, 45, false), 100);
        assert_eq!(consumption(reset, 3, 11, true), 100);
        assert_eq!(consumption(None, 3, 11, true), 11);
        assert_eq!(
            consumption(Some(PeerTermination::Fin { final_size: n(2) }), 3, 0, true),
            0
        );
    }
}
