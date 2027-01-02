//! What the connection driver does on sending directions by itself: it
//! observes the FIN of a direction the application let go of, and writes the
//! rest of a stream header ([`Heading`](super::heading::Heading)).
//! The driver is the sole consumer. A wake only queues a stream identifier.
//! The driver replaces the whole queue when changing its outer waker.
use super::*;
use alloc::{collections::btree_map::Entry, sync::Arc, task::Wake, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

// No stream ID uses either of the top two bits.
const EMPTY: u64 = u64::MAX;
const POLLING: u64 = EMPTY - 1;
const EARLY: u64 = EMPTY - 2;
const ARMED: u64 = EMPTY - 3;
const LINKING: u64 = EMPTY - 4;
struct Notifications {
    head: AtomicU64,
    outer: Waker,
}
struct Mark {
    notifications: Arc<Notifications>,
    id: StreamId,
    link: AtomicU64,
}
impl Mark {
    fn new(id: StreamId, notifications: &Arc<Notifications>) -> Arc<Self> {
        Arc::new(Self {
            id,
            notifications: notifications.clone(),
            link: AtomicU64::new(POLLING),
        })
    }

    // A completed poll never arms the mark. Even an old waker racing
    // with removal can only record EARLY, never a missing stream ID.
    fn arm(self: &Arc<Self>) {
        if self.link.swap(ARMED, SeqCst) == EARLY {
            self.wake_by_ref();
        }
    }

    // Only for the one that has the mark to itself. Whether the queue was
    // empty, so that the driver has to be woken.
    fn enqueue(&self) -> bool {
        let queue = &self.notifications;
        let mut head = queue.head.load(SeqCst);
        loop {
            self.link.store(head, SeqCst);
            match queue
                .head
                .compare_exchange_weak(head, self.id.get().get(), SeqCst, SeqCst)
            {
                Ok(_) => return head == EMPTY,
                Err(current) => head = current,
            }
        }
    }
}
impl Wake for Mark {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        loop {
            match self.link.load(SeqCst) {
                POLLING => {
                    if self
                        .link
                        .compare_exchange(POLLING, EARLY, SeqCst, SeqCst)
                        .is_ok()
                    {
                        return;
                    }
                }
                ARMED => {
                    if self
                        .link
                        .compare_exchange(ARMED, LINKING, SeqCst, SeqCst)
                        .is_ok()
                    {
                        break;
                    }
                }
                _ => return,
            }
        }
        if self.enqueue() {
            self.notifications.outer.wake_by_ref();
        }
    }
}

/// Work on one sending direction that waits for the transport.
pub(super) trait Duty {
    /// Goes on with the work. It is not polled again once it is done.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()>;
}

struct Parked<T> {
    duty: T,
    mark: Arc<Mark>,
}

impl<T: Duty> Parked<T> {
    // Only arm after a pending poll. A notification during the poll
    // survives in EARLY and is queued by arm for the next driver turn.
    fn still_pending(&mut self) -> bool {
        let wake = Waker::from(self.mark.clone());
        let mut cx = Context::from_waker(&wake);
        if self.duty.poll(&mut cx).is_ready() {
            return false;
        }
        self.mark.arm();
        true
    }
}

/// The work of one kind that the driver has, by stream.
pub(super) struct Duties<T> {
    // The first poll may already complete the work. Only directions
    // still pending after that poll need an entry in the tree.
    fresh: Vec<(StreamId, T)>,
    parked: BTreeMap<StreamId, Parked<T>>,
    current: Option<Arc<Notifications>>,
}

impl<T> Default for Duties<T> {
    fn default() -> Self {
        Self {
            fresh: Vec::new(),
            parked: BTreeMap::new(),
            current: None,
        }
    }
}

impl<T: Duty> Duties<T> {
    /// Leaves `duty` to the next turn of the driver.
    pub(super) fn push(&mut self, id: StreamId, duty: T) {
        self.fresh.push((id, duty));
    }

    /// Keeps `duty`, which waits, for the next turn of the driver. The caller
    /// wakes the driver, which this does not: the connection is borrowed.
    pub(super) fn keep(&mut self, id: StreamId, duty: T) {
        let current = self.current.get_or_insert_with(|| {
            Arc::new(Notifications {
                head: AtomicU64::new(EMPTY),
                outer: Waker::noop().clone(),
            })
        });
        let mark = Mark::new(id, current);
        // As if the transport had woken it.
        mark.enqueue();
        self.parked.insert(id, Parked { duty, mark });
    }

    /// The duty that [`keep`](Self::keep) took for `id`, until it is done.
    pub(super) fn get_mut(&mut self, id: StreamId) -> Option<&mut T> {
        self.parked.get_mut(&id).map(|entry| &mut entry.duty)
    }

    /// Every duty that waits in the tree.
    pub(super) fn parked_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.parked.values_mut().map(|entry| &mut entry.duty)
    }

    /// Re-register outstanding work in a different queue. Old notifications
    /// can only reach the old queue. Poll every moved duty once to replace
    /// its mark even if no further transport event arrives.
    pub(super) fn transfer_to(&mut self, target: &mut Self) -> bool {
        if self.parked.is_empty() && self.fresh.is_empty() {
            return false;
        }
        let Self { fresh, parked, .. } = core::mem::take(self);
        target.fresh.extend(fresh);
        target
            .fresh
            .extend(parked.into_iter().map(|(id, entry)| (id, entry.duty)));
        true
    }

    /// Takes everything out.
    fn take(&mut self) -> impl Iterator<Item = T> + use<T> {
        // Retire the notification queue before what the caller does can wake
        // old marks.
        let Self { fresh, parked, .. } = core::mem::take(self);
        let fresh = fresh.into_iter().map(|(_, duty)| duty);
        fresh.chain(parked.into_values().map(|entry| entry.duty))
    }

    /// Polls what is new or was notified. `done` gets each duty that is done.
    pub(super) fn poll(&mut self, cx: &Context<'_>, mut done: impl FnMut(StreamId, T)) {
        if self.parked.is_empty() && self.fresh.is_empty() {
            return;
        }
        if self
            .current
            .as_ref()
            .is_none_or(|q| !q.outer.will_wake(cx.waker()))
        {
            // A stale mark can only publish to its old queue. Re-register
            // the parked work in place, without rebuilding its tree.
            let current = Arc::new(Notifications {
                head: AtomicU64::new(EMPTY),
                outer: cx.waker().clone(),
            });
            let ready = self.parked.extract_if(.., |&id, entry| {
                entry.mark = Mark::new(id, &current);
                !entry.still_pending()
            });
            for (id, entry) in ready {
                done(id, entry.duty);
            }
            self.current = Some(current);
        } else {
            // Detach one batch before polling so an early wake never
            // causes a second poll of the same direction in this turn.
            let current = self
                .current
                .as_ref()
                .expect("the driver waker is unchanged");
            let mut top = current.head.swap(EMPTY, SeqCst);
            while top != EMPTY {
                let id = StreamId::new(VarInt::new(top).expect("stream ID"));
                let Entry::Occupied(mut slot) = self.parked.entry(id) else {
                    unreachable!(
                        "an armed direction stays parked until its notification is popped"
                    );
                };
                let entry = slot.get_mut();
                top = entry.mark.link.swap(POLLING, SeqCst);
                if !entry.still_pending() {
                    done(id, slot.remove().duty);
                }
            }
        }
        let current = self.current.as_ref().expect("a driver waker is installed");
        // Drop the transient storage after this batch, including its capacity.
        for (id, duty) in core::mem::take(&mut self.fresh) {
            let mut entry = Parked {
                duty,
                mark: Mark::new(id, current),
            };
            if entry.still_pending() {
                self.parked.insert(id, entry);
            } else {
                done(id, entry.duty);
            }
        }
        if self.parked.is_empty() {
            self.current = None;
        }
    }
}

/// The observer of the FIN of a direction that the application let go of.
pub(super) struct Observer<W> {
    writer: W,
    head: Option<VarInt>,
}

impl<W> Observer<W> {
    pub(super) fn new(writer: W, head: Option<VarInt>) -> Self {
        Self { writer, head }
    }
}

impl<W: Committed> Duty for Observer<W> {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.writer.poll_committed(cx).map(|_| ())
    }
}

impl<W: Committed + ResetStreamAt> Duties<Observer<W>> {
    /// Gives the writers and their optional reliable prefix lengths, to reset.
    pub(super) fn end(&mut self) -> impl Iterator<Item = (W, Option<VarInt>)> + use<W> {
        self.take().map(|Observer { writer, head }| (writer, head))
    }
}
