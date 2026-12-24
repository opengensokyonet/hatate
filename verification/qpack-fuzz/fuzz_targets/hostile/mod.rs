//! A peer that keeps no rule, for the targets that run one real endpoint: the
//! target plays the peer on the other [`MemoryLayer`], and drives the endpoint
//! and the tasks of its application only when they are woken, as an executor
//! does. A missing wake is then a task that never ends.
#![allow(dead_code, reason = "each target uses some of the helpers")]

pub mod table;

use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use hatate_connection::{
    ConnectionComposition, ConnectionDriver, ConnectionHandle, SharedConnectionDriver,
    error::ConnectionEnd, test_support::MemoryLayer,
};
use sakuya_var_int::VarInt;

/// The bytes the fuzzer gives, which end in zeros.
pub struct Input<'a>(pub &'a [u8]);

impl<'a> Input<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn byte(&mut self) -> u8 {
        self.0.split_off_first().copied().unwrap_or(0)
    }

    /// At most `count` bytes, fewer at the end.
    pub fn bytes(&mut self, count: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        taken
    }

    /// Often small, and sometimes one of the largest.
    pub fn var_int(&mut self) -> VarInt {
        let first = self.byte();
        let value = match first {
            0..=0xbf => u64::from(first & 0x3f),
            0xc0..=0xef => u64::from(first & 0x0f) << 8 | u64::from(self.byte()),
            _ => VarInt::MAX.get() - u64::from(first & 0x0f),
        };
        VarInt::new(value).expect("below the maximum")
    }
}

/// The shortest encoding of `value` (RFC 9000 §16).
pub fn var_int(value: u64) -> Vec<u8> {
    match value {
        0..=0x3f => vec![value as u8],
        0x40..=0x3fff => (value as u16 | 0x4000).to_be_bytes().to_vec(),
        0x4000..=0x3fff_ffff => (value as u32 | 0x8000_0000).to_be_bytes().to_vec(),
        _ => (value | 0xc000_0000_0000_0000).to_be_bytes().to_vec(),
    }
}

/// A frame of HTTP/3 (RFC 9114 §7.1), or a capsule (RFC 9297 §3.2).
pub fn frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut frame = var_int(frame_type);
    frame.extend(var_int(payload.len() as u64));
    frame.extend(payload);
    frame
}

/// An integer with a prefix of `bits` bits after the bits `first` of its
/// first octet (RFC 7541 §5.1).
pub fn prefixed(first: u8, bits: u32, value: u64) -> Vec<u8> {
    let limit = (1_u64 << bits) - 1;
    if value < limit {
        return vec![first | value as u8];
    }
    let mut octets = vec![first | limit as u8];
    let mut rest = value - limit;
    while rest >= 0x80 {
        octets.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    octets.push(rest as u8);
    octets
}

/// Field lines with literal names and values (RFC 9204 §4.5.6).
pub fn field_lines<'a>(lines: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<u8> {
    let mut octets = Vec::new();
    for (name, value) in lines {
        octets.extend(prefixed(0x20, 3, name.len() as u64));
        octets.extend(name.bytes());
        octets.extend(prefixed(0, 7, value.len() as u64));
        octets.extend(value.bytes());
    }
    octets
}

/// Polls `future` when it is woken, `polls` times, and drops it.
pub async fn dropped<F: Future>(future: F, mut polls: u8) -> Option<F::Output> {
    let mut future = pin!(future);
    poll_fn(|cx| {
        let polled = future.as_mut().poll(cx).map(Some);
        polls -= 1;
        if polls == 0 && polled.is_pending() {
            Poll::Ready(None)
        } else {
            polled
        }
    })
    .await
}

/// Whether what it was given to was woken since it was polled last.
pub struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// A future that is polled when it was woken.
struct Woken<F> {
    future: F,
    flag: Arc<Flag>,
    waker: Waker,
}

impl<F: Future + Unpin> Woken<F> {
    fn new(future: F) -> Self {
        let flag = Arc::new(Flag(AtomicBool::new(true)));
        Self {
            future,
            waker: Waker::from(flag.clone()),
            flag,
        }
    }

    /// `None` when it was not woken.
    fn poll(&mut self) -> Option<Poll<F::Output>> {
        self.flag
            .0
            .swap(false, Ordering::Relaxed)
            .then(|| Pin::new(&mut self.future).poll(&mut Context::from_waker(&self.waker)))
    }
}

pub type Shared<T> = Rc<RefCell<ConnectionDriver<T>>>;
type Task = Pin<Box<dyn Future<Output = ()>>>;

/// How many rounds without rest are a loop that never ends: an input makes
/// far less work.
const ROUNDS: usize = 100_000;

/// Gives more tasks to an endpoint, from its tasks.
#[derive(Clone, Default)]
pub struct Spawner(Rc<RefCell<Vec<Task>>>);

impl Spawner {
    pub fn spawn(&self, task: impl Future<Output = ()> + 'static) {
        self.0.borrow_mut().push(Box::pin(task));
    }
}

/// The endpoint, and the tasks of its application.
pub struct Endpoint<T: ConnectionComposition> {
    pub handle: ConnectionHandle<Shared<T>>,
    /// The layer of the endpoint.
    layer: MemoryLayer,
    driver: Option<Woken<SharedConnectionDriver<Shared<T>>>>,
    tasks: Vec<Woken<Task>>,
    pub spawner: Spawner,
    /// How the connection ended.
    pub end: Option<ConnectionEnd>,
}

impl<T: ConnectionComposition> Endpoint<T> {
    pub fn new(layer: MemoryLayer, driver: ConnectionDriver<T>) -> Self {
        let shared = Rc::new(RefCell::new(driver));
        Self {
            handle: ConnectionHandle::new(shared.clone()),
            layer,
            driver: Some(Woken::new(SharedConnectionDriver::new(shared))),
            tasks: Vec::new(),
            spawner: Spawner::default(),
            end: None,
        }
    }

    pub fn spawn(&mut self, task: impl Future<Output = ()> + 'static) {
        self.spawner.spawn(task);
    }

    /// How many tasks wait.
    pub fn waiting(&self) -> usize {
        // What was spawned since the endpoint settled waits as well.
        self.tasks.len() + self.spawner.0.borrow().len()
    }

    /// The application lets go of all it does.
    pub fn drop_tasks(&mut self) {
        self.tasks.clear();
        self.spawner.0.borrow_mut().clear();
    }

    /// Runs what was woken until all of it waits.
    pub fn settle(&mut self) {
        for _ in 0..ROUNDS {
            let mut idle = true;
            if let Some(driver) = &mut self.driver
                && let Some(polled) = driver.poll()
            {
                idle = false;
                if let Poll::Ready(end) = polled {
                    self.driver = None;
                    self.ended(end);
                }
            }
            self.tasks.retain_mut(|task| match task.poll() {
                None => true,
                Some(polled) => {
                    idle = false;
                    polled.is_pending()
                }
            });
            let spawned = core::mem::take(&mut *self.spawner.0.borrow_mut());
            idle &= spawned.is_empty();
            self.tasks.extend(spawned.into_iter().map(Woken::new));
            if idle {
                // The room of tasks that are over is not the endpoint's.
                self.tasks.shrink_to_fit();
                return;
            }
        }
        panic!("the connection or a task wakes itself for ever");
    }

    /// The peer hears of a failure with its own code.
    fn ended(&mut self, end: ConnectionEnd) {
        if let ConnectionEnd::Failed { error } = &end {
            assert_eq!(self.layer.closed(), Some((true, error.code())), "{error:?}");
        }
        assert_eq!(self.handle.end().as_ref(), Some(&end));
        self.end = Some(end);
    }
}
