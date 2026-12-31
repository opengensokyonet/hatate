//! Every waker the connection wakes or drops for the application, and the
//! waker of its driving future, is woken and dropped when nothing borrows the
//! connection.
mod common;

use std::{
    cell::{Cell, RefCell},
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
};

use common::{
    played, poll_once,
    qpack::{Peer, opened_request, trailer_entry, with_trailer_entry},
    read_frame,
};
use hatate_connection::{
    ConnectionCore, ConnectionDriver, ConnectionHandle, LayerChoices, SharedConnection,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError},
    protocol::StreamSide,
    quic::StreamId,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};

use sakuya_var_int::VarInt;

type Choices = LayerChoices<MemoryLayer>;
type Driver = ConnectionCore<Choices>;

/// A wrapper of a host that keeps a borrow of its own around the one of the
/// connection.
#[derive(Clone)]
struct Wrapped {
    shared: Rc<RefCell<Driver>>,
    outer: Rc<RefCell<()>>,
}

impl nitori_sync::MutState for Wrapped {
    type State = Driver;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl nitori_sync::SharedState for Wrapped {
    fn with<R>(&self, op: impl FnOnce(&mut Driver) -> R) -> R {
        let _outer = self.outer.borrow_mut();
        nitori_sync::SharedState::with(&self.shared, op)
    }
}

thread_local! {
    /// Borrows the connection of the test.
    static BORROW: RefCell<Option<Rc<dyn Fn()>>> = const { RefCell::new(None) };
    /// How often each task was woken.
    static WOKEN: Cell<[usize; 3]> = const { Cell::new([0; 3]) };
    static DROPPED: Cell<usize> = const { Cell::new(0) };
}

const DRIVING: usize = 0;
const FIRST: usize = 1;
const SECOND: usize = 2;

/// The waker of a task, by its index in [`WOKEN`]. It needs the connection
/// when it is woken and when it is dropped.
struct Probe(usize);

impl Probe {
    fn borrow() {
        let borrow = BORROW.with_borrow(Clone::clone);
        if let Some(borrow) = borrow {
            borrow();
        }
    }
}

impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        Self::borrow();
        let mut woken = WOKEN.get();
        woken[self.0] += 1;
        WOKEN.set(woken);
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        Self::borrow();
        DROPPED.set(DROPPED.get() + 1);
    }
}

fn woken(task: usize) -> usize {
    WOKEN.get()[task]
}

fn reset() {
    WOKEN.set([0; 3]);
    DROPPED.set(0);
}

/// Polls `future` with a new waker of `task`.
fn probe<F: Future + ?Sized>(task: usize, future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(&Waker::from(Arc::new(Probe(
        task,
    )))))
}

struct Case {
    connection: Wrapped,
    handle: ConnectionHandle<Wrapped>,
    driver: ConnectionDriver<Wrapped>,
    peer: MemoryLayer,
}

impl Case {
    /// A server that waits for its peer, driven by a task with a [`Probe`].
    fn new() -> Self {
        let mut case = Self::undriven();
        for _ in 0..4 {
            assert!(probe(DRIVING, pin!(&mut case.driver)).is_pending());
        }
        reset();
        case
    }

    /// The same, driven by a task that nothing wakes. The driver wakes its
    /// task itself when an operation unwinds, inside the borrow.
    fn unwinding() -> Self {
        let mut case = Self::undriven();
        for _ in 0..4 {
            assert!(poll_once(&mut case.driver).is_pending());
        }
        reset();
        case
    }

    fn undriven() -> Self {
        let (peer, layer) = memory_layers();
        let connection = Wrapped {
            shared: Rc::new(RefCell::new(Driver::new(layer, Role::Server))),
            outer: Rc::default(),
        };
        let borrowed = connection.clone();
        BORROW.set(Some(Rc::new(move || borrowed.with_connection(|_| ()))));
        Self {
            driver: ConnectionDriver::new(connection.clone()).unwrap(),
            handle: ConnectionHandle::new(connection.clone()).unwrap(),
            connection,
            peer,
        }
    }

    fn panic_in_an_operation(&self) {
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            self.handle
                .with_peer_control(|_| panic!("in the operation"));
        }));
        assert!(unwound.is_err());
    }
}

#[test]
fn an_operation_of_a_handle_wakes_the_driving_future_outside_the_connection() {
    let case = Case::new();
    case.handle
        .send_goaway(GoawayId::new(VarInt::from_u32(0)))
        .unwrap();
    assert_ne!(woken(DRIVING), 0);

    let case = Case::new();
    case.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    assert_ne!(woken(DRIVING), 0);
}

#[test]
fn the_settings_wake_the_tasks_that_wait_for_them_outside_the_connection() {
    let mut case = Case::new();
    let handle = case.handle.clone();
    let mut first = pin!(handle.peer_settings(|_| ()));
    let mut second = pin!(handle.peer_settings(|_| ()));
    assert!(probe(FIRST, first.as_mut()).is_pending());
    assert!(probe(SECOND, second.as_mut()).is_pending());
    case.peer.open_unidirectional().write(&[0, 4, 0]);
    reset();
    assert!(probe(DRIVING, pin!(&mut case.driver)).is_pending());
    assert_eq!((woken(FIRST), woken(SECOND)), (1, 1));
    assert!(matches!(probe(FIRST, first), Poll::Ready(Ok(()))));
    assert!(matches!(probe(SECOND, second), Poll::Ready(Ok(()))));
}

#[test]
fn missing_settings_drop_the_unused_callback_outside_the_connection() {
    let case = Case::new();
    let handle = case.handle.clone();
    let mut wait = Box::pin(handle.peer_settings(|_| ()));
    assert!(probe(FIRST, wait.as_mut()).is_pending());
    assert_eq!(DROPPED.get(), 0);
    assert_eq!(handle.with_peer_settings(move |_| drop(wait)), None);
    assert_eq!(DROPPED.get(), 1);
    assert_eq!(woken(FIRST), 0);
}

/// A wait that another task takes over leaves the connection with the waker of
/// that task alone, and a wait that is dropped with none.
#[test]
fn the_waker_of_a_wait_is_dropped_outside_the_connection() {
    let case = Case::new();
    let handle = case.handle.clone();
    let mut settings = Box::pin(handle.peer_settings(|_| ()));
    let mut request = Box::pin(handle.accept_request());
    assert!(probe(FIRST, settings.as_mut()).is_pending());
    assert!(probe(FIRST, request.as_mut()).is_pending());
    assert_eq!(DROPPED.get(), 0);
    assert!(probe(SECOND, settings.as_mut()).is_pending());
    assert!(probe(SECOND, request.as_mut()).is_pending());
    assert_eq!(DROPPED.get(), 2);
    drop((settings, request));
    assert_eq!(DROPPED.get(), 4);
    assert_eq!((woken(FIRST), woken(SECOND)), (0, 0));
}

#[test]
fn a_dropped_driver_wakes_the_tasks_that_wait_outside_the_connection() {
    let case = Case::new();
    let handle = case.handle.clone();
    let mut settings = pin!(handle.peer_settings(|_| ()));
    let mut request = pin!(handle.accept_request());
    assert!(probe(FIRST, settings.as_mut()).is_pending());
    assert!(probe(SECOND, request.as_mut()).is_pending());
    drop(case.driver);
    assert_eq!((woken(FIRST), woken(SECOND)), (1, 1));
    assert!(probe(FIRST, settings).is_ready());
    assert!(probe(SECOND, request).is_ready());
}

#[test]
fn what_follows_a_panic_wakes_the_tasks_that_wait_outside_the_connection() {
    for by_handle in [false, true] {
        let mut case = Case::unwinding();
        let handle = case.handle.clone();
        let mut settings = pin!(handle.peer_settings(|_| ()));
        let mut request = pin!(handle.accept_request());
        assert!(probe(FIRST, settings.as_mut()).is_pending());
        assert!(probe(SECOND, request.as_mut()).is_pending());
        case.panic_in_an_operation();
        if by_handle {
            assert!(matches!(case.handle.end(), Some(ConnectionEnd::Panicked)));
        } else {
            assert!(matches!(
                poll_once(&mut case.driver),
                Poll::Ready(ConnectionEnd::Panicked)
            ));
        }
        assert_eq!((woken(FIRST), woken(SECOND)), (1, 1));
    }
}

#[test]
fn a_panic_after_the_connection_failed_wakes_the_driving_future() {
    let mut case = Case::new();
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        case.connection.shared.with_connection(|driver| {
            driver.test_closing(|closing| {
                closing.fail(ConnectionError::SharedStream {
                    stream: StreamId::new(VarInt::from_u32(3)),
                    side: StreamSide::Send,
                });
            });
            panic!("in the operation");
        });
    }));
    assert!(unwound.is_err());
    assert_ne!(woken(DRIVING), 0);
    // The layer wakes the task itself when the driver closes it.
    BORROW.set(None);
    assert!(probe(DRIVING, pin!(&mut case.driver)).is_ready());
}

/// A wrapper that panics when a panic unwound through it before.
#[derive(Clone)]
struct Poisoned(Arc<Mutex<Driver>>);

impl nitori_sync::MutState for Poisoned {
    type State = Driver;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl nitori_sync::SharedState for Poisoned {
    fn with<R>(&self, op: impl FnOnce(&mut Driver) -> R) -> R {
        op(&mut self.0.lock().unwrap())
    }
}

#[test]
fn a_panic_in_an_operation_ends_the_connection_but_does_not_poison_its_lock() {
    BORROW.set(None);
    let (_peer, layer) = memory_layers();
    let connection = Poisoned(Arc::new(Mutex::new(Driver::new(layer, Role::Server))));
    let mut driver = ConnectionDriver::new(connection.clone()).unwrap();
    let handle = ConnectionHandle::new(connection.clone()).unwrap();
    assert!(probe(DRIVING, pin!(&mut driver)).is_pending());
    let mut settings = pin!(handle.peer_settings(|_| ()));
    assert!(probe(FIRST, settings.as_mut()).is_pending());
    reset();
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        handle.with_peer_control(|_| panic!("in the operation"));
    }))
    .unwrap_err();
    assert_eq!(unwound.downcast_ref(), Some(&"in the operation"));
    assert!(!connection.0.is_poisoned());
    assert_ne!(woken(DRIVING), 0);
    assert_eq!(
        probe(DRIVING, pin!(&mut driver)),
        Poll::Ready(ConnectionEnd::Panicked)
    );
    assert_eq!(woken(FIRST), 1);
    assert!(matches!(
        probe(FIRST, settings.as_mut()),
        Poll::Ready(Err(ConnectionEndedError {
            end: ConnectionEnd::Panicked
        }))
    ));
}

#[test]
fn an_operation_panic_does_not_poison_custom_storage() {
    let (_peer, layer) = memory_layers();
    let connection = Poisoned(Arc::new(Mutex::new(Driver::new(layer, Role::Server))));
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        connection.with_connection(|driver| {
            driver.test_closing(|_| panic!("in the application"));
        });
    }));
    assert!(unwound.is_err());
    assert!(!connection.0.is_poisoned());
}

/// What becomes of a read that waits for the dynamic table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Blocked {
    Inserted,
    Ended,
    PolledByAnother,
    Dropped,
}

#[test]
fn a_blocked_read_is_woken_or_let_go_outside_the_connection() {
    for then in [
        Blocked::Inserted,
        Blocked::Ended,
        Blocked::PolledByAnother,
        Blocked::Dropped,
    ] {
        let mut played = played(Role::Client);
        let peer = Peer::open(&played);
        let (mut reader, _writer, raw) = opened_request(&mut played);
        raw.send.write(&with_trailer_entry(&[0xd9]));
        played.settle();
        let handle = played.driver.handle();
        BORROW.set(Some(Rc::new(move || {
            handle.end();
        })));
        let mut reading = Box::pin(read_frame(&mut reader));
        assert!(probe(FIRST, reading.as_mut()).is_pending());
        // The wait is for a reset of the stream too. The stream lets go of its
        // waker, which leaves the one of the connection the last.
        raw.send.wake_reset_waiters();
        reset();
        match then {
            Blocked::Inserted => {
                peer.send(&trailer_entry());
                played.settle();
            }
            Blocked::Ended => {
                played.driver.close(ErrorCode::H3_NO_ERROR).unwrap();
                played.settle();
            }
            Blocked::PolledByAnother => {
                assert!(probe(SECOND, reading.as_mut()).is_pending());
            }
            Blocked::Dropped => {
                drop(reading);
                drop(reader);
            }
        }
        let wakes = matches!(then, Blocked::Inserted | Blocked::Ended);
        assert_eq!(woken(FIRST) != 0, wakes, "{then:?}");
        assert_eq!(DROPPED.get(), 1, "{then:?}");
    }
}

/// The waker of a task that panics when it is woken.
struct PanicsWoken;

impl Wake for PanicsWoken {
    fn wake(self: Arc<Self>) {
        std::panic::panic_any("woken");
    }
}

/// All that keeps a task that panics when it is dropped.
struct PanicsDropped;

#[expect(clippy::manual_noop_waker, reason = "dropping it is what matters")]
impl Wake for PanicsDropped {
    fn wake(self: Arc<Self>) {}
}

impl Drop for PanicsDropped {
    fn drop(&mut self) {
        std::panic::panic_any("dropped");
    }
}

/// The panic of `op`, by what it panicked with.
fn panic_of(op: impl FnOnce()) -> Option<&'static str> {
    let panic = catch_unwind(AssertUnwindSafe(op)).err()?;
    Some(panic.downcast_ref::<&str>().copied().unwrap_or("another"))
}

#[test]
fn a_task_that_panics_does_not_keep_an_operation_from_waking_the_others() {
    let mut case = Case::new();
    let handle = case.handle.clone();
    let mut first = pin!(handle.peer_settings(|_| ()));
    let mut panics = pin!(handle.peer_settings(|_| ()));
    let mut second = pin!(handle.peer_settings(|_| ()));
    let waiting = Waker::from(Arc::new(PanicsWoken));
    assert!(probe(FIRST, first.as_mut()).is_pending());
    assert!(
        panics
            .as_mut()
            .poll(&mut Context::from_waker(&waiting))
            .is_pending()
    );
    assert!(probe(SECOND, second.as_mut()).is_pending());
    case.peer.open_unidirectional().write(&[0, 4, 0]);
    reset();
    let panic = panic_of(|| {
        let _ = probe(DRIVING, pin!(&mut case.driver));
    });
    assert_eq!(panic, Some("woken"));
    assert_eq!((woken(FIRST), woken(SECOND)), (1, 1));
    // The operation itself was over: the connection goes on.
    assert!(case.handle.end().is_none());
    assert!(matches!(probe(FIRST, first), Poll::Ready(Ok(()))));
    assert!(probe(DRIVING, pin!(&mut case.driver)).is_pending());
}

#[test]
fn a_task_that_panics_does_not_keep_the_end_of_a_connection_from_the_others() {
    let case = Case::new();
    let handle = case.handle.clone();
    let mut panics = pin!(handle.peer_settings(|_| ()));
    let mut settings = pin!(handle.peer_settings(|_| ()));
    let mut request = pin!(handle.accept_request());
    let waiting = Waker::from(Arc::new(PanicsWoken));
    assert!(
        panics
            .as_mut()
            .poll(&mut Context::from_waker(&waiting))
            .is_pending()
    );
    assert!(probe(FIRST, settings.as_mut()).is_pending());
    assert!(probe(SECOND, request.as_mut()).is_pending());
    reset();
    let driver = case.driver;
    assert_eq!(panic_of(|| drop(driver)), Some("woken"));
    assert_eq!((woken(FIRST), woken(SECOND)), (1, 1));
    assert_eq!(
        case.peer.closed(),
        Some((false, ErrorCode::H3_INTERNAL_ERROR))
    );
    assert!(matches!(handle.end(), Some(ConnectionEnd::DriverDropped)));
    assert!(probe(FIRST, settings).is_ready());
    assert!(probe(SECOND, request).is_ready());
}

#[test]
fn a_driver_dropped_before_its_first_poll_closes_the_layer() {
    let case = Case::undriven();
    reset();
    drop(case.driver);
    assert_eq!(
        case.peer.closed(),
        Some((false, ErrorCode::H3_INTERNAL_ERROR))
    );
}

#[test]
fn a_panic_of_an_operation_goes_on_before_that_of_a_task_it_wakes() {
    let mut case = Case::undriven();
    let waiting = Waker::from(Arc::new(PanicsWoken));
    assert!(
        Pin::new(&mut case.driver)
            .poll(&mut Context::from_waker(&waiting))
            .is_pending()
    );
    let panic = panic_of(|| {
        case.connection.shared.with_connection(|driver| {
            driver.test_closing(|closing| {
                closing.fail(ConnectionError::SharedStream {
                    stream: StreamId::new(VarInt::from_u32(3)),
                    side: StreamSide::Send,
                });
            });
            std::panic::panic_any("in the operation");
        });
    });
    assert_eq!(panic, Some("in the operation"));
    // DriverHost ends the tree on drop. That must not wake this task again.
    drop(case.driver);
}

#[test]
fn an_operation_of_the_application_wakes_the_driving_future_outside_the_connection() {
    let mut case = Case::new();
    case.connection.shared.with_connection(|driver| {
        driver.test_closing(|closing| {
            closing.fail(ConnectionError::SharedStream {
                stream: StreamId::new(VarInt::from_u32(3)),
                side: StreamSide::Send,
            });
        });
        assert_eq!(woken(DRIVING), 0, "the connection is borrowed");
    });
    assert_ne!(woken(DRIVING), 0);
    // The layer wakes the task itself when the driver closes it.
    BORROW.set(None);
    assert!(probe(DRIVING, pin!(&mut case.driver)).is_ready());
}

#[test]
fn a_driver_that_is_dropped_lets_go_of_its_task_although_another_one_panics() {
    BORROW.set(None);
    let (peer, layer) = memory_layers();
    let shared = Rc::new(RefCell::new(Driver::new(layer, Role::Server)));
    let mut driver = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let waiting = Waker::from(Arc::new(PanicsWoken));
    let mut settings = Box::pin(handle.peer_settings(|_| ()));
    assert!(
        settings
            .as_mut()
            .poll(&mut Context::from_waker(&waiting))
            .is_pending()
    );
    // It leaves its waker behind, and no borrow of the handle.
    std::mem::forget(settings);
    drop(waiting);
    drop(handle);
    drop(shared);
    let driving = Waker::from(Arc::new(PanicsDropped));
    assert!(
        Pin::new(&mut driver)
            .poll(&mut Context::from_waker(&driving))
            .is_pending()
    );
    drop(driving);
    // The layer keeps no waker that would outlive the driver.
    drop(peer);
    let panic = catch_unwind(AssertUnwindSafe(|| drop(driver))).unwrap_err();
    assert_eq!(panic.downcast_ref(), Some(&"woken"));
}
