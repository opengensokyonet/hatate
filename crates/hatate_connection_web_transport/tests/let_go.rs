//! The tasks that wait on the streams of a session are woken, and their wakers
//! dropped, when nothing borrows the connection: a waker may run its task at
//! once, or be all that keeps the task, and the handles in the task borrow
//! the connection.
mod common;
#[path = "let_go/connect.rs"]
mod connect;
#[path = "let_go/ending.rs"]
mod ending;
#[path = "let_go/opening.rs"]
mod opening;
#[path = "let_go/quic.rs"]
mod quic;
#[path = "let_go/session.rs"]
mod session;

use std::{
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use common::{EstablishedPair, poll, var_int};
use hatate_connection::SharedConnection as _;
use hatate_wire_web_transport::StreamErrorCode;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_var_int::VarInt;

type Task = Pin<Box<dyn Future<Output = ()>>>;

thread_local! {
    /// The task of the test, which its [`Owner`] keeps.
    static TASK: RefCell<Option<Task>> = const { RefCell::new(None) };
    /// Whether the task completed or was dropped.
    static GONE: Cell<bool> = const { Cell::new(false) };
}

/// All that keeps the task. Its wakers are the only references to it.
struct Owner {
    /// Whether a wake runs the task there and then; if not, it does nothing,
    /// as for an executor that is gone.
    runs: bool,
}

impl Wake for Owner {
    fn wake(self: Arc<Self>) {
        if self.runs {
            run(self);
        }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        // If an assertion fails with an owner still parked, destruction of
        // TASK can itself drop that owner. The TLS slot is then inaccessible.
        if let Ok(Some(task)) = TASK.try_with(RefCell::take) {
            drop(task);
            GONE.set(true);
        }
    }
}

fn run(owner: Arc<Owner>) {
    // Empty when the task wakes itself.
    let Some(mut task) = TASK.take() else {
        return;
    };
    let waker = Waker::from(owner);
    match task.as_mut().poll(&mut Context::from_waker(&waker)) {
        Poll::Ready(()) => GONE.set(true),
        Poll::Pending => TASK.set(Some(task)),
    }
}

#[test]
fn an_arrival_and_the_end_wake_what_waits_for_a_stream_outside_the_connection() {
    for end in [false, true] {
        for runs in [false, true] {
            let pair = EstablishedPair::new();
            let mut driver = pair.server.shared.take_driver();
            let session = pair.server_session.session.id();
            let streams = pair.server_session.session.clone();
            GONE.set(false);
            TASK.set(Some(Box::pin(async move {
                assert_eq!(streams.accept_unidirectional().await.is_err(), end);
            })));
            run(Arc::new(Owner { runs }));
            assert!(!GONE.get(), "the task waits");
            if end {
                drop(driver);
            } else {
                let stream = pair.client.layer.open_unidirectional();
                stream.write(&[0x40, 0x54]);
                stream.write(&var_int(session.get().get()));
                assert!(poll(pin!(&mut driver)).is_pending());
            }
            assert!(GONE.get());
        }
    }
}

thread_local! {
    /// Borrows the connection of the test.
    static BORROW: RefCell<Option<Rc<dyn Fn()>>> = const { RefCell::new(None) };
    /// How often each task was woken.
    static WOKEN: Cell<[usize; 3]> = const { Cell::new([0; 3]) };
    static DROPPED: Cell<usize> = const { Cell::new(0) };
}

// The probe checks reentry while the connection exists. It must not
// prolong the life of a driver (and its parked tasks) until TLS teardown.
fn probe_connection(shared: &common::Shared<common::Wt>) {
    let shared = Rc::downgrade(shared);
    BORROW.set(Some(Rc::new(move || {
        assert!(
            !session::BORROWED.get(),
            "the state of the session is borrowed"
        );
        if let Some(shared) = shared.upgrade() {
            shared.with_connection(|_| ());
        }
    })));
}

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

/// Polls `future`, which waits, with a new [`Probe`] of `task`.
fn wait<F: Future + ?Sized>(task: usize, future: Pin<&mut F>) {
    let waker = Waker::from(Arc::new(Probe(task)));
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
}

fn reset() {
    WOKEN.set([0; 3]);
    DROPPED.set(0);
}

#[test]
fn several_tasks_that_wait_for_a_stream_are_woken_outside_the_connection() {
    let pair = EstablishedPair::new();
    let mut driver = pair.server.shared.take_driver();
    probe_connection(&pair.server.shared);
    let session = pair.server_session.session.id();
    let streams = pair.server_session.session.clone();
    let mut first = pin!(streams.accept_unidirectional());
    let mut second = pin!(streams.accept_unidirectional());
    wait(0, first.as_mut());
    wait(1, second.as_mut());
    let stream = pair.client.layer.open_unidirectional();
    stream.write(&[0x40, 0x54]);
    stream.write(&var_int(session.get().get()));
    assert!(poll(pin!(&mut driver)).is_pending());
    assert_eq!((WOKEN.get(), DROPPED.get()), ([1, 1, 0], 2));
}

#[test]
fn a_read_of_a_stream_is_woken_or_let_go_outside_the_connection() {
    for ended in [false, true] {
        let pair = EstablishedPair::new();
        let mut driver = pair.server.shared.take_driver();
        probe_connection(&pair.server.shared);
        let session = pair.server_session.session.id();
        let streams = pair.server_session.session.clone();
        let peer = pair.client.layer.open_unidirectional();
        peer.write(&[0x40, 0x54]);
        peer.write(&var_int(session.get().get()));
        assert!(poll(pin!(&mut driver)).is_pending());
        let Poll::Ready(Ok(mut stream)) = poll(pin!(streams.accept_unidirectional())) else {
            panic!("the stream arrived");
        };
        let mut read = Box::pin(stream.read_chunk_unpin(NonZeroUsize::MIN));
        wait(0, read.as_mut());
        // The stream drops its waker, and the connection has the last.
        peer.write(&[0]);
        reset();
        if ended {
            drop(driver);
        } else {
            drop(read);
            drop(stream);
        }
        assert_eq!(
            (WOKEN.get(), DROPPED.get()),
            ([usize::from(ended), 0, 0], 1)
        );
    }
}

#[test]
fn what_waits_for_a_stream_header_is_woken_outside_the_connection() {
    enum Waits {
        Write,
        Finish,
        Reset,
    }
    for waits in [Waits::Write, Waits::Finish, Waits::Reset] {
        let pair = EstablishedPair::new();
        let mut driver = pair.client.shared.take_driver();
        probe_connection(&pair.client.shared);
        let streams = pair.client_session.session.clone();
        pair.client.layer.limit_next_write(1);
        let Poll::Ready(Ok(mut stream)) = poll(pin!(streams.open_unidirectional())) else {
            panic!("only stream credit delays an open");
        };
        let peer = pair.server.layer.accept_unidirectional().unwrap();
        assert!(poll(pin!(&mut driver)).is_pending());
        match waits {
            Waits::Write => {}
            Waits::Finish => stream.finish().unwrap(),
            Waits::Reset => stream
                .reset_at(StreamErrorCode::new(3), VarInt::ZERO)
                .unwrap(),
        }
        let mut waiting: Pin<Box<dyn Future<Output = ()> + '_>> = Box::pin(async {
            if let Waits::Write = waits {
                stream
                    .write_all_unpin(b"data".as_slice(), ())
                    .await
                    .unwrap();
            } else {
                stream.all_data_committed().await.unwrap();
            }
        });
        wait(0, waiting.as_mut());
        reset();
        peer.grant_write(2);
        assert_eq!(WOKEN.get(), [0; 3]);
        assert!(poll(pin!(&mut driver)).is_pending());
        assert_eq!(WOKEN.get(), [1, 0, 0]);
        // It waits for the transport now, and still ends.
        wait(0, waiting.as_mut());
        peer.grant_write(4);
        let _ = match waits {
            Waits::Write => true,
            Waits::Finish => peer.acknowledge_fin(),
            Waits::Reset => peer.acknowledge_reset(VarInt::from_u32(3)),
        };
        assert!(poll(waiting.as_mut()).is_ready());
    }
}
