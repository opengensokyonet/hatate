//! The connection wakes the tasks of the application, and drops the wakers it
//! kept, when nothing borrows it: a waker may run its task at once, or be all
//! that keeps the task, and the handles in the task borrow the connection.
use std::{cell::Cell, pin::Pin, sync::Arc, task::Wake};

use hatate_connection::Server;
use nitori_io::prelude::*;

use super::{
    waiting::{assert_both_aborted, ok, requesting, responding, silent},
    *,
};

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
        if let Some(task) = TASK.take() {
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

/// Leaves `task` to the wakers it registers in its first poll.
fn leave(runs: bool, task: impl Future<Output = ()> + 'static) {
    GONE.set(false);
    TASK.set(Some(Box::pin(task)));
    run(Arc::new(Owner { runs }));
    assert!(!GONE.get(), "the task waits");
}

#[test]
fn an_abort_wakes_and_lets_go_of_a_read_outside_the_connection() {
    for runs in [false, true] {
        let (mut case, mut stream, peer) = requesting(OK);
        read_head(&mut case, &mut stream);
        leave(runs, async move {
            let read = stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await;
            assert!(read.is_err());
        });
        case.receive_datagram();
        assert!(GONE.get());
        assert_eq!(peer.send.stopped(), Some(H3_DATAGRAM_ERROR));
    }
}

/// A server that wrote the head of a response, whose payload never comes.
fn answering() -> (Case, Stream<Server>, MemoryBidirectionalStream) {
    let (mut case, mut stream, peer) = responding(64);
    complete(
        &mut case.driver,
        HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    (case, stream, peer)
}

#[test]
fn an_abort_wakes_and_lets_go_of_a_write_outside_the_connection() {
    for runs in [false, true] {
        let (mut case, mut stream, peer) = answering();
        // The connection has the only waker, as the payload keeps none.
        leave(runs, async move {
            assert!(
                Data(silent(None))
                    .encode_into(stream.send.part_mut::<hatate_connection::Http>())
                    .await
                    .is_err()
            );
        });
        case.receive_datagram();
        assert!(GONE.get());
        assert_both_aborted(&peer);
    }
}

#[test]
fn a_dropped_driver_lets_go_of_a_write_outside_the_connection() {
    let (case, mut stream, _peer) = answering();
    leave(false, async move {
        let _ = Data(silent(None))
            .encode_into(stream.send.part_mut::<hatate_connection::Http>())
            .await;
    });
    drop(case.driver);
    assert!(GONE.get());
}

#[test]
fn a_datagram_wakes_its_receiver_outside_the_connection() {
    let mut case = Case::new(Role::Client);
    let shared = case.shared.clone();
    let (stream, _peer) = case.open_undecided(shared);
    let mut receive = stream.receive;
    leave(true, async move {
        assert!(
            receive
                .part_mut::<hatate_connection_datagram::Part>()
                .receive_item_unpin()
                .await
                .unwrap()
                .is_some()
        );
    });
    case.receive_datagram();
    assert!(GONE.get());
}

#[test]
fn a_request_and_the_end_wake_what_waits_for_a_request_outside_the_connection() {
    for end in [false, true] {
        for runs in [false, true] {
            let mut case = Case::new(Role::Server);
            let handle = ConnectionHandle::<_>::new(case.shared.clone()).unwrap();
            leave(runs, async move {
                assert_eq!(handle.accept_request().await.is_err(), end);
            });
            if end {
                drop(case.driver);
            } else {
                // HEADERS with a static QPACK section for GET https://x/.
                let peer = case.peer.open_bidirectional();
                peer.send
                    .write(&[1, 8, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 1, b'x']);
                assert!(poll(&mut case.driver).is_pending());
            }
            assert!(GONE.get());
        }
    }
}

thread_local! {
    /// Borrows the connection of the test.
    static BORROW: RefCell<Option<Rc<dyn Fn()>>> = const { RefCell::new(None) };
    static WOKEN: Cell<usize> = const { Cell::new(0) };
    static DROPPED: Cell<usize> = const { Cell::new(0) };
}

/// A waker that needs the connection when it is woken and when it is dropped.
struct Probe;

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
        WOKEN.set(WOKEN.get() + 1);
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        Self::borrow();
        DROPPED.set(DROPPED.get() + 1);
    }
}

/// Polls `future`, which waits, with a new [`Probe`].
fn wait<F: Future + ?Sized>(future: Pin<&mut F>) {
    let waker = Waker::from(Arc::new(Probe));
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
}

#[test]
fn a_write_that_is_given_up_lets_go_of_its_waker_outside_the_connection() {
    let (case, mut stream, _peer) = answering();
    let shared = case.shared.clone();
    BORROW.set(Some(Rc::new(move || shared.with_connection(|_| ()))));
    let mut write =
        Box::pin(Data(silent(None)).encode_into(stream.send.part_mut::<hatate_connection::Http>()));
    wait(write.as_mut());
    assert_eq!(DROPPED.get(), 0);
    drop(write);
    assert_eq!(DROPPED.get(), 1);
}

/// The task finds the stream reset when it is woken, and not only the abort
/// that is to be carried out.
#[test]
fn an_abort_resets_the_stream_before_it_wakes_a_write() {
    let (mut case, mut stream, peer) = answering();
    BORROW.set(Some(Rc::new(move || assert_both_aborted(&peer))));
    let mut write =
        pin!(Data(silent(None)).encode_into(stream.send.part_mut::<hatate_connection::Http>()));
    wait(write.as_mut());
    case.receive_datagram();
    assert_eq!(WOKEN.get(), 1);
    BORROW.set(None);
}
