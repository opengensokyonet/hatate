//! What the connection keeps of the tasks that wait on a handle: one waker for
//! each wait, however often it is polled and with whatever waker, and none
//! once the wait is dropped.
mod common;

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use common::{Counting, Handle, Played, counting, played, woken};
use hatate_connection::quic::QuicLayer as _;
use hatate_wire::{Role, error_code::ErrorCode};

/// What a task waits for on a handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum For {
    Request,
    Settings,
    /// How the connection ended, once the layer opens no more streams.
    End,
}

const WAITS: [For; 3] = [For::Request, For::Settings, For::End];

type Wait<'a> = Pin<Box<dyn Future<Output = bool> + 'a>>;

impl For {
    /// A connection on which this has to be waited for.
    fn connection(self) -> Played {
        match self {
            Self::Request => {
                let mut played = played(Role::Server);
                played.settle();
                played
            }
            Self::Settings => {
                let mut played = played(Role::Client);
                played.settle();
                played
            }
            Self::End => {
                let played = played(Role::Client);
                played.peer.close(ErrorCode::H3_NO_ERROR);
                played
            }
        }
    }

    /// Waits for it: whether it came before the connection ended.
    fn wait(self, handle: &Handle) -> Wait<'_> {
        match self {
            Self::Request => Box::pin(async { handle.accept_request().await.is_ok() }),
            Self::Settings => Box::pin(async { handle.peer_settings(|_| ()).await.is_ok() }),
            Self::End => Box::pin(async { handle.open_request().await.is_ok() }),
        }
    }
}

/// A waker that no other wakes the same task as, for all that can be told.
struct Once(Arc<Counting>);

impl Wake for Once {
    fn wake(self: Arc<Self>) {
        self.0.wake_by_ref();
    }
}

/// Polls `wait` with a waker of its own, as an executor may do.
fn poll_anew(wait: &mut Wait<'_>, task: &Arc<Counting>) -> Poll<bool> {
    let waker = Waker::from(Arc::new(Once(task.clone())));
    wait.as_mut().poll(&mut Context::from_waker(&waker))
}

/// The task, and how many references to it there are when nothing waits.
fn task() -> (Arc<Counting>, usize) {
    let (task, waker) = counting();
    drop(waker);
    let alone = Arc::strong_count(&task);
    (task, alone)
}

#[test]
fn a_wait_polled_again_leaves_one_waker() {
    for what in WAITS {
        let mut played = what.connection();
        let handle = played.driver.handle();
        let (task, alone) = task();
        let mut wait = what.wait(&handle);
        for _ in 0..5 {
            assert!(poll_anew(&mut wait, &task).is_pending(), "{what:?}");
            assert_eq!(Arc::strong_count(&task), alone + 1, "{what:?}");
        }
        assert_eq!(woken(&task), 0, "{what:?}");
        if what != For::End {
            handle.close(ErrorCode::H3_NO_ERROR).unwrap();
        }
        assert!(played.settle());
        assert_eq!(woken(&task), 1, "{what:?}");
        assert_eq!(Arc::strong_count(&task), alone, "{what:?}");
        assert_eq!(poll_anew(&mut wait, &task), Poll::Ready(false), "{what:?}");
    }
}

#[test]
fn a_wait_that_is_dropped_leaves_no_waker() {
    for what in WAITS {
        let played = what.connection();
        let handle = played.driver.handle();
        let (task, alone) = task();
        for _ in 0..5 {
            let mut wait = what.wait(&handle);
            assert!(poll_anew(&mut wait, &task).is_pending(), "{what:?}");
            drop(wait);
            assert_eq!(Arc::strong_count(&task), alone, "{what:?}");
        }
        assert_eq!(woken(&task), 0, "{what:?}");
    }
}

/// The peer sends a request, whose HEADERS frame has begun.
fn request(played: &mut Played) {
    played.peer.open_bidirectional().send.write(&[1, 16]);
    played.settle();
}

/// A wait that is dropped, before it is woken or as it is over, takes nothing
/// from one that goes on.
#[test]
fn waits_of_one_task_are_kept_apart() {
    let mut played = For::Request.connection();
    let handle = played.driver.handle();
    let (task, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    let alone = Arc::strong_count(&task);
    let mut waits = [(); 3].map(|()| For::Request.wait(&handle));
    for wait in &mut waits {
        assert!(wait.as_mut().poll(&mut cx).is_pending());
    }
    let [mut first, second, mut third] = waits;
    drop(second);
    assert_eq!(Arc::strong_count(&task), alone + 2);

    request(&mut played);
    assert_eq!(woken(&task), 1);
    assert_eq!(Arc::strong_count(&task), alone + 1);
    assert_eq!(first.as_mut().poll(&mut cx), Poll::Ready(true));
    // Completing the head hands the turn to the third registration.
    assert_eq!(woken(&task), 2);
    assert_eq!(Arc::strong_count(&task), alone);
    assert!(third.as_mut().poll(&mut cx).is_pending());
    drop(first);
    assert_eq!(Arc::strong_count(&task), alone + 1);
}

/// Nor does one that was woken, and is dropped before it is polled again.
#[test]
fn a_wait_that_was_woken_takes_no_waker_of_another_with_it() {
    let mut played = For::Request.connection();
    let handle = played.driver.handle();
    let (task, alone) = task();
    let mut waits = [(); 3].map(|()| For::Request.wait(&handle));
    for wait in &mut waits {
        assert!(poll_anew(wait, &task).is_pending());
    }
    let [woken_only, mut takes, mut waits_again] = waits;
    request(&mut played);
    assert_eq!(woken(&task), 1);
    assert!(poll_anew(&mut takes, &task).is_pending());
    assert_eq!(Arc::strong_count(&task), alone + 2);
    drop(woken_only);
    assert_eq!(woken(&task), 2);
    assert_eq!(Arc::strong_count(&task), alone + 1);
    assert_eq!(poll_anew(&mut takes, &task), Poll::Ready(true));
    assert_eq!(woken(&task), 3);
    assert_eq!(Arc::strong_count(&task), alone);
    assert!(poll_anew(&mut waits_again, &task).is_pending());
    let before = woken(&task);
    assert_eq!(Arc::strong_count(&task), alone + 1);
    request(&mut played);
    assert_eq!(woken(&task), before + 1);
    assert_eq!(poll_anew(&mut waits_again, &task), Poll::Ready(true));
}

#[test]
fn waits_are_dropped_in_any_order() {
    for first in 0..5 {
        let played = For::Request.connection();
        let handle = played.driver.handle();
        let (task, alone) = task();
        let mut waits: Vec<_> = (0..5).map(|_| For::Request.wait(&handle)).collect();
        for wait in &mut waits {
            assert!(poll_anew(wait, &task).is_pending());
        }
        let mut index = first;
        let mut handoffs = 0;
        while !waits.is_empty() {
            drop(waits.remove(index));
            let passed = index == 0 && !waits.is_empty();
            handoffs += usize::from(passed);
            assert_eq!(woken(&task), handoffs);
            // A handoff consumes the successor's waker before it repolls.
            assert_eq!(
                Arc::strong_count(&task),
                alone + waits.len() - usize::from(passed)
            );
            if passed {
                assert!(poll_anew(&mut waits[0], &task).is_pending());
            }
            assert_eq!(Arc::strong_count(&task), alone + waits.len());
            index = 0;
        }
        assert_eq!(Arc::strong_count(&task), alone);
    }
}
