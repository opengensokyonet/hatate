//! A write that unwinds or is lent a different connection must give up its own place.
use std::sync::Mutex;

use super::*;
use crate::{
    ConnectionCore, LayerChoices,
    request_stream::tests::scripted::{
        Opening, Script, ScriptedConnection, opening_with_limit, ready,
    },
    test_support::MemoryLayer,
};

fn blocked() -> (
    HttpSend<ScriptedConnection, Server>,
    MemoryReceiveStream,
    Rc<Cell<Script>>,
) {
    let Opening {
        shared,
        stream,
        peer,
        script,
        ..
    } = opening_with_limit(Script::ALL, Some(5));
    let record = RequestRecord::new();
    record.set(&Method::GET);
    let mut http = HttpSend::new(shared, stream, record);
    let mut writer = &mut http;
    ready(HeadersFrame(response(200, &[])).encode_into(&mut writer)).unwrap();
    assert_eq!(peer.read_available().len(), 5);
    (http, peer, script)
}

/// The host gives back the borrow of the registration with a panic, either
/// while still holding the lock or just after releasing it.
#[derive(Clone)]
struct Returning {
    driver: Rc<Mutex<Shared>>,
    remaining: Rc<Cell<usize>>,
    poison: bool,
    panic_on_drop: Rc<Cell<bool>>,
    borrows: Rc<Cell<usize>>,
}

impl Drop for Returning {
    fn drop(&mut self) {
        assert!(!self.panic_on_drop.take(), "dropping the connection");
    }
}

impl nitori_sync::MutState for Returning {
    type State = ConnectionCore<LayerChoices<MemoryLayer>>;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl nitori_sync::SharedState for Returning {
    fn with<T>(&self, op: impl FnOnce(&mut ConnectionCore<LayerChoices<MemoryLayer>>) -> T) -> T {
        self.borrows.update(|count| count + 1);
        let driver = self
            .driver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let output = op(&mut driver.borrow_mut());
        let left = self.remaining.get();
        self.remaining.set(left.saturating_sub(1));
        if left == 1 {
            if !self.poison {
                drop(driver);
            }
            panic_any("returning the borrow");
        }
        output
    }
}

impl Returning {
    fn new(rig: &Rig, poison: bool) -> Self {
        Self {
            driver: Rc::new(Mutex::new(rig.shared.clone())),
            remaining: Rc::default(),
            poison,
            panic_on_drop: Rc::default(),
            borrows: Rc::default(),
        }
    }

    fn blocked(&self, rig: &Rig) -> (HttpSend<Self, Server>, MemoryReceiveStream) {
        rig.own.limit_next_write(5);
        let stream = rig.own.open_bidirectional();
        let peer = rig.peer.accept_bidirectional().unwrap().receive;
        let mut http = HttpSend::new(self.clone(), stream.send, RequestRecord::new());
        let mut writer = &mut http;
        ready(HeadersFrame(response(200, &[])).encode_into(&mut writer)).unwrap();
        assert_eq!(peer.read_available().len(), 5);
        (http, peer)
    }

    fn assert_poisoned(&self, borrow: usize, cleanup_borrows: usize, poll: impl FnOnce()) {
        self.borrows.set(0);
        self.remaining.set(borrow);
        let unwound = catch_unwind(AssertUnwindSafe(poll));
        let poisoned = self.driver.is_poisoned();
        self.driver.clear_poison();
        assert!(poisoned);
        assert_eq!(self.borrows.get(), borrow + cleanup_borrows);
        assert_eq!(
            unwound.unwrap_err().downcast_ref(),
            Some(&"returning the borrow")
        );
    }
}
fn assert_poisoned(wait: For) {
    let rig = Rig::new();
    let host = Returning::new(&rig, true);
    let (mut http, _peer) = host.blocked(&rig);
    let (other, waker) = counter();
    let mut second = pin!(CallSlot::new());
    let payload = late(wait, &Rc::default(), b"hello");
    let mut frame = Some(EncodeOperation::new(Data(payload)));
    // Check for the end in begin_data, then register.
    host.assert_poisoned(2, 1, || {
        let _ = poll_write(second.as_mut(), &mut frame, &mut http, &waker);
    });
    // Withdrawal must still reach a linked node after an unwind.
    drop(waker);
    assert_eq!(
        Arc::strong_count(&other),
        if wait == For::Length { 1 } else { 2 }
    );
}

#[test]
fn a_poisoned_lock_during_frame_cleanup_preserves_the_original_panic() {
    assert_poisoned(For::Octets);
}

#[test]
fn a_poisoned_lock_during_length_cleanup_preserves_the_original_panic() {
    assert_poisoned(For::Length);
}

#[test]
fn unwinding_after_encoding_headers_rolls_back_even_if_the_handle_panics_on_drop() {
    let mut rig = Rig::new();
    let _table = with_table(&mut rig);
    let host = Returning::new(&rig, false);
    let stream = rig.own.open_bidirectional();
    let _peer = rig.peer.accept_bidirectional().unwrap();
    let mut http = HttpSend::<_, Client>::new(host.clone(), stream.send, RequestRecord::new());
    let mut slot = pin!(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(HeadersFrame(get(&[]))));
    // The second borrow encodes the section, before the write can register.
    host.borrows.set(0);
    host.remaining.set(2);
    host.panic_on_drop.set(true);
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _ = poll_write(slot.as_mut(), &mut frame, &mut http, Waker::noop());
    }));
    assert_eq!(
        unwound.unwrap_err().downcast_ref(),
        Some(&"returning the borrow")
    );
    assert!(!host.panic_on_drop.get());
    assert_eq!(host.borrows.get(), 3, "check, encode, rollback");
    assert_eq!(outstanding(&rig), 0);
}

#[test]
fn a_poisoned_lock_during_headers_cleanup_preserves_the_original_panic() {
    let mut rig = Rig::new();
    let _table = with_table(&mut rig);
    let host = Returning::new(&rig, true);
    rig.own.limit_next_write(0);
    let stream = rig.own.open_bidirectional();
    let _peer = rig.peer.accept_bidirectional().unwrap();
    let mut http = HttpSend::<_, Client>::new(host.clone(), stream.send, RequestRecord::new());
    let mut slot = pin!(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(HeadersFrame(get(&[]))));
    // Check, encode a section that refers to the table, then register.
    // Both withdrawal and rollback recover the poisoned lock and run cleanly.
    host.assert_poisoned(3, 2, || {
        let _ = poll_write(slot.as_mut(), &mut frame, &mut http, Waker::noop());
    });
    assert_eq!(outstanding(&rig), 0);
}

#[test]
fn a_length_wait_cannot_reuse_its_key_on_another_connection() {
    let (mut a, _peer_a, _) = blocked();
    let (mut b, _peer_b, _) = blocked();
    let mut slot = pin!(CallSlot::new());
    let payload = late(For::Length, &Rc::default(), b"hello");
    let mut frame = Some(EncodeOperation::new(Data(payload)));
    assert!(poll_write(slot.as_mut(), &mut frame, &mut a, Waker::noop()).is_pending());
    assert!(matches!(
        poll_write(slot.as_mut(), &mut frame, &mut b, Waker::noop()),
        Poll::Ready(Err(WriteRequestStreamError::Interrupted))
    ));
}

#[test]
fn trailers_cannot_resume_on_another_connection_with_the_same_section_number() {
    let (mut a, _peer_a, _) = blocked();
    let (mut b, peer_b, _) = blocked();
    let mut slot = pin!(CallSlot::new());
    let mut other = pin!(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(HeadersFrame(trailers(&[]))));
    let mut next = Some(EncodeOperation::new(HeadersFrame(trailers(&[]))));
    assert!(poll_write(slot.as_mut(), &mut frame, &mut a, Waker::noop()).is_pending());
    assert!(poll_write(other.as_mut(), &mut next, &mut b, Waker::noop()).is_pending());
    peer_b.grant_write(1000);
    assert!(matches!(
        poll_write(slot.as_mut(), &mut frame, &mut b, Waker::noop()),
        Poll::Ready(Err(WriteRequestStreamError::Interrupted))
    ));
    assert_eq!(peer_b.read_available(), []);
}

#[test]
fn a_buffered_frame_cannot_resume_on_another_connection() {
    use nitori_io::{WithPayload, WithPayloadView};

    let (mut a, _peer_a, _) = blocked();
    let (mut b, peer_b, _) = blocked();
    let mut slot = pin!(CallSlot::<
        WithPayload<DataFramesSink<ScriptedConnection, Server>>,
        _,
    >::new());
    let mut poll = |http: &mut HttpSend<ScriptedConnection, Server>| {
        let writer = http;
        let mut sink = writer.data_frame_writer();
        let view = WithPayloadView::new(Pin::new(&mut sink).view(), b"body");
        slot.as_mut()
            .poll_with(pin!(view), &mut Context::from_waker(Waker::noop()), |_| {
                Some(WriteDataFrame)
            })
    };
    assert!(poll(&mut a).is_pending());
    peer_b.grant_write(1000);
    assert!(matches!(
        poll(&mut b),
        Poll::Ready(Some(Err(WriteRequestStreamError::Interrupted)))
    ));
    assert_eq!(peer_b.read_available(), []);
}
