//! A write that unwinds or is lent a different connection must give up its own place.
use std::sync::Mutex;

use super::*;
use crate::{
    ConnectionDriver, LayerChoices,
    composition::WriteWaitsFor,
    request_stream::tests::scripted::{
        Opening, Script, ScriptedConnection, Then, opening_with_limit, ready,
    },
    test_support::MemoryLayer,
};

fn assert_woken<S: SharedConnection>(
    http: &mut HttpSend<S, Server>,
    peer: &MemoryReceiveStream,
    provoke: impl FnOnce(),
    panic: &'static str,
    interrupted: bool,
    registered: bool,
) {
    let [(a, first_waker), (b, other_waker)] = [counter(), counter()];
    let mut waits = pin!(CallSlot::new());
    let mut first = Some(EncodeOperation::new(Data(data(b"first"))));
    assert!(poll_write(waits.as_mut(), &mut first, http, &first_waker).is_pending());
    assert_eq!(a.count(), 0);

    let mut other = Box::pin(CallSlot::new());
    let mut next = Some(EncodeOperation::new(Data(data(b"next"))));
    if registered {
        assert!(poll_write(other.as_mut(), &mut next, http, &other_waker).is_pending());
    }
    provoke();
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _ = poll_write(other.as_mut(), &mut next, http, &other_waker);
    }));
    assert_eq!(unwound.unwrap_err().downcast_ref(), Some(&panic));
    assert_eq!(a.count(), 1, "before dropping the slot or granting room");
    drop(other);
    drop(other_waker);
    assert_eq!(b.count(), 0);
    peer.grant_write(1000);
    assert_eq!(b.count(), 1, "the stream kept the second waker");
    assert_eq!(
        (a.count(), Arc::strong_count(&b)),
        (1, 1),
        "the connection must wake the first write and release the second waker"
    );

    let written = poll_write(waits.as_mut(), &mut first, http, &first_waker);
    if interrupted {
        assert!(matches!(
            written,
            Poll::Ready(Err(WriteRequestStreamError::Interrupted))
        ));
        assert_eq!(peer.read_available(), []);
    } else {
        assert!(matches!(written, Poll::Ready(Ok(_))));
        assert_eq!(peer.read_available(), b"\x00\x05first");
    }
}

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
    let mut http = HttpSend::new(shared, stream, RequestRecord::new());
    let mut writer = RequestStreamWriter::new(&mut http);
    ready(HeadersFrame(response(200, &[])).encode_into(&mut writer)).unwrap();
    assert_eq!(peer.read_available().len(), 5);
    (http, peer, script)
}

#[test]
fn unwinding_after_the_stream_replaced_the_waker_wakes_the_first_write() {
    for registered in [false, true] {
        let (mut http, peer, script) = blocked();
        assert_woken(
            &mut http,
            &peer,
            || script.set(Script::until(0, Then::Unwinds)),
            "the stream unwinds",
            true,
            registered,
        );
    }
}

struct PanickingClone {
    shared: Shared,
    panics: Rc<Cell<bool>>,
}

impl Clone for PanickingClone {
    fn clone(&self) -> Self {
        assert!(!self.panics.take(), "cloning the connection");
        Self {
            shared: self.shared.clone(),
            panics: self.panics.clone(),
        }
    }
}

impl SharedConnection for PanickingClone {
    type Choices = LayerChoices<MemoryLayer>;

    fn with<T>(&self, op: impl FnOnce(&mut ConnectionDriver<Self::Choices>) -> T) -> T {
        op(&mut self.shared.borrow_mut())
    }
}

#[test]
fn unwinding_while_cloning_the_connection_wakes_the_first_write_and_keeps_no_waker() {
    let mut rig = Rig::new();
    let panics = Rc::new(Cell::new(false));
    let shared = PanickingClone {
        shared: rig.shared.clone(),
        panics: panics.clone(),
    };
    rig.own.limit_next_write(5);
    let stream = rig.own.open_bidirectional();
    let peer = rig.peer.accept_bidirectional().unwrap();
    let mut http = HttpSend::new(shared, stream.send, RequestRecord::new());
    let mut writer = RequestStreamWriter::new(&mut http);
    rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
        .unwrap();
    assert_eq!(peer.receive.read_available().len(), 5);
    assert_woken(
        &mut http,
        &peer.receive,
        || panics.set(true),
        "cloning the connection",
        false,
        false,
    );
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

impl SharedConnection for Returning {
    type Choices = LayerChoices<MemoryLayer>;

    fn with<T>(&self, op: impl FnOnce(&mut ConnectionDriver<Self::Choices>) -> T) -> T {
        self.borrows.update(|count| count + 1);
        let driver = self.driver.lock().unwrap();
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
        let mut writer = RequestStreamWriter::new(&mut http);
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

#[test]
fn unwinding_after_unlocking_with_a_new_key_wakes_only_the_first_write() {
    for panic_on_drop in [false, true] {
        let rig = Rig::new();
        let host = Returning::new(&rig, false);
        let (mut http, peer) = host.blocked(&rig);
        host.borrows.set(0);
        assert_woken(
            &mut http,
            &peer,
            || {
                // One end check, then one registration on each first poll.
                assert_eq!(host.borrows.get(), 2);
                host.remaining.set(2);
                host.panic_on_drop.set(panic_on_drop);
            },
            "returning the borrow",
            false,
            false,
        );
        assert!(!host.panic_on_drop.get());
        // One borrow for the unwind, one for the first write's completion.
        assert_eq!(host.borrows.get(), 6);
    }
}

fn assert_poisoned(wait: For) {
    let rig = Rig::new();
    let host = Returning::new(&rig, true);
    let (mut http, _peer) = host.blocked(&rig);
    let mut first = pin!(CallSlot::new());
    let mut frame = Some(EncodeOperation::new(Data(data(b"first"))));
    let (_, waker) = counter();
    assert!(poll_write(first.as_mut(), &mut frame, &mut http, &waker).is_pending());

    let (other, waker) = counter();
    let mut second = pin!(CallSlot::new());
    let payload = late(wait, &Rc::default(), b"hello");
    let mut frame = Some(EncodeOperation::new(Data(payload)));
    // Check for the end in begin_data, then register.
    host.assert_poisoned(2, 1, || {
        let _ = poll_write(second.as_mut(), &mut frame, &mut http, &waker);
    });
    // The driver still has the registration: it refused the cleanup borrow.
    drop(waker);
    assert_eq!(
        Arc::strong_count(&other),
        if wait == For::Length { 2 } else { 3 }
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
    // Both withdrawal and rollback try to borrow the poisoned lock.
    host.assert_poisoned(3, 2, || {
        let _ = poll_write(slot.as_mut(), &mut frame, &mut http, Waker::noop());
    });
    assert_eq!(outstanding(&rig), 1);
}

#[test]
fn a_slot_lent_the_same_stream_number_on_another_connection_leaves_it_alone() {
    let (mut a, peer_a, _) = blocked();
    let (mut b, peer_b, script) = blocked();
    assert_eq!(a.id(), b.id());
    let [(p, wp), (x, wx), (q, wq), (y, wy)] = [(); 4].map(|()| counter());
    let [mut first, mut slot, mut third, mut last] = [(); 4].map(|()| Box::pin(CallSlot::new()));
    let [mut one, mut two, mut three, mut four] =
        [(); 4].map(|()| Some(EncodeOperation::new(Data(data(b"body")))));
    assert!(poll_write(first.as_mut(), &mut one, &mut a, &wp).is_pending());
    assert!(poll_write(slot.as_mut(), &mut two, &mut a, &wx).is_pending());
    assert!(poll_write(third.as_mut(), &mut three, &mut b, &wq).is_pending());
    assert!(poll_write(last.as_mut(), &mut four, &mut b, &wy).is_pending());
    assert_eq!((p.count(), x.count(), q.count(), y.count()), (0, 0, 0, 0));

    script.set(Script::until(0, Then::Unwinds));
    let result = catch_unwind(AssertUnwindSafe(|| {
        poll_write(slot.as_mut(), &mut two, &mut b, &wx)
    }));
    drop(slot);
    drop(wx);
    assert_eq!((p.count(), x.count(), q.count(), y.count()), (1, 0, 0, 0));
    peer_a.grant_write(1000);
    peer_b.grant_write(1000);
    assert_eq!((p.count(), x.count(), q.count(), y.count()), (1, 1, 0, 1));
    assert_eq!(Arc::strong_count(&x), 1);
    assert!(matches!(
        result.unwrap(),
        Poll::Ready(Err(WriteRequestStreamError::Interrupted))
    ));

    script.set(Script::ALL);
    assert!(matches!(
        poll_write(first.as_mut(), &mut one, &mut a, &wp),
        Poll::Ready(Ok(_))
    ));
    assert!(matches!(
        poll_write(last.as_mut(), &mut four, &mut b, &wy),
        Poll::Ready(Ok(_))
    ));
    assert_eq!(q.count(), 1);
    assert_eq!(peer_a.read_available(), b"\x00\x04body");
    assert_eq!(peer_b.read_available(), b"\x00\x04body");
}

#[test]
fn withdrawing_a_key_on_unwind_uses_only_its_owner() {
    // Exercise the cleanup itself even when the view check stops a changed
    // stream before it can be polled.
    let (a, _peer_a, _) = blocked();
    let (b, _peer_b, _) = blocked();
    assert_eq!(a.id(), b.id());
    let wait = |http: &HttpSend<ScriptedConnection, Server>| {
        let (task, waker) = counter();
        let mut waiting = http.waiting();
        assert!(
            waiting
                .on(
                    http.connection.shared(),
                    WriteWaitsFor::FirstOctet,
                    &Context::from_waker(&waker)
                )
                .is_none()
        );
        (task, waiting)
    };
    let (p, _first) = wait(&a);
    let (x, mut slot) = wait(&a);
    let (q, _third) = wait(&b);
    let (y, _last) = wait(&b);
    slot.unwound(b.connection.shared(), b.id(), &b.request);
    assert_eq!((p.count(), x.count(), q.count(), y.count()), (1, 0, 1, 1));
    assert_eq!(Arc::strong_count(&x), 1);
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
        let mut writer = RequestStreamWriter::new(http);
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
