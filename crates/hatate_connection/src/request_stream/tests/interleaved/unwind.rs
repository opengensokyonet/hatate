//! A second write takes the place of the first at the stream, then unwinds.
use super::*;
use crate::{
    ConnectionDriver, LayerChoices,
    request_stream::tests::scripted::{Opening, Script, Then, opening_with_limit, ready},
    test_support::MemoryLayer,
};

fn assert_woken<S: SharedConnection>(
    http: &mut HttpSend<S, Server>,
    peer: &MemoryReceiveStream,
    provoke: impl FnOnce(),
    panic: &'static str,
    interrupted: bool,
) {
    let [(a, first_waker), (b, other_waker)] = [counter(), counter()];
    let mut waits = pin!(CallSlot::new());
    let mut first = Some(EncodeOperation::new(Data(data(b"first"))));
    assert!(poll_write(waits.as_mut(), &mut first, http, &first_waker).is_pending());
    assert_eq!(a.count(), 0);

    provoke();
    let mut other = Box::pin(CallSlot::new());
    let mut next = Some(EncodeOperation::new(Data(data(b"next"))));
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _ = poll_write(other.as_mut(), &mut next, http, &other_waker);
    }));
    assert_eq!(unwound.unwrap_err().downcast_ref(), Some(&panic));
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

#[test]
fn unwinding_after_the_stream_replaced_the_waker_wakes_the_first_write() {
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
    assert_woken(
        &mut http,
        &peer,
        || script.set(Script::until(0, Then::Unwinds)),
        "the stream unwinds",
        true,
    );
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
    );
}
