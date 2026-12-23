//! Each new stream starts a fresh offset space. Its reverse direction
//! carries application bytes from offset zero.
use super::*;
use hatate_connection_web_transport::Receive;
use nitori_io::prelude::*;

thread_local! {
    static COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn record_clone(mark: &Marks) {
    if !mark.bytes.is_empty() {
        COPIES.set(COPIES.get() + 1);
    }
}

fn check_payload(driver: &Shared, stream: &mut Receive<Shared>, start: usize) {
    // An empty read and an empty skip must not mark the stream as finished.
    assert_eq!(
        complete(driver, stream.skip_unpin(0usize)).unwrap(),
        Some(0)
    );
    let mut empty: &mut [u8] = &mut [];
    assert!(
        complete(driver, stream.read_unpin(&mut empty))
            .unwrap()
            .is_none()
    );
    let byte = complete(driver, stream.read_chunk_unpin(NonZeroUsize::MIN))
        .unwrap()
        .unwrap();
    assert_eq!(byte.metadata.offsets, [start]);
    assert_eq!(byte.metadata.bytes, b"a");
    assert_eq!(
        complete(driver, stream.skip_unpin(1usize)).unwrap(),
        Some(1)
    );
    let mut out = [0u8; 1];
    let byte = complete(driver, stream.read_unpin(&mut out.as_mut_slice()))
        .unwrap()
        .unwrap();
    assert_eq!(out, *b"c");
    assert_eq!(byte.metadata.offsets, [start + 2]);
    assert_eq!(byte.metadata.bytes, b"c");
}

#[test]
fn every_stream_header_field_retains_its_own_bytes_and_offsets_after_dispatch() {
    let rig = Rig::new();
    let uni = rig.peer.open_unidirectional();
    let bi = rig.peer.open_bidirectional();
    COPIES.set(0);
    for (sender, signal) in [(&uni, 0x54), (&bi.send, 0x41)] {
        sender.write(&[0x80, 0, 0, signal, 0xc0, 0, 0, 0, 0, 0, 0]);
    }
    let mut incoming = pin!(rig.streams.accept_unidirectional());
    let mut pair = pin!(rig.streams.accept_bidirectional());
    assert!(poll(incoming.as_mut()).is_pending());
    assert!(poll(pair.as_mut()).is_pending());
    assert!(poll(Pin::new(&mut *rig.driver.borrow_mut())).is_pending());
    assert!(poll(incoming.as_mut()).is_pending());
    assert!(poll(pair.as_mut()).is_pending());
    uni.write(&[0, b'a', b'b', b'c']);
    bi.send.write(&[0, b'a', b'b', b'c']);
    let mut uni = complete(&rig.driver, incoming).unwrap();
    let mut bi = complete(&rig.driver, pair).unwrap();
    assert_eq!(COPIES.get(), 0);
    for (stream, signal) in [(&mut uni, 0x54), (&mut bi.receive, 0x41)] {
        let head = stream.header().unwrap();
        assert_eq!(head.signal.value.width(), VarIntWidth::Four);
        assert_eq!(head.signal.metadata.bytes, [0x80, 0, 0, signal]);
        assert_eq!(head.signal.metadata.offsets, [0, 1, 2, 3]);
        assert_eq!(head.session.value.width(), VarIntWidth::Eight);
        assert_eq!(head.session.metadata.bytes, [0xc0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(head.session.metadata.offsets, [4, 5, 6, 7, 8, 9, 10, 11]);
        check_payload(&rig.driver, stream, 12);
        assert_eq!(
            stream.header().unwrap().signal.metadata.offsets,
            [0, 1, 2, 3]
        );
    }
}

#[test]
fn the_reply_has_no_header_and_keeps_its_first_byte_at_zero() {
    let rig = Rig::new();
    let mut opened = complete(&rig.driver, rig.streams.open_bidirectional()).unwrap();
    let peer = rig.peer.accept_bidirectional().unwrap();
    assert_eq!(peer.receive.read_available(), [0x40, 0x41, 0]);
    peer.send.write(b"abc");
    assert!(opened.receive.header().is_none());
    check_payload(&rig.driver, &mut opened.receive, 0);
}

#[test]
fn a_bidirectional_stream_exchanges_bytes_while_a_capsule_type_is_incomplete() {
    use hatate_connection::quic::StreamIdentity as _;

    let mut rig = Rig::new();
    // Only the first half of the four-byte WT_DRAIN_SESSION type.
    let first = rig.send(&[0x80, 0]);
    {
        let mut event = pin!(drive(
            &mut rig.session.driver,
            rig.session.reader.next_event()
        ));
        let ready = std::sync::Arc::new(common::Signal::default());
        assert!(ready.poll(event.as_mut()).is_pending());

        let peer = rig.peer.open_bidirectional();
        peer.send.write(&[0x40, 0x41, 0, b'a', b'b', b'c']);
        let mut stream = complete(&rig.driver, rig.streams.accept_bidirectional()).unwrap();
        assert_eq!(stream.receive.id(), peer.send.stream_id());
        check_payload(&rig.driver, &mut stream.receive, 3);
        complete(&rig.driver, stream.send.write_all_unpin(&b"reply"[..], ())).unwrap();
        assert_eq!(peer.receive.read_available(), b"reply");
        assert!(ready.poll(event.as_mut()).is_pending());

        // Complete the type and its zero Length in a separate DATA frame.
        ready.take();
        let rest = data_frame(&[0x78, 0xae, 0]);
        let second = rig.sent + rest.len() - 3;
        rig.stream.send.write(&rest);
        assert!(ready.take());
        let Poll::Ready(Ok(SessionEvent::DrainRequested(header))) = ready.poll(event.as_mut())
        else {
            panic!("the original wait must deliver the drain request")
        };
        assert_eq!(header.capsule_type.metadata.bytes, [0x80, 0, 0x78, 0xae]);
        assert_eq!(
            header.capsule_type.metadata.offsets,
            [first.start, first.start + 1, second, second + 1]
        );
        assert_eq!(header.length.metadata.offsets, [second + 2]);
        rig.sent += rest.len();
    }
    rig.stream.send.end();
    assert!(matches!(
        rig.event(),
        SessionEvent::Closed(ReceivedClose::Fin)
    ));
}
