//! An application buffer can free another live direction as soon as it advances.
use super::*;
use bytes::Buf;
use hatate_wire_web_transport::StreamErrorCode;
use nitori_io::{PollWriteExt as _, SkipHostExt as _};
use std::task::Waker;

struct ReleaseWithBytes<G> {
    data: &'static [u8],
    held: Option<G>,
}
impl<G> Buf for ReleaseWithBytes<G> {
    fn remaining(&self) -> usize {
        self.data.len()
    }
    fn chunk(&self) -> &[u8] {
        self.data
    }
    fn advance(&mut self, n: usize) {
        self.data.advance(n);
        if self.data.is_empty() {
            drop(self.held.take());
        }
    }
}

#[test]
fn advancing_input_can_release_a_sibling_stream() {
    let rig = Rig::new();
    let streams = rig.streams.clone();
    let mut first = complete(&rig.driver, streams.open_bidirectional()).unwrap();
    let second = complete(&rig.driver, streams.open_bidirectional()).unwrap();
    let dest = rig.peer.accept_bidirectional().unwrap().receive;
    let sibling = rig.peer.accept_bidirectional().unwrap().receive;
    assert_eq!(dest.read_available(), [0x40, 0x41, 0]);
    assert_eq!(sibling.read_available(), [0x40, 0x41, 0]);
    let mut data = ReleaseWithBytes {
        data: b"x",
        held: Some(second),
    };
    let result = Pin::new(&mut first.send).poll_write(
        &mut Context::from_waker(Waker::noop()),
        &mut data,
        &(),
    );
    assert!(matches!(result, Poll::Ready(Ok(Some(segment))) if segment.count.get()==1));
    assert!(data.held.is_none());
    assert_eq!(dest.sending_handles(), 2);
    assert_eq!(sibling.sending_handles(), 0);
    assert_eq!(dest.read_available(), b"x");
    assert_eq!(
        sibling.reset_code(),
        Some(StreamErrorCode::new(0).http_code())
    );
}

#[test]
fn caller_defined_skip_bound_can_inspect_the_connection() {
    let rig = Rig::new();
    let streams = rig.streams.clone();
    let mut first = complete(&rig.driver, streams.open_bidirectional()).unwrap();
    let src = rig.peer.accept_bidirectional().unwrap().send;
    src.write(b"ab");
    src.end();
    assert_eq!(
        complete(
            &rig.driver,
            first.receive.skip_unpin(usize::from(
                streams.can_open(StreamDirection::Bidirectional).unwrap()
            ))
        )
        .unwrap(),
        Some(1)
    );
    let mut data = Vec::new();
    let marks = complete(&rig.driver, first.receive.read_exact_unpin(&mut data, 1)).unwrap();
    assert_eq!(marks.0, b"b");
    assert_eq!(data, b"b");
}
