//! Ownership is checked before a WT data stream gets its first write.
use super::super::*;
use hatate_connection::{
    protocol::StreamSide, quic::RequirePrefix, test_support::MemoryPrefixError,
};
use hatate_connection_web_transport::OpenError;

#[derive(Default)]
pub(crate) struct Held {
    pub(crate) read: bool,
    pub(crate) write: bool,
    /// The sending direction ends before the header can be required.
    pub(crate) ended: bool,
    /// What becomes of the writes of the next unidirectional stream.
    pub(crate) script: Option<Rc<RefCell<super::unwritten::Script>>>,
    pub(crate) receive: Option<MemoryReceiveStream>,
    pub(crate) send: Option<MemorySendStream>,
}

impl RequirePrefix for LimitedSend {
    type PrefixOptions = OnDrop;
    type PrefixError = <MemorySendStream as RequirePrefix>::PrefixError;
    fn require_prefix(&mut self, end: sakuya_var_int::VarInt) -> Result<(), Self::PrefixError> {
        self.inner.require_prefix(end)
    }
}

#[test]
fn a_stream_that_cannot_keep_its_header_in_a_reset_is_not_handed_over() {
    let rig = Rig::declared().establish();
    let streams = rig.session.session.clone();
    while rig.peer.accept_unidirectional().is_some() {}
    rig.window.borrow_mut().opened.ended = true;
    assert!(matches!(
        complete(&rig.driver, streams.open_unidirectional()),
        Err(OpenError::Prefix {
            source: MemoryPrefixError::Ended
        })
    ));
    assert!(matches!(
        complete(&rig.driver, streams.open_bidirectional()),
        Err(OpenError::Prefix {
            source: MemoryPrefixError::Ended
        })
    ));
    let pair = rig.peer.accept_bidirectional().unwrap();
    assert_eq!(pair.send.stopped(), Some(ErrorCode::H3_INTERNAL_ERROR));
    for peer in [rig.peer.accept_unidirectional().unwrap(), pair.receive] {
        assert_eq!(peer.reset_code(), Some(ErrorCode::H3_INTERNAL_ERROR));
        assert!(peer.read_available().is_empty());
        assert_eq!(peer.sending_handles(), 0);
    }
    // Only these streams failed.
    rig.window.borrow_mut().opened = Held::default();
    complete(&rig.driver, streams.open_bidirectional()).unwrap();
    assert_eq!(rig.peer.closed(), None);
}

#[test]
fn a_shared_direction_prevents_handoff_before_the_first_write() {
    for (read, write, side) in [
        (true, true, StreamSide::Receive),
        (true, false, StreamSide::Receive),
        (false, true, StreamSide::Send),
    ] {
        let rig = Rig::declared().establish();
        let streams = rig.session.session.clone();
        rig.window.borrow_mut().opened = Held {
            read,
            write,
            ..Default::default()
        };
        let Err(OpenError::Shared { source }) = complete(&rig.driver, streams.open_bidirectional())
        else {
            panic!("the WT open must report the shared direction")
        };
        let peer = rig.peer.accept_bidirectional().unwrap();
        assert_eq!(source.stream, peer.send.stream_id());
        assert_eq!(source.side, side);
        assert_eq!(peer.send.stopped(), Some(ErrorCode::H3_INTERNAL_ERROR));
        assert_eq!(
            peer.receive.reset_code(),
            Some(ErrorCode::H3_INTERNAL_ERROR)
        );
        assert!(peer.receive.read_available().is_empty());
        assert_eq!(peer.receive.sending_handles(), usize::from(write));
        rig.window.borrow_mut().opened = Held::default();
        assert_eq!(peer.receive.sending_handles(), 0);
        let next = complete(&rig.driver, streams.open_bidirectional()).unwrap();
        assert_ne!(next.send.id(), source.stream);
        assert_eq!(rig.peer.closed(), None);
    }
}

#[test]
fn a_shared_sending_direction_cannot_begin_a_unidirectional_header() {
    let rig = Rig::declared().establish();
    let streams = rig.session.session.clone();
    while rig.peer.accept_unidirectional().is_some() {}
    rig.window.borrow_mut().opened.write = true;
    let Err(OpenError::Shared { source }) = complete(&rig.driver, streams.open_unidirectional())
    else {
        panic!("the WT open must report the shared direction")
    };
    let peer = rig.peer.accept_unidirectional().unwrap();
    let stream = source.stream;
    assert_eq!(peer.stream_id(), stream);
    assert_eq!(peer.reset_code(), None);
    assert!(peer.read_available().is_empty());
    assert_eq!(peer.sending_handles(), 1);
    rig.window.borrow_mut().opened = Held::default();
    assert_eq!(peer.sending_handles(), 0);
    let end = complete_poll_end(&rig.driver);
    assert_eq!(
        end,
        hatate_connection::error::ConnectionEnd::Failed {
            error: hatate_connection::error::ConnectionError::SharedStream {
                stream,
                side: StreamSide::Send
            },
        }
    );
    assert_eq!(
        rig.peer.closed(),
        Some((false, ErrorCode::H3_INTERNAL_ERROR))
    );
    assert!(peer.read_available().is_empty());
    assert_eq!(peer.reset_code(), None);
}

fn complete_poll_end(driver: &Shared) -> hatate_connection::error::ConnectionEnd {
    for _ in 0..16 {
        if let Poll::Ready(end) = poll(Pin::new(&mut *driver.borrow_mut())) {
            return end;
        }
    }
    panic!("the connection must report a shared unidirectional writer");
}
