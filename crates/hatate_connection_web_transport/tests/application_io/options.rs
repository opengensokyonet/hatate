//! Only the shared send end supports application write options.
use super::{Rig, SharedEnd, Tracked, Written, complete, poll};
use bytes::Buf;
use hatate_connection::{
    quic::{PeerStopCode, StopSending as _},
    test_support::{MemorySendStream, MemoryWriteError},
};
use hatate_connection_web_transport::StreamError;
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_io::{
    Combine, PollWriteExt as _, Write, WriteResult, WriteSegment, calls::WriteAllHostExt as _,
};
use sakuya_var_int::VarInt;
use std::{
    error::Error,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

struct Tag(&'static str);

#[derive(Debug, Default, PartialEq, Eq)]
struct TaggedWrites(Vec<(&'static str, Written)>);

impl Combine for TaggedWrites {
    fn combine(mut self, other: Self) -> Self {
        self.0.extend(other.0);
        self
    }
}

#[derive(Debug, snafu::Snafu)]
#[snafu(display("write with tag {tag} failed"))]
struct TaggedError {
    tag: &'static str,
    source: MemoryWriteError,
}

impl PeerStopCode<TaggedError> for Tracked<SharedEnd> {
    fn stop_code(error: &TaggedError) -> Option<ErrorCode> {
        <MemorySendStream as PeerStopCode<_>>::stop_code(&error.source)
    }
}

impl Write<Tag> for Tracked<SharedEnd> {
    type Error = TaggedError;
    type Report = TaggedWrites;

    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        tag: &Tag,
    ) -> Poll<WriteResult<Self, Tag>>
    where
        Self: 'v,
    {
        <Self as Write<()>>::poll_write(host, cx, input, &())
            .map_ok(|part| {
                part.map(|segment| WriteSegment {
                    count: segment.count,
                    report: TaggedWrites(vec![(tag.0, segment.report)]),
                })
            })
            .map_err(|source| TaggedError { tag: tag.0, source })
    }
}

#[test]
fn application_options_and_segment_reports_survive_backpressure() {
    let rig = Rig::new();
    let streams = rig.streams.clone();
    rig.local.limit_next_write(5);
    let mut local = complete(&rig.driver, streams.open_bidirectional()).unwrap();
    let peer = rig.peer.accept_bidirectional().unwrap();
    let mut write = pin!(Pin::new(&mut local.send).write_all(b"abcdef".as_slice(), Tag("payload")));
    assert!(poll(write.as_mut()).is_pending());
    assert_eq!(peer.receive.read_available(), [0x40, 0x41, 0, b'a', b'b']);
    assert!(poll(write.as_mut()).is_pending());
    assert!(peer.receive.read_available().is_empty());
    peer.receive.grant_write(1);
    assert!(poll(write.as_mut()).is_pending());
    assert_eq!(peer.receive.read_available(), b"c");
    peer.receive.grant_write(3);
    assert_eq!(
        complete(&rig.driver, write).unwrap(),
        TaggedWrites(vec![
            ("payload", Written { bytes: 2, calls: 1 }),
            ("payload", Written { bytes: 1, calls: 1 }),
            ("payload", Written { bytes: 3, calls: 1 }),
        ])
    );
    assert_eq!(peer.receive.read_available(), b"def");
}

#[test]
fn stop_preserves_the_tagged_error_its_source_and_the_original_input() {
    for (code, application) in [
        (StreamErrorCode::new(30).http_code(), Some(30)),
        (WT_SESSION_GONE, None),
    ] {
        let rig = Rig::new();
        let streams = rig.streams.clone();
        let mut local = complete(&rig.driver, streams.open_bidirectional()).unwrap();
        let mut peer = rig.peer.accept_bidirectional().unwrap();
        peer.receive.stop_sending(code);
        let mut input = b"not sent".as_slice();
        let Poll::Ready(Err(error)) = Pin::new(&mut local.send).poll_write(
            &mut Context::from_waker(Waker::noop()),
            &mut input,
            &Tag("stopped"),
        ) else {
            panic!("expected peer STOP_SENDING")
        };
        assert_eq!(input, b"not sent");
        assert_eq!(error.peer_code(), Some(code));
        assert_eq!(
            error.application_code().map(StreamErrorCode::get),
            application
        );
        let tagged = error
            .source()
            .unwrap()
            .downcast_ref::<TaggedError>()
            .unwrap();
        assert_eq!(tagged.tag, "stopped");
        assert_eq!(
            tagged.source().unwrap().downcast_ref::<MemoryWriteError>(),
            Some(&MemoryWriteError::Stopped { code })
        );
        assert_eq!(peer.receive.read_available(), [0x40, 0x41, 0]);
    }
}

#[test]
fn termination_leaves_the_pending_tail_and_new_input_untouched() {
    let mut rig = Rig::new();
    let streams = rig.streams.clone();
    rig.local.limit_next_write(5);
    let mut local = complete(&rig.driver, streams.open_bidirectional()).unwrap();
    let peer = rig.peer.accept_bidirectional().unwrap();
    let mut input = b"abcdef".as_slice();
    {
        let mut write = pin!(Pin::new(&mut local.send).write_all(&mut input, Tag("pending")));
        assert!(poll(write.as_mut()).is_pending());
        assert_eq!(peer.receive.read_available(), [0x40, 0x41, 0, b'a', b'b']);
        rig.running
            .writer
            .abort(ErrorCode::H3_REQUEST_CANCELLED)
            .unwrap();
        peer.receive.grant_write(4);
        let Poll::Ready(Err(error)) = poll(write.as_mut()) else {
            panic!("the pending write must end with the session")
        };
        assert_eq!(error.completed(), 2);
        assert!(matches!(
            error.host_error(),
            Some(StreamError::Ended { .. })
        ));
    }
    assert_eq!(input, b"cdef");
    let mut fresh = b"new".as_slice();
    assert!(matches!(
        Pin::new(&mut local.send).poll_write(
            &mut Context::from_waker(Waker::noop()),
            &mut fresh,
            &Tag("late"),
        ),
        Poll::Ready(Err(StreamError::Ended { .. }))
    ));
    assert_eq!(fresh, b"new");
    assert!(peer.receive.read_available().is_empty());
    assert_eq!(peer.receive.final_size(), Some(VarInt::from_u32(5)));
    assert_eq!(peer.receive.reliable_size(), Some(VarInt::from_u32(3)));
}
