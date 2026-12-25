//! The first frame of a stream that a larger value lends.
use core::pin::Pin;

use nitori_call::{Direct, DirectAccess};

use super::*;
use crate::stream::{FrameStreamParts, LendFrameStream, read_first_frame_lent};

type Slice = PacedSlice<'static>;
type Frames = FrameStream<Parts, RequestStreamKind, Slice, ()>;

/// A value that has a stream before and after its first frame.
enum Holder {
    Unread(Poisonable<Slice>),
    Read(Frames),
    Given,
}

impl LendFrameStream for Direct<Holder> {
    type Parts = Parts;
    type Kind = RequestStreamKind;
    type Io = Slice;
    type Metadata = ();

    fn frame_stream<'a, 'v>(view: Pin<&'a mut Self::ReceiverView<'v>>) -> Option<&'a mut Frames>
    where
        Self: 'v,
    {
        match view.get_pin_mut().get_mut() {
            Holder::Read(frames) => Some(frames),
            _ => None,
        }
    }

    fn unread_stream<'a, 'v>(
        view: Pin<&'a mut Self::ReceiverView<'v>>,
    ) -> Option<&'a mut Poisonable<Slice>>
    where
        Self: 'v,
    {
        match view.get_pin_mut().get_mut() {
            Holder::Unread(io) => Some(io),
            _ => None,
        }
    }
}

/// HEADERS with one octet, read an octet at a time.
fn holder() -> DirectAccess<Holder> {
    DirectAccess(Holder::Unread(Poisonable::new(PacedSlice::dribbling(
        &[0x01, 0x01, 0xff],
        1,
    ))))
}

fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = poll_once(&mut future) {
            return output;
        }
    }
}

#[test]
fn the_first_head_makes_the_frame_stream_with_the_stream_it_was_read_from() {
    let mut holder = holder();
    {
        // Dropped before the first octet, a read leaves the stream as it was.
        let mut read = pin!(read_first_frame_lent(&mut holder, Role::Server));
        assert!(poll_once(&mut read).is_pending());
    }
    let state = finish(read_first_frame_lent(&mut holder, Role::Server))
        .expect("the stream is lent")
        .expect("the head is read")
        .expect("a frame");
    let Holder::Unread(io) = core::mem::replace(&mut holder.0, Holder::Given) else {
        panic!("the stream");
    };
    holder.0 = Holder::Read(Frames::from_parts(FrameStreamParts { io, state }));
    let Holder::Read(frames) = &holder.0 else {
        panic!("the frames");
    };
    assert_eq!(frames.payload_remaining(), 1);
    // Past its first frame, there is no unread stream to lend.
    assert!(finish(read_first_frame_lent(&mut holder, Role::Server)).is_none());
}

#[test]
fn a_first_head_dropped_midway_leaves_the_stream_refusing_reads() {
    let mut holder = holder();
    {
        let mut read = pin!(read_first_frame_lent(&mut holder, Role::Server));
        assert!(poll_once(&mut read).is_pending());
        assert!(poll_once(&mut read).is_pending());
    }
    let error = finish(read_first_frame_lent(&mut holder, Role::Server))
        .expect("the stream is lent")
        .map(drop)
        .unwrap_err();
    assert!(
        matches!(error, ReadFirstFrameError::Refused { .. }),
        "{error:?}"
    );
}

#[test]
fn a_stream_that_ends_before_its_first_octet_has_no_frame() {
    let mut holder = DirectAccess(Holder::Unread(Poisonable::new(PacedSlice::new(&[]))));
    let read = finish(read_first_frame_lent(&mut holder, Role::Server));
    assert!(matches!(read, Some(Ok(None))));
}
