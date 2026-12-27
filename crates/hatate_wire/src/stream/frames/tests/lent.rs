//! The first frame of a stream that a larger value lends.
use core::pin::Pin;

use nitori_call::{Direct, DirectAccess};

use super::*;
use crate::stream::{
    FrameStreamParts, LendFrameStream, next_known_frame_lent, read_first_frame_lent,
};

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
    assert_eq!(
        frames.frame_type().value(),
        crate::frame::Http3FrameType::Headers.value()
    );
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

#[test]
fn the_lent_first_and_next_heads_share_one_cursor() {
    // DATA with one byte, a reserved frame, an unknown frame, then HEADERS.
    let mut holder = DirectAccess(Holder::Unread(Poisonable::new(PacedSlice::dribbling(
        &[0, 1, 42, 0x21, 1, 43, 0x1e, 1, 44, 1, 1, 45],
        1,
    ))));
    let state = finish(read_first_frame_lent(&mut holder, Role::Client))
        .unwrap()
        .unwrap()
        .unwrap();
    let Holder::Unread(io) = core::mem::replace(&mut holder.0, Holder::Given) else {
        panic!("the stream was lent");
    };
    holder.0 = Holder::Read(Frames::from_parts(FrameStreamParts { io, state }));
    let Holder::Read(first) = &holder.0 else {
        panic!("the first frame")
    };
    assert_eq!(first.frame_type().value(), VarInt::ZERO);
    assert_eq!(first.payload_remaining(), 1);
    assert!(matches!(
        finish(next_known_frame_lent(&mut holder)),
        Some(Ok(true))
    ));
    let Holder::Read(next) = &mut holder.0 else {
        panic!("the next frame")
    };
    assert_eq!(next.frame_type().value(), VarInt::from_u32(1));
    assert_eq!(next.payload_remaining(), 1);
    assert_eq!(next.io_mut().rest(), [45]);
    assert!(matches!(
        finish(next_known_frame_lent(&mut holder)),
        Some(Ok(false))
    ));
}
