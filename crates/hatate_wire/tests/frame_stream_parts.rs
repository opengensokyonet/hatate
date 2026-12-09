#![feature(impl_trait_in_assoc_type)]
//! A `FrameStream` taken apart and put together: a type that is rejected
//! leaves the stream abandoned, and its parts, the IO with its poison state
//! and the state of the frames, join into a stream that goes on where it
//! left off.
mod common;

use common::{known, read_some, run, ty};
use frunk_core::HList;
use hatate_wire::{
    Role,
    frame::{
        Http3FrameType,
        codec::{ReadFrameHeadError, UnexpectedFrameTypeError},
    },
    stream::{FrameStream, FrameStreamParts, NextFrameError, kind::RequestStreamKind},
    test_support::{BorrowedFrames, PacedSlice, PacedSliceError},
};
use nitori_call::{ReceiverAccess, call};
use nitori_io::{Read, Skip};

type Parts = HList![hatate_wire::Part];
hatate_wire::assert_claims_valid!(Parts);

#[test]
fn a_rejected_type_leaves_the_stream_abandoned() {
    // DATA, then PING (0x06) with its Length: rejected once its head is
    // read, and the stream is abandoned.
    let mut host = PacedSlice::new(&[0x00, 0x00, 0x06, 0x00, 0x00, 0x00]);
    let mut stream = run(BorrowedFrames::<Parts, RequestStreamKind>::read(
        &mut host,
        Role::Client,
    ))
    .0
    .unwrap()
    .unwrap();
    let error = run(stream.next_frame()).0.unwrap_err();
    assert!(
        matches!(
            error,
            NextFrameError::Head {
                source: ReadFrameHeadError::Unexpected {
                    source: UnexpectedFrameTypeError::Http2Type { .. }
                }
            }
        ),
        "{error:?}"
    );
    assert!(matches!(
        run(stream.next_frame()).0,
        Err(NextFrameError::Rejected)
    ));
    assert!(matches!(
        run(stream.next_known_frame()).0,
        Err(NextFrameError::Rejected)
    ));
}

/// Reads one byte of the first payload, splits the stream into its parts
/// and joins them again, and goes on with the stream.
#[call(sync)]
async fn rejoined<F>(io: &mut impl ReceiverAccess<Family = F>) -> Vec<String>
where
    F: Skip<Count = usize, Metadata = ()> + Read<Error = PacedSliceError, Metadata = ()>,
{
    let mut stream = BorrowedFrames::<Parts, RequestStreamKind>::read(&mut *io, Role::Client)
        .await
        .unwrap()
        .unwrap();
    let mut seen = vec![format!(
        "{:?}",
        read_some(stream.frame().payload(), 1).await.unwrap()
    )];
    let FrameStreamParts { io, state } = stream.into_parts();
    let mut stream = FrameStream::from_parts(FrameStreamParts { io, state });
    assert_eq!(stream.role(), Role::Client);
    // The payload goes on where it was left.
    seen.push(format!(
        "{:?}",
        read_some(stream.frame().payload(), 8).await.unwrap()
    ));
    let mut frame = stream.next_frame().await.unwrap().unwrap();
    seen.push(format!(
        "{:?} {:?}",
        ty(frame.frame_type()),
        read_some(frame.payload(), 8).await.unwrap()
    ));
    assert!(stream.next_frame().await.unwrap().is_none());
    seen
}

#[test]
fn parts_join_into_a_stream_that_goes_on_where_they_left_off() {
    let input = [&[0x01, 0x03][..], b"abc", &[0x00, 0x02], b"de"].concat();
    let expected = [
        "[97]".to_owned(),
        "[98, 99]".to_owned(),
        format!("{:?} [100, 101]", known(Http3FrameType::Data)),
    ];
    let mut access = PacedSlice::new(&input);
    assert_eq!(access.sync_rejoined_unpin(), expected);
    let mut dribbled = PacedSlice::dribbling(&input, 1);
    assert_eq!(run(dribbled.rejoined_unpin()).0, expected);
}
