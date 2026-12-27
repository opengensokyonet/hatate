use super::{
    BorrowedFrames, NextFrameError, PacedSlice, PacedSliceError, Parts, Read, ReadFrameError,
    ReadFrameHeadError, ReceiverAccess, RequestStreamKind, Role, Skip, call, read_some, run,
};
use hatate_wire::frame::payload::PayloadError;
use nitori_codec::PoisonError;

/// A stream that gives its bytes one at a time and fails once, when it has
/// given `fail_after` of them; the read or skip after the failure goes on.
fn flaky(input: &[u8], fail_after: usize) -> PacedSlice<'_> {
    // The metadata gives one byte per read, and a skip stops at the failure.
    PacedSlice::new(input)
        .with_metadata(|_| ())
        .failing_at(fail_after)
}

/// What each of `count` calls of `next_frame` on a request stream came to,
/// with the payload of each frame it gave.
#[call(sync)]
async fn through_a_failure<F>(io: &mut impl ReceiverAccess<Family = F>, count: usize) -> Vec<String>
where
    F: Skip<Count = usize, Metadata = ()> + Read<Error = PacedSliceError, Metadata = ()>,
{
    let mut stream =
        match BorrowedFrames::<Parts, RequestStreamKind>::read(&mut *io, Role::Server).await {
            Ok(Some(stream)) => stream,
            _ => panic!("the first frame was not read"),
        };
    let mut outcomes = vec![format!(
        "first {:?}",
        read_some(stream.frame().payload(), 8).await.unwrap()
    )];
    for _ in 0..count {
        outcomes.push(match stream.next_frame().await {
            Ok(None) => "end".to_owned(),
            Ok(Some(_)) => {
                format!(
                    "frame {:?}",
                    read_some(stream.frame().payload(), 8).await.unwrap()
                )
            }
            Err(NextFrameError::Head { .. }) => "head".to_owned(),
            Err(NextFrameError::Skip { .. }) => "skip".to_owned(),
            Err(NextFrameError::Refused { .. }) => "refused".to_owned(),
            Err(NextFrameError::Rejected) => "interrupted".to_owned(),
        });
    }
    outcomes
}

// Two DATA frames of one byte each, "a" and "b", then a third, "c".
const THREE_FRAMES: [u8; 9] = [0x00, 0x01, b'a', 0x00, 0x01, b'b', 0x00, 0x01, b'c'];

#[test]
fn a_host_failure_before_the_first_byte_of_a_head_leaves_the_stream_at_the_boundary() {
    // The first frame's payload is skipped, and the failure is due at the
    // first byte of the next head: the next call reads that head.
    let mut host = flaky(&THREE_FRAMES, 3);
    let outcomes = host.sync_through_a_failure_unpin(3);
    assert_eq!(outcomes, ["first [97]", "head", "frame [98]", "frame [99]"]);
}

#[test]
fn a_host_failure_after_the_first_byte_of_a_head_makes_the_source_refuse_the_stream() {
    let mut host = flaky(&THREE_FRAMES, 4);
    let outcomes = host.sync_through_a_failure_unpin(3);
    // The head read stopped after its first byte: the stream refuses every
    // read after it, with a failure of its own.
    assert_eq!(outcomes, ["first [97]", "head", "refused", "refused"]);

    let mut host = flaky(&THREE_FRAMES, 4);
    let mut stream = run(BorrowedFrames::<Parts, RequestStreamKind>::read(
        &mut host,
        Role::Server,
    ))
    .0
    .unwrap()
    .unwrap();
    // The failure is the source's own, met at the Length.
    let error = run(stream.next_frame()).0.unwrap_err();
    assert!(
        matches!(
            &error,
            NextFrameError::Head {
                source: ReadFrameHeadError::Frame {
                    source: ReadFrameError::Length { source }
                }
            } if matches!(source.host_error(), Some(PacedSliceError::Failed))
        ),
        "{error:?}"
    );
    // After it the stream refuses the reads, with a variant of its own.
    for _ in 0..2 {
        let error = run(stream.next_frame()).0.unwrap_err();
        assert!(
            matches!(
                &error,
                NextFrameError::Refused {
                    source: PoisonError::Interrupted
                }
            ),
            "{error:?}"
        );
    }
}

#[test]
fn a_failed_payload_skip_keeps_reporting_a_skip_failure() {
    // The first payload has one byte left when the host fails its skip.
    let input = [0x00, 0x02, b'a', b'b', 0x00, 0x01, b'c'];
    let mut host = flaky(&input, 3);
    let mut stream = run(BorrowedFrames::<Parts, RequestStreamKind>::read(
        &mut host,
        Role::Server,
    ))
    .0
    .unwrap()
    .unwrap();

    assert!(matches!(
        run(stream.next_frame()).0,
        Err(NextFrameError::Skip {
            source: PayloadError::Host {
                source: PacedSliceError::Failed
            }
        })
    ));
    assert!(matches!(
        run(stream.next_frame()).0,
        Err(NextFrameError::Skip {
            source: PayloadError::Failed
        })
    ));
    assert!(matches!(
        run(stream.next_known_frame()).0,
        Err(NextFrameError::Skip {
            source: PayloadError::Failed
        })
    ));
    assert_eq!(stream.frame().into_payload().remaining().get(), 1);
    assert_eq!(stream.into_io().rest(), b"b\x00\x01c");
}
