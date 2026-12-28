//! Dropping a data-stream view must not replay any part of a frame.
use super::{
    Full, History, PseudoHeaders, REQUEST, Source, StreamIdentity, built, with_dynamic_request,
};
use nitori_io::{PollReadExt as _, calls::ReadToEndHostExt as _};
use std::{
    ops::Range,
    pin::pin,
    task::{Context, Poll, Waker},
};

const FRAMES: &[u8] = &[
    0x40, 0, 0xc0, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c', // DATA
    0x80, 0, 0, 0x2a, 0x40, 2, b'x', b'y', // unknown
    0x40, 0, 0x80, 0, 0, 0, // empty DATA
    0x40, 0x21, 0x40, 1, b'!', // reserved
    0xc0, 0, 0, 0, 0, 0, 0, 0, 0x40, 2, b'd', b'e', // DATA
];
const TRAILER_TYPE: [u8; 8] = [0xc0, 0, 0, 0, 0, 0, 0, 1];
const TRAILER_LENGTH: [u8; 8] = [0xc0, 0, 0, 0, 0, 0, 0, 6];
const TRAILER_HEADER_END: usize = FRAMES.len() + TRAILER_TYPE.len() + TRAILER_LENGTH.len();
const SECTION: &[u8] = &[5, 0, 0x80, 0x40, 1, b'z']; // x: b, then x: z

#[test]
fn resume_at_every_byte_before_the_trailer_header_is_complete() {
    for cut in 0..TRAILER_HEADER_END {
        resume(cut..cut + 1);
    }
    // Drop and recreate the view after every individual byte on one stream.
    resume(0..TRAILER_HEADER_END);
}

fn resume(cuts: Range<usize>) {
    with_dynamic_request::<History>(2, false, async move |mut reader, peer| {
        built(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Full<Source>>()
                .await
                .unwrap(),
        );
        let mut data = pin!(
            reader
                .part_mut::<hatate_connection::Http>()
                .data_stream()
                .unwrap()
        );
        let wire = [FRAMES, &TRAILER_TYPE, &TRAILER_LENGTH, SECTION].concat();
        let mut sent = 0;
        let mut body = Vec::new();
        let mut marks = Vec::new();
        for cut in cuts {
            peer.send.write(&wire[sent..cut]);
            sent = cut;
            let mut view = data.as_mut();
            let mut cx = Context::from_waker(Waker::noop());
            loop {
                let before = body.len();
                match view.as_mut().poll_read(&mut cx, &mut body) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(Some(part))) => {
                        assert_eq!(part.count.get(), body.len() - before);
                        assert_eq!(part.metadata.0, &body[before..]);
                        marks.extend(part.metadata.0);
                    }
                    _ => panic!("content ended before the trailer header at cut {cut}"),
                }
            }
            // Only the payloads at 10..13 and 42..44 belong to the body.
            let n = cut.saturating_sub(10).min(3) + cut.saturating_sub(42).min(2);
            assert_eq!(body, &b"abcde"[..n], "cut {cut}");
            assert_eq!(marks, body, "cut {cut}");
        }

        peer.send.write(&wire[sent..]);
        peer.send.end();
        {
            let mut view = data.as_mut();
            let mut rest = Vec::new();
            let read = view.as_mut().read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, &b"abcde"[body.len()..], "cut {sent}");
            assert_eq!(read.count, rest.len());
            assert_eq!(read.metadata.0, rest, "cut {sent}");
        }

        let trailers = built(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Full<Source>>()
                .await
                .unwrap(),
        );
        let start = trailers.start;
        assert!(matches!(start.pseudo, PseudoHeaders::Trailers));
        assert_eq!(start.header.type_metadata().0, TRAILER_TYPE);
        assert_eq!(start.header.length_metadata().0, TRAILER_LENGTH);
        assert_eq!(start.prefix.metadata.0, [5, 0]);
        let [indexed, named] = trailers.lines.as_slice() else {
            panic!("expected two trailer fields")
        };
        // The prefix takes two bytes. The first read of the lines straddles
        // their boundary, so both origins must see the same complete read.
        let offset = (REQUEST.len() + TRAILER_HEADER_END + 2) as u64;
        let shared = (offset..offset + 2, vec![0x80, 0x40]);
        let last = (offset + 2..offset + 4, vec![1, b'z']);
        assert_eq!(indexed.origin.stream, peer.send.stream_id());
        assert_eq!(indexed.origin.range, offset..offset + 1);
        assert_eq!(
            indexed.origin.reads.as_slice(),
            std::slice::from_ref(&shared)
        );
        assert_eq!(indexed.origin.value, b"b");
        assert_eq!(named.origin.stream, peer.send.stream_id());
        assert_eq!(named.origin.range, offset + 1..offset + 4);
        assert_eq!(named.origin.reads, [shared, last]);
        assert_eq!(named.origin.value, b"z");
    });
}
