//! What the reader tells the QPACK encoder, and what it does on drop.
use super::*;
use crate::quic::ResetStream as _;
use alloc::{sync::Arc, task::Wake};
use core::{
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Waker},
};

struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn a_blocked_section_is_read_as_far_as_its_prefix_and_no_further() {
    let mut rig = Rig::new();
    let peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    assert_eq!(decoder.read_available(), [0x03]);
    // The head of a HEADERS frame of 6 octets and the first two, the prefix:
    // the rest is not sent.
    let (mut reader, raw) = rig.http_reader_on(Server, &[0x01, 0x06, 0x03, 0x00]);
    let mut next = Box::pin(read_frame(&mut reader));
    assert!(rig.waits(&mut next));
    assert_eq!(rig.blocked_streams(), 1, "blocked on the prefix alone");
    // The entries arrive: it is unblocked, and waits for the rest of the
    // payload.
    peer.encoder.write(&authority_and_path());
    assert!(rig.waits(&mut next));
    assert_eq!(rig.blocked_streams(), 0);
    raw.write(&DYNAMIC_GET[2..]);
    let seen = rig.run(next).unwrap();
    let (method, path) = expect_request(seen);
    assert_eq!(
        (method, path.as_slice()),
        (Method::GET, &b"/sample/path"[..])
    );
    // The entries are told once, by the acknowledgment of stream 0 at the end.
    rig.settle();
    let written = decoder.read_available();
    assert_eq!(written.last(), Some(&0x80), "{written:?}");
    assert!(written == [0x80] || written == [0x02, 0x80], "{written:?}");
    assert_eq!(rig.closed_with(), None);
}

/// The code of the peer's reset, if `read` failed with it.
fn reset_code(read: &Result<Seen, ReadError>) -> Option<ErrorCode> {
    match read {
        Err(ReadRequestStreamError::Stream {
            source:
                crate::error::StreamReadError {
                    source: MemoryReadError::Reset { code },
                },
        }) => Some(*code),
        _ => None,
    }
}

#[test]
fn a_reset_ends_the_wait_for_the_table_and_cancels_the_stream() {
    let mut rig = Rig::new();
    let _peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    assert_eq!(decoder.read_available(), [0x03]);
    // The rest of the section has arrived, so no read would wait.
    let (mut reader, mut raw) = rig.http_reader_on(Server, &headers_frame(&DYNAMIC_GET));
    let mut next = Box::pin(read_frame(&mut reader));
    // One poll is enough to be woken by the reset.
    let wakes = Arc::new(Counter(AtomicUsize::new(0)));
    let waker = Waker::from(wakes.clone());
    assert!(
        next.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert_eq!(rig.blocked_streams(), 1);
    raw.reset(ErrorCode::H3_REQUEST_CANCELLED);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    let read = rig.run(next);
    assert_eq!(
        reset_code(&read),
        Some(ErrorCode::H3_REQUEST_CANCELLED),
        "{read:?}"
    );
    rig.settle();
    assert_eq!(rig.blocked_streams(), 0);
    assert_eq!(decoder.read_available(), [0x40], "stream 0 is cancelled");
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_reset_goes_before_the_entries_that_arrive_with_it() {
    let mut rig = Rig::new();
    let peer = rig.open_peer();
    // Trailers of a prefix alone: nothing is left to read that would fail.
    let bytes = [get(), headers_frame(&[0x02, 0x00])].concat();
    let (mut reader, mut raw) = rig.http_reader_on(Server, &bytes);
    expect_request(rig.run(read_frame(&mut reader)).unwrap());
    let mut next = Box::pin(read_frame(&mut reader));
    assert!(rig.waits(&mut next));
    peer.encoder.write(&authority_and_path());
    raw.reset(ErrorCode::H3_REQUEST_CANCELLED);
    let read = rig.run(next);
    assert_eq!(
        reset_code(&read),
        Some(ErrorCode::H3_REQUEST_CANCELLED),
        "{read:?}"
    );
}

#[test]
fn a_reset_that_keeps_the_section_and_the_end_of_the_stream_leave_it_waiting() {
    use crate::quic::ResetStreamAt as _;

    for resets in [false, true] {
        let mut rig = Rig::new();
        let peer = rig.open_peer();
        let bytes = headers_frame(&DYNAMIC_GET);
        let (mut reader, mut raw) = rig.http_reader_on(Server, &bytes);
        let mut next = Box::pin(read_frame(&mut reader));
        assert!(rig.waits(&mut next));
        if resets {
            let size = VarInt::from_u32(u32::try_from(bytes.len()).unwrap());
            raw.reset_stream_at(ErrorCode::H3_REQUEST_CANCELLED, size)
                .unwrap();
        } else {
            raw.end();
        }
        assert!(rig.waits(&mut next), "{resets}");
        assert_eq!(rig.blocked_streams(), 1);
        peer.encoder.write(&authority_and_path());
        expect_request(rig.run(next).unwrap());
        let read = rig.run(read_frame(&mut reader));
        assert_eq!(
            reset_code(&read),
            resets.then_some(ErrorCode::H3_REQUEST_CANCELLED),
            "{read:?}"
        );
    }
}

#[test]
fn a_prefix_that_later_insertions_give_another_meaning_fails_the_connection() {
    let mut rig = Rig::new();
    let peer = rig.open_peer();
    let bytes = headers_frame(&DYNAMIC_GET);
    let (mut reader, raw) = rig.http_reader_on(Server, &bytes[..4]);
    let mut next = Box::pin(read_frame(&mut reader));
    assert!(rig.waits(&mut next));
    peer.encoder.write(&authority_and_path());
    assert!(rig.waits(&mut next), "the lines have not come");
    assert_eq!(rig.blocked_streams(), 0);
    // The table of 4096 octets has at most 128 entries, so the count is sent
    // modulo 256: 2 is also 258 once the table has received 130.
    for _ in 0..128 {
        peer.encoder.write(&insert_with_static_name(1, b"/"));
    }
    rig.settle();
    raw.write(&bytes[4..]);
    let read = rig.run(next);
    assert!(
        matches!(read, Err(ReadRequestStreamError::Decompression { .. })),
        "{read:?}"
    );
    rig.settle();
    assert_eq!(
        rig.closed_with(),
        Some(ErrorCode::new(VarInt::from_u32(0x0200)))
    );
}

#[test]
fn a_section_the_table_has_the_entries_of_is_acknowledged_and_one_that_needs_none_is_not() {
    let mut rig = Rig::new();
    let peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    peer.encoder.write(&authority_and_path());
    rig.settle();
    assert_eq!(decoder.read_available(), [0x03, 0x02]);
    let bytes = [headers_frame(&DYNAMIC_GET), get()].concat();
    let (mut reader, _raw) = rig.http_reader_on(Server, &bytes[..bytes.len() - get().len()]);
    rig.run(read_frame(&mut reader)).unwrap();
    rig.settle();
    assert_eq!(decoder.read_available(), [0x80], "the acknowledgment");
    let (mut second, _raw) = rig.http_reader_on(Server, &get());
    rig.run(read_frame(&mut second)).unwrap();
    rig.settle();
    assert_eq!(decoder.read_available(), Vec::<u8>::new(), "no instruction");
}

#[test]
fn a_reader_dropped_before_the_end_cancels_its_stream_and_one_that_ended_does_not() {
    let mut rig = Rig::new();
    let _peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    assert_eq!(decoder.read_available(), [0x03]);
    // Dropped in the middle of the message.
    let (mut reader, raw) = rig.http_reader_on(Server, &get());
    rig.run(read_frame(&mut reader)).unwrap();
    drop(reader);
    rig.settle();
    assert_eq!(decoder.read_available(), [0x40], "stream 0 is cancelled");
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_NO_ERROR));
    // Read to the end.
    let (mut reader, raw) = rig.http_reader_on(Server, &get());
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
    drop(reader);
    rig.settle();
    assert_eq!(decoder.read_available(), Vec::<u8>::new());
    assert_eq!(raw.stopped(), None, "there is nothing to stop");
}

#[test]
fn what_stops_the_peer_when_the_reader_is_dropped_is_the_code_of_its_role() {
    let mut rig = Rig::new();
    let (mut server, raw) = rig.http_reader_on(Server, &get());
    rig.run(read_frame(&mut server)).unwrap();
    drop(server);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_NO_ERROR));
    let (mut client, raw) = rig.http_reader_on(Client, &response("200", &[]));
    rig.run(read_frame(&mut client)).unwrap();
    drop(client);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn stopping_the_reader_stops_the_peer_with_the_code_given() {
    let mut rig = Rig::new();
    let _peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    decoder.read_available();
    let (mut reader, raw) = rig.http_reader_on(Server, &get());
    rig.run(read_frame(&mut reader)).unwrap();
    reader.stop_sending(ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
    rig.settle();
    assert_eq!(decoder.read_available(), [0x40]);
    assert!(matches!(
        rig.run(read_frame(&mut reader)),
        Err(ReadRequestStreamError::Failed)
    ));
}

#[test]
fn the_raw_stream_is_given_at_the_frame_the_reader_is_at() {
    let mut rig = Rig::new();
    let _peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    decoder.read_available();
    let bytes = [get(), data_frame(b"abcdef"), data_frame(b"xy")].concat();
    let (mut reader, raw) = rig.http_reader_on(Server, &bytes);
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    rig.run(async {
        let Some(RequestStreamFrame::Data(mut payload)) =
            reader.next_frame::<Headers>().await.unwrap()
        else {
            panic!("a DATA frame");
        };
        payload
            .read_chunk(NonZeroUsize::new(2).unwrap())
            .await
            .unwrap();
    });
    // The stream keeps the poison state the heads are read on, so the application
    // reads the next frame from it as it stands.
    let Some(ReleasedReceiveStream::Frames(mut frames)) = reader.into_stream() else {
        panic!("the stream at a frame");
    };
    // The peer is not stopped, and the encoder is told this endpoint reads
    // the stream no more.
    assert_eq!(raw.stopped(), None);
    rig.settle();
    assert_eq!(decoder.read_available(), [0x40]);
    // The rest of the payload is where the reader left it, and the stream
    // goes on from there.
    let mut next = Box::pin(frames.next_frame::<OnReceiver, _>());
    let frame = rig.run(async { next.as_mut().await }).unwrap().unwrap();
    assert_eq!(frame.length().get().get(), 2);
}
