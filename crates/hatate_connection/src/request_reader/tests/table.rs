//! What the reader tells the QPACK encoder, and what it does on drop.
use super::*;

#[test]
fn a_blocked_section_is_read_as_far_as_its_prefix_and_no_further() {
    let mut rig = Rig::new();
    let peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    assert_eq!(decoder.read_available(), [0x03]);
    // The head of a HEADERS frame of 6 octets and the first two, the prefix:
    // the rest is not sent.
    let (mut reader, raw) = rig.reader_on(Role::Server, &[0x01, 0x06, 0x03, 0x00]);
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

#[test]
fn a_section_the_table_has_the_entries_of_is_acknowledged_and_one_that_needs_none_is_not() {
    let mut rig = Rig::new();
    let peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    peer.encoder.write(&authority_and_path());
    rig.settle();
    assert_eq!(decoder.read_available(), [0x03, 0x02]);
    let bytes = [headers_frame(&DYNAMIC_GET), get()].concat();
    let (mut reader, _raw) = rig.reader_on(Role::Server, &bytes[..bytes.len() - get().len()]);
    rig.run(read_frame(&mut reader)).unwrap();
    rig.settle();
    assert_eq!(decoder.read_available(), [0x80], "the acknowledgment");
    let (mut second, _raw) = rig.reader_on(Role::Server, &get());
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
    let (mut reader, raw) = rig.reader_on(Role::Server, &get());
    rig.run(read_frame(&mut reader)).unwrap();
    drop(reader);
    rig.settle();
    assert_eq!(decoder.read_available(), [0x40], "stream 0 is cancelled");
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_NO_ERROR));
    // Read to the end.
    let (mut reader, raw) = rig.reader_on(Role::Server, &get());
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
    let (mut server, raw) = rig.reader_on(Role::Server, &get());
    rig.run(read_frame(&mut server)).unwrap();
    drop(server);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_NO_ERROR));
    let (mut client, raw) = rig.reader_on(Role::Client, &response("200", &[]));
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
    let (mut reader, raw) = rig.reader_on(Role::Server, &get());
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
    let (mut reader, raw) = rig.reader_on(Role::Server, &bytes);
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    rig.run(async {
        let Some(RequestStreamFrame::Data(Data(mut payload))) = reader.next_frame().await.unwrap()
        else {
            panic!("a DATA frame");
        };
        payload
            .read_chunk_unpin(NonZeroUsize::new(2).unwrap())
            .await
            .unwrap();
    });
    let frames = reader.into_frame_stream().expect("the stream");
    // The raw stream does not keep the record the heads are read on: it is
    // joined with the state of the frames again, in a stream that does.
    let FrameStreamParts { io, state } = frames.into_parts();
    let mut frames = FrameStream::from_parts(FrameStreamParts {
        io: CodelessReceiveStream::new(io),
        state,
    });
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
