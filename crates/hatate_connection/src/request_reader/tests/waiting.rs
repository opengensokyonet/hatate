//! Waiting for the table, and a read that is dropped.
use super::*;

#[test]
fn a_read_dropped_inside_a_field_section_abandons_the_reader() {
    let mut rig = Rig::new();
    let _peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    decoder.read_available();
    let (mut reader, raw) = rig.reader_on(Role::Server, &[0x01, 0x06, 0x03, 0x00]);
    {
        let mut next = Box::pin(read_frame(&mut reader));
        assert!(rig.waits(&mut next), "blocked");
    }
    assert_eq!(rig.blocked_streams(), 1);
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Interrupted),
        "{error:?}"
    );
    // The stream is given up: the encoder is told, and the peer stopped with
    // the code of the role.
    rig.settle();
    assert_eq!(rig.blocked_streams(), 0);
    assert_eq!(decoder.read_available(), [0x40]);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_NO_ERROR));
    assert!(matches!(
        rig.run(read_frame(&mut reader)),
        Err(ReadRequestStreamError::Failed)
    ));
}

#[test]
fn a_read_dropped_while_it_waits_for_a_frame_loses_nothing() {
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.reader_on(Role::Server, &get());
    rig.run(read_frame(&mut reader)).unwrap();
    {
        let mut next = Box::pin(read_frame(&mut reader));
        assert!(rig.waits(&mut next));
    }
    raw.write(&data_frame(b"late"));
    raw.end();
    assert_eq!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Data(b"late".to_vec())
    );
}

#[test]
fn more_streams_blocked_than_the_setting_allows_fail_the_connection() {
    let mut rig = Rig::new();
    let _peer = rig.open_peer();
    let maximum = usize::try_from(crate::MAXIMUM_BLOCKED_STREAMS.get()).unwrap();
    let mut readers = Vec::new();
    for _ in 0..=maximum {
        let (reader, raw) = rig.reader_on(Role::Server, &[0x01, 0x06, 0x03, 0x00]);
        readers.push((reader, raw));
    }
    let mut waiting = Vec::new();
    for (reader, _) in &mut readers {
        waiting.push(Some(Box::pin(read_frame(reader))));
    }
    let mut failed = Vec::new();
    for _ in 0..5 {
        rig.settle();
        for slot in &mut waiting {
            if let Some(future) = slot
                && let Poll::Ready(result) = poll(future)
            {
                failed.push(result.unwrap_err());
                *slot = None;
            }
        }
    }
    // The stream over the limit fails the connection; the others are read
    // no more, as the connection has ended.
    assert!(
        failed
            .iter()
            .any(|error| matches!(error, ReadRequestStreamError::TooManyBlockedStreams)),
        "{failed:?}"
    );
    rig.settle();
    assert_eq!(
        rig.closed_with(),
        Some(ErrorCode::new(VarInt::from_u32(0x0200)))
    );
    assert!(matches!(
        rig.end,
        Some(ConnectionEnd::Failed {
            error: ConnectionError::TooManyBlockedStreams { .. }
        })
    ));
}

#[test]
fn trailers_wait_for_the_table_too() {
    let mut rig = Rig::new();
    let peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    decoder.read_available();
    // `x-t: v` of the entry 0, inserted later.
    let trailer = headers_frame(&[0x02, 0x00, 0x80]);
    let (mut reader, raw) = rig.reader_on(Role::Server, &[get(), trailer].concat());
    raw.end();
    rig.run(read_frame(&mut reader)).unwrap();
    let mut next = Box::pin(read_frame(&mut reader));
    assert!(rig.waits(&mut next));
    assert_eq!(rig.blocked_streams(), 1);
    // The capacity 220, and an Insert With Literal Name `x-t: v`.
    peer.encoder.write(
        &[
            CAPACITY_220.to_vec(),
            vec![0x43, b'x', b'-', b't', 0x01, b'v'],
        ]
        .concat(),
    );
    let Seen::Headers(trailers) = rig.run(next).unwrap() else {
        panic!("trailers");
    };
    assert_eq!(trailers.pseudo, PseudoHeaders::Trailers);
    assert_eq!(trailers.fields.len(), 1);
}

#[test]
fn the_reader_of_a_stream_and_its_family_are_what_the_application_reads_with() {
    // The payload of a DATA frame is a receiver of `nitori_io`: its source is
    // limited to the frame.
    fn assert_receiver<R: nitori_call::Receiver + Unpin>() {}
    assert_receiver::<DataPayload<'static, Shared>>();
    let _ = Bytes::new();
    let _: Option<Parts> = None;
}
