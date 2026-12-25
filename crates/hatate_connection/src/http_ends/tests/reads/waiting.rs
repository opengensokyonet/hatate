//! Waiting for the table, and a read that is dropped.
use super::*;

#[test]
fn a_read_dropped_while_it_waits_for_a_frame_loses_nothing() {
    let mut rig = Rig::new();
    let (mut reader, raw) = rig.http_reader_on(Server, &get());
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
        let (reader, raw) = rig.http_reader_on(Server, &[0x01, 0x06, 0x03, 0x00]);
        readers.push((reader, raw));
    }
    let mut waiting = Vec::new();
    for (reader, _) in &mut readers {
        waiting.push(Some(Box::pin(next(reader))));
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
