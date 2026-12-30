use super::*;

#[test]
fn http3_does_not_use_bidirectional_streams_the_server_opens() {
    // The wire, the value, and how many bytes are left after the value.
    let cases: [(&[u8], u64, usize); 6] = [
        (&[0x00], 0x00, 0),
        (&[0x01, 0x00], 0x01, 1),
        (&[0x04, 0x00], 0x04, 1),
        (&[0x33], 0x33, 0),
        (&[0x2a, 0x07], 0x2a, 1),
        (&[0x21, 0x00, 0x01, 0x00], 0x01, 1),
    ];
    for (wire, value, left) in cases {
        let (started, rest) = server(wire, false);
        assert_eq!(
            started.unwrap_err(),
            Failed::Rejected {
                value,
                code: ErrorCode::H3_STREAM_CREATION_ERROR,
                reason: Reason::ServerBidirectionalStream
            },
            "{wire:?}"
        );
        // Reserved frames and the value were read, nothing after.
        assert_eq!(rest, left, "{wire:?}");
    }
}

#[test]
fn an_extension_may_claim_a_stream_the_server_opens_or_reject_it() {
    // The probe claims 0x2a: the weak error of HTTP/3 gives way.
    let (started, rest) = server_probing(&[0x21, 0x00, 0x2a, 0x09]);
    assert_eq!(started.unwrap().unwrap(), Started::Probe { skipped: true });
    assert_eq!(rest, 1);
    // The probe's own error for 0x2b, on both sides.
    for read in [client_probing, server_probing] {
        let (started, _) = read(&[0x2b]);
        assert_eq!(
            started.unwrap_err(),
            Failed::Rejected {
                value: 0x2b,
                code: PROBE_ERROR,
                reason: Reason::Probe
            }
        );
    }
    // What the probe does not claim is still HTTP/3's to reject.
    let (started, _) = server_probing(&[0x2c]);
    assert_eq!(
        started.unwrap_err(),
        Failed::Rejected {
            value: 0x2c,
            code: ErrorCode::H3_STREAM_CREATION_ERROR,
            reason: Reason::ServerBidirectionalStream
        }
    );
    // On the client-initiated side an unclaimed frame is skipped; with a
    // valid Length and EOF it ends before any recognized type, and with no
    // Length it is a truncated head.
    let (started, _) = client_probing(&[0x2c, 0x00]);
    assert_eq!(started.unwrap(), None);
    let (started, _) = client_probing(&[0x2c]);
    assert_eq!(
        started.unwrap_err(),
        Failed::Head(Some(ErrorCode::H3_FRAME_ERROR))
    );
}

#[test]
fn a_list_without_http_skips_unclaimed_client_frames_and_keeps_unknown_server_streams() {
    // Client-initiated with List![Probe]: unclaimed frame is skipped and
    // sets `skipped = true` for the claimed probe value that follows.
    let mut input = PacedSlice::new(&[0x2c, 0x01, b'x', 0x2a, 0x99]);
    assert_eq!(
        input.sync_read_client_probe_only_unpin(false),
        Ok(Some(Started::Probe { skipped: true }))
    );
    assert_eq!(input.rest(), &[0x99]);

    // Client-initiated with only unclaimed frames ends with EndedBeforeType
    // (never UnknownStream), even with an empty part list.
    let mut input = PacedSlice::new(&[0x2c, 0x01, b'x']);
    assert_eq!(input.sync_read_client_probe_only_unpin(false), Ok(None));
    assert_eq!(input.rest(), &[]);

    let mut input = PacedSlice::new(&[0x2c, 0x00]);
    assert_eq!(input.sync_read_client_empty_unpin(false), Ok(None));
    assert_eq!(input.rest(), &[]);

    // Server-initiated without HTTP/3's fallback rejection returns
    // UnknownStream without reading a Length after the value.
    let mut input = PacedSlice::new(&[0x2c, 0xaa, 0xbb]);
    assert_eq!(
        input.sync_read_server_probe_only_unpin(false),
        Ok(Some(Started::Unknown { value: 0x2c }))
    );
    assert_eq!(input.rest(), &[0xaa, 0xbb]);

    let mut input = PacedSlice::new(&[0x2c, 0xaa, 0xbb]);
    assert_eq!(
        input.sync_read_server_probe_only_unpin(true),
        Ok(Some(Started::Unknown { value: 0x2c }))
    );
    assert_eq!(input.rest(), &[]);

    // Server-initiated skips reserved frames before yielding UnknownStream.
    let mut input = PacedSlice::new(&[0x21, 0x01, b'r', 0x2c, 0xaa]);
    assert_eq!(
        input.sync_read_server_empty_unpin(false),
        Ok(Some(Started::Unknown { value: 0x2c }))
    );
    assert_eq!(input.rest(), &[0xaa]);
}
