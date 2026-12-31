//! Which frames the reader gives, and how the stream ends.
use super::*;
use nitori_io::{ExactLenExt as _, ReadExt as _, SkipExt as _};

#[test]
fn the_first_frame_is_handed_out_and_the_frames_follow() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"hello"), trailers(&[("x-t", "v")])].concat();
    let (mut reader, peer) = rig.http_reader_on(Server, &bytes);
    peer.end();
    let (method, path) = expect_request(rig.run(read_frame(&mut reader)).unwrap());
    assert_eq!((method, path.as_slice()), (Method::GET, &b"/"[..]));
    assert_eq!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Data(b"hello".to_vec())
    );
    let Seen::Headers(trailers) = rig.run(read_frame(&mut reader)).unwrap() else {
        panic!("trailers");
    };
    assert_eq!(trailers.pseudo, PseudoHeaders::Trailers);
    assert_eq!(
        trailers
            .fields
            .get_all(&FieldName::from_static("x-t").unwrap())
            .count(),
        1
    );
    // The stream ended at a frame boundary: no frame, for good.
    for _ in 0..3 {
        assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
    }
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn the_authority_of_a_request_is_the_one_its_authority_pseudo_header_field_had() {
    let host_only = headers_frame(&section(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", "example.com"),
    ]));
    for (bytes, authority, host) in [
        (host_only, false, true),
        (request_with(&[("host", "example.com")]), true, true),
        (get(), true, false),
    ] {
        let mut rig = Rig::new();
        let (mut reader, _peer) = rig.http_reader_on(Server, &bytes);
        let Seen::Headers(Headers {
            pseudo:
                PseudoHeaders::Request(RequestPseudoHeaders::Standard {
                    authority: seen, ..
                }),
            fields,
        }) = rig.run(read_frame(&mut reader)).unwrap()
        else {
            panic!("the head of a request");
        };
        // Only a request that had `:authority` has one: the Host field of the
        // others stays a field (RFC 9114 §4.3.1).
        assert_eq!(seen.is_some(), authority);
        assert_eq!(
            fields.contains(&FieldName::from_static("host").unwrap()),
            host
        );
    }
}

#[test]
fn reserved_and_unknown_frames_are_skipped_whether_first_or_between() {
    let mut rig = Rig::new();
    let bytes = [
        // A reserved type (0x21) first, so that the frame dispatch read is
        // not one the reader gives.
        frame(0x21, b"zz"),
        get(),
        frame(0x2a, b"unknown"),
        data_frame(b"ab"),
        // The type 0x40 is a variable-length integer of two octets.
        [vec![0x40, 0x40, 0x0d], b"reserved, too".to_vec()].concat(),
        data_frame(b"cd"),
    ]
    .concat();
    let (mut reader, peer) = rig.http_reader_on(Server, &bytes);
    peer.end();
    let (method, _) = expect_request(rig.run(read_frame(&mut reader)).unwrap());
    assert_eq!(method, Method::GET);
    assert_eq!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Data(b"ab".to_vec())
    );
    assert_eq!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Data(b"cd".to_vec())
    );
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
}

#[test]
fn what_is_left_of_a_payload_is_skipped_by_the_next_frame() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"abcdef"), data_frame(b"xyz")].concat();
    let (mut reader, peer) = rig.http_reader_on(Server, &bytes);
    peer.end();
    rig.run(read_frame(&mut reader)).unwrap();
    rig.run(async {
        let Some(RequestStreamFrame::Data(mut payload)) =
            reader.next_frame::<Headers>().await.unwrap()
        else {
            panic!("a DATA frame");
        };
        assert_eq!(payload.header().length().get().get(), 6);
        let segment = payload
            .read_chunk(NonZeroUsize::new(2).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(segment.chunk.chunk(), b"ab");
        assert_eq!(payload.remaining_len().await.unwrap(), 4);
    });
    assert_eq!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Data(b"xyz".to_vec())
    );
    assert_eq!(rig.run(read_frame(&mut reader)).unwrap(), Seen::End);
}

#[test]
fn a_stream_that_ends_inside_a_frame_fails_the_connection() {
    // Inside the payload of a DATA frame, inside the head of a frame, inside
    // the payload of a HEADERS frame; the application reads none of the
    // payloads, so the reader skips them.
    for tail in [
        [get(), vec![0x00, 0x05, b'h', b'e']].concat(),
        [get(), vec![0x00]].concat(),
        [get(), vec![0x01, 0x20, 0x00, 0x00]].concat(),
    ] {
        let mut rig = Rig::new();
        let (mut reader, peer) = rig.http_reader_on(Server, &tail);
        peer.end();
        rig.run(read_frame(&mut reader)).unwrap();
        let error = rig.run(async {
            loop {
                if let Err(error) = reader.next_frame::<Headers>().await {
                    break error;
                }
            }
        });
        assert!(
            matches!(error, ReadRequestStreamError::Truncated),
            "{error:?}"
        );
        rig.settle();
        assert_eq!(rig.closed_with(), Some(ErrorCode::H3_FRAME_ERROR));
        assert!(matches!(
            rig.end,
            Some(ConnectionEnd::Failed {
                error: ConnectionError::RequestStream { .. }
            })
        ));
    }
}

/// How an application takes the octets of a DATA payload.
#[derive(Clone, Copy, Debug)]
enum Taking {
    Chunks,
    Copies,
    Skips,
}

#[test]
fn a_payload_cut_short_fails_the_connection_while_the_application_holds_it() {
    for taking in [Taking::Chunks, Taking::Copies, Taking::Skips] {
        let mut rig = Rig::new();
        let (mut reader, peer) =
            rig.http_reader_on(Server, &[get(), vec![0x00, 0x05, b'h', b'e']].concat());
        peer.end();
        rig.run(read_frame(&mut reader)).unwrap();
        let Some(RequestStreamFrame::Data(mut payload)) =
            rig.run(reader.next_frame::<Headers>()).unwrap()
        else {
            panic!("a DATA frame");
        };
        let most = NonZeroUsize::new(64).unwrap();
        // The operation that meets the end of the stream says so.
        let failure = rig.run(async {
            loop {
                let taken = match taking {
                    Taking::Chunks => payload.read_chunk(most).await.map(|s| s.is_some()),
                    Taking::Copies => {
                        let mut room = Vec::with_capacity(64);
                        payload.read(&mut room).await.map(|s| s.is_some())
                    }
                    Taking::Skips => payload.skip(64usize).await.map(|s| s.is_some()),
                };
                match taken {
                    Ok(more) => assert!(more, "the payload ended without a failure"),
                    Err(failure) => break failure,
                }
            }
        });
        assert_eq!(failure.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
        // The connection does not wait for the next read, or for the
        // payload or the reader to be given up.
        rig.settle();
        assert_eq!(
            rig.closed_with(),
            Some(ErrorCode::H3_FRAME_ERROR),
            "{taking:?}"
        );
        assert!(matches!(
            rig.end,
            Some(ConnectionEnd::Failed {
                error: ConnectionError::RequestStream { .. }
            })
        ));
        assert!(matches!(
            rig.run(payload.read_chunk(most)),
            Err(ReadRequestStreamError::Failed)
        ));
        assert!(matches!(
            rig.run(reader.next_frame::<Headers>()),
            Err(ReadRequestStreamError::Failed)
        ));
        assert!(matches!(
            reader.into_stream(),
            Err(crate::IntoStreamError::Failed)
        ));
        // The peer sent all it had: it is not asked to stop.
        assert_eq!(peer.stopped(), None);
    }
}

#[test]
fn a_stream_the_peer_reset_is_a_failure_of_the_stream_and_no_more_is_read() {
    let mut rig = Rig::new();
    let (mut reader, peer) = rig.http_reader_on(Server, &[get(), vec![0x00, 0x05]].concat());
    rig.run(read_frame(&mut reader)).unwrap();
    peer.fail_transport(ErrorCode::H3_INTERNAL_ERROR);
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(error, ReadRequestStreamError::Stream { .. }),
        "{error:?}"
    );
    assert_eq!(error.error_code(), None);
    // Nothing more: and the connection goes on.
    assert!(matches!(
        rig.run(read_frame(&mut reader)),
        Err(ReadRequestStreamError::Failed)
    ));
    rig.settle();
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_stream_the_peer_reset_gives_the_code_of_the_peer_through_the_source() {
    use crate::{error::StreamReadError, quic::ResetStream as _};

    let mut rig = Rig::new();
    let (mut reader, mut peer) = rig.http_reader_on(Client, &response("200", &[]));
    rig.run(read_frame(&mut reader)).unwrap();
    // A server that turns the request away resets the stream with the code
    // that says it may be tried again (RFC 9114 §4.1.1).
    peer.reset(ErrorCode::H3_REQUEST_REJECTED);
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(
            error,
            ReadRequestStreamError::Stream {
                source: StreamReadError {
                    source: MemoryReadError::Reset { code }
                }
            } if code == ErrorCode::H3_REQUEST_REJECTED
        ),
        "{error:?}"
    );
    assert_eq!(error.error_code(), None);
    rig.settle();
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_stream_the_peer_reset_inside_a_payload_gives_the_code_of_the_peer_through_the_source() {
    use crate::{error::StreamReadError, quic::ResetStream as _};

    let mut rig = Rig::new();
    let (mut reader, mut peer) =
        rig.http_reader_on(Server, &[get(), vec![0x00, 0x05, b'h', b'e']].concat());
    rig.run(read_frame(&mut reader)).unwrap();
    rig.run(async {
        let Some(RequestStreamFrame::Data(mut payload)) =
            reader.next_frame::<Headers>().await.unwrap()
        else {
            panic!("a DATA frame");
        };
        peer.reset(ErrorCode::H3_REQUEST_CANCELLED);
        let failure = loop {
            match payload.read_chunk(NonZeroUsize::new(64).unwrap()).await {
                Ok(Some(_)) => {}
                Ok(None) => panic!("the payload ended without a failure"),
                Err(failure) => break failure,
            }
        };
        // The same failure of the stream as the one the frames give, whole,
        // and not the code of a failure of the connection.
        assert!(
            matches!(
                failure,
                ReadError::Stream {
                    source: StreamReadError {
                        source: MemoryReadError::Reset { code }
                    }
                } if code == ErrorCode::H3_REQUEST_CANCELLED
            ),
            "{failure:?}"
        );
        assert_eq!(failure.error_code(), None);
    });
    rig.settle();
    assert_eq!(rig.closed_with(), None);
}
