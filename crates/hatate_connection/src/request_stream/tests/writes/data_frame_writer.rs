//! DATA frames written from a buffer that the application gives, through the
//! sink that a writer lends ([`DataFrameWriter`]).
use core::{
    pin::pin,
    task::{Context, Waker},
};

use nitori_io::{
    adapters::UnitWriteBuffer,
    calls::{WriteAllError, WriteAllHostExt as _},
    prelude::*,
};

use super::{
    scripted::{Scripted, trickling, until_ready},
    *,
};
use crate::{error::StreamWriteError, quic::StopSending as _};

/// The buffer of a writer on the in-memory layer, with storage of `N` bytes.
type Buffer<'w, R, const N: usize> = UnitWriteBuffer<DataFrameWriter<&'w mut Writer<R>>, [u8; N]>;

/// A buffer of `N` bytes in front of `writer`.
fn buffer<const N: usize, R: RequestStreamRole>(writer: &mut Writer<R>) -> Buffer<'_, R, N> {
    UnitWriteBuffer::new(writer.data_frame_writer(), [0; N]).unwrap()
}

#[test]
fn a_full_buffer_is_written_as_one_frame_and_a_flush_writes_what_it_holds() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    let head = get(&[]);
    rig.run(HeadersFrame(&head).encode_into(&mut open.writer))
        .unwrap();
    let mut wire = open.written();
    {
        let mut buffer = pin!(buffer::<4, _>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"abcdefghij"[..], ()))
            .unwrap();
        // Each full storage went out as a DATA frame of four bytes when the
        // write needed room; the last two bytes are held.
        let written = open.peer_receive.read_available();
        assert_eq!(
            written,
            [
                0x00, 4, b'a', b'b', b'c', b'd', 0x00, 4, b'e', b'f', b'g', b'h'
            ]
        );
        wire.extend(written);
        assert_eq!(buffer.buffer(), b"ij");
        rig.run(buffer.as_mut().flush()).unwrap();
        let written = open.peer_receive.read_available();
        assert_eq!(written, [0x00, 2, b'i', b'j']);
        wire.extend(written);
        // An empty buffer writes no frame.
        rig.run(buffer.as_mut().flush()).unwrap();
        assert_eq!(open.peer_receive.read_available(), Vec::<u8>::new());
    }
    assert_eq!(
        read_back(&mut rig, Server, &wire),
        [
            Seen::Headers(head),
            Seen::Data(b"abcd".to_vec()),
            Seen::Data(b"efgh".to_vec()),
            Seen::Data(b"ij".to_vec()),
        ]
    );
}

#[test]
fn a_frame_longer_than_63_bytes_has_a_two_byte_length() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    let body = [7u8; 300];
    {
        let mut buffer = pin!(buffer::<300, _>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&body[..], ())).unwrap();
        // The storage is full, and is written out when it is flushed.
        assert_eq!(open.peer_receive.read_available(), Vec::<u8>::new());
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    let bytes = open.written();
    assert_eq!(&bytes[..3], &[0x00, 0x41, 0x2c]);
    assert_eq!(&bytes[3..], &body[..]);
}

#[test]
fn buffered_frames_and_the_frames_written_around_them_keep_their_order() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Server);
    let head = response(200, &[]);
    let tail = trailers(&[("x-trailer", "done")]);
    rig.run(HeadersFrame(&head).encode_into(&mut open.writer))
        .unwrap();
    rig.run(Data(data(b"one")).encode_into(&mut open.writer))
        .unwrap();
    {
        let mut buffer = pin!(buffer::<8, _>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"two"[..], ())).unwrap();
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    rig.run(Data(data(b"three")).encode_into(&mut open.writer))
        .unwrap();
    {
        let mut buffer = pin!(buffer::<8, _>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"four"[..], ()))
            .unwrap();
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    rig.run(HeadersFrame(&tail).encode_into(&mut open.writer))
        .unwrap();
    let bytes = open.written();
    open.writer.finish().unwrap();
    assert_eq!(
        read_back(&mut rig, Client, &bytes),
        [
            Seen::Headers(head),
            Seen::Data(b"one".to_vec()),
            Seen::Data(b"two".to_vec()),
            Seen::Data(b"three".to_vec()),
            Seen::Data(b"four".to_vec()),
            Seen::Headers(tail),
        ]
    );
}

#[test]
fn a_tunnel_is_written_through_the_buffer() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    rig.run(HeadersFrame(&connect()).encode_into(&mut open.writer))
        .unwrap();
    {
        let mut buffer = pin!(buffer::<6, _>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"tunnel bytes"[..], ()))
            .unwrap();
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    let bytes = open.written();
    assert_eq!(
        read_back(&mut rig, Server, &bytes),
        [
            Seen::Headers(connect()),
            Seen::Data(b"tunnel".to_vec()),
            Seen::Data(b" bytes".to_vec()),
        ]
    );
}

#[test]
fn a_frame_out_of_place_is_refused_and_the_buffer_keeps_its_bytes() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Client);
    {
        // Before the head.
        let mut buffer = pin!(buffer::<4, _>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"ab"[..], ())).unwrap();
        let error = rig.run(buffer.as_mut().flush()).unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::DataBeforeHead),
            "{error:?}"
        );
        assert_eq!(buffer.buffer(), b"ab");
        // A failed flush seals the unit. The next write must retry it
        // unchanged, even though there is still room in the storage.
        let error = rig
            .run(buffer.as_mut().write_all(&b"cd"[..], ()))
            .unwrap_err();
        assert!(matches!(
            error,
            WriteAllError::Receiver {
                source: WriteRequestStreamError::DataBeforeHead,
                completed: 0,
            }
        ));
        assert_eq!(buffer.buffer(), b"ab");
    }
    {
        // A full storage that a write must write out first is refused too.
        let mut buffer = pin!(buffer::<4, _>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"abcd"[..], ()))
            .unwrap();
        let error = rig
            .run(buffer.as_mut().write_all(&b"e"[..], ()))
            .unwrap_err();
        assert!(
            matches!(
                error,
                WriteAllError::Receiver {
                    source: WriteRequestStreamError::DataBeforeHead,
                    completed: 0,
                }
            ),
            "{error:?}"
        );
        assert_eq!(buffer.buffer(), b"abcd");
    }
    assert_eq!(open.written(), Vec::<u8>::new());
    // The writer is as it was, and the bytes the buffer held are gone.
    rig.run(HeadersFrame(&get(&[])).encode_into(&mut open.writer))
        .unwrap();
    rig.run(HeadersFrame(&trailers(&[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    {
        // After the trailers.
        let mut buffer = pin!(buffer::<4, _>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"ab"[..], ())).unwrap();
        let error = rig.run(buffer.as_mut().flush()).unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::FrameAfterTrailers),
            "{error:?}"
        );
    }
    {
        // A flush with nothing held checks the writer only.
        let mut buffer = pin!(buffer::<4, _>(&mut open.writer));
        rig.run(buffer.as_mut().flush()).unwrap();
    }
    assert_eq!(open.written(), Vec::<u8>::new());
    open.writer.finish().unwrap();
}

#[test]
fn a_stream_the_peer_stopped_fails_the_frame_and_the_writes_after_it() {
    let mut rig = Rig::new();
    let mut open = rig.http_writer(Server);
    rig.run(HeadersFrame(&response(200, &[])).encode_into(&mut open.writer))
        .unwrap();
    open.written();
    open.peer_receive
        .stop_sending(ErrorCode::H3_REQUEST_REJECTED);
    let stopped = MemoryWriteError::Stopped {
        code: ErrorCode::H3_REQUEST_REJECTED,
    };
    {
        let mut buffer = pin!(buffer::<4, _>(&mut open.writer));
        rig.run(buffer.as_mut().write_all(&b"ab"[..], ())).unwrap();
        let error = rig.run(buffer.as_mut().flush()).unwrap_err();
        assert!(
            matches!(
                &error,
                WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                    if *source == stopped
            ),
            "{error:?}"
        );
        // The failure left no frame half written: the writer is not
        // abandoned, and the stream fails again.
        let error = rig.run(buffer.as_mut().flush()).unwrap_err();
        assert!(
            matches!(
                &error,
                WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                    if *source == stopped
            ),
            "{error:?}"
        );
    }
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut open.writer))
        .unwrap_err();
    assert!(
        matches!(
            &error,
            WriteRequestStreamError::Stream { source: StreamWriteError { source } }
                if *source == stopped
        ),
        "{error:?}"
    );
}

#[test]
fn a_frame_written_out_waits_with_the_sending_end_and_goes_on_from_where_it_was() {
    let Scripted {
        mut writer, peer, ..
    } = trickling(2);
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 5]).unwrap());
        let (written, pending) = until_ready(buffer.as_mut().write_all(&b"hello world"[..], ()));
        written.unwrap();
        // Two frames of five bytes, each written two bytes after a wait:
        // one write of the head and three of the payload.
        assert_eq!(pending, 8);
        let (flushed, pending) = until_ready(buffer.as_mut().flush());
        flushed.unwrap();
        assert_eq!(pending, 2);
    }
    assert_eq!(
        peer.read_available(),
        [
            0x00, 5, b'h', b'e', b'l', b'l', b'o', 0x00, 5, b' ', b'w', b'o', b'r', b'l', 0x00, 1,
            b'd'
        ]
    );
    writer.finish().unwrap();
    assert!(peer.finished());
}

#[test]
fn a_buffer_dropped_while_it_writes_a_frame_out_abandons_the_writer() {
    let Scripted {
        mut writer, peer, ..
    } = trickling(1);
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 4]).unwrap());
        let (written, _) = until_ready(buffer.as_mut().write_all(&b"abcd"[..], ()));
        written.unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut flush = pin!(buffer.as_mut().flush());
        // The sending end waits, then takes the first byte of the head of
        // the frame, and waits again.
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        assert!(flush.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(peer.read_available(), [0x00]);
    let (error, _) = until_ready(Data(data(b"x")).encode_into(&mut writer));
    assert!(
        matches!(error, Err(WriteRequestStreamError::Interrupted)),
        "{error:?}"
    );
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 4]).unwrap());
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(error, Err(WriteRequestStreamError::Interrupted)),
            "{error:?}"
        );
        let (written, _) = until_ready(buffer.as_mut().write_all(&b"ab"[..], ()));
        written.unwrap();
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(error, Err(WriteRequestStreamError::Interrupted)),
            "{error:?}"
        );
    }
    assert_eq!(peer.read_available(), Vec::<u8>::new());
    assert_eq!(peer.reset_code(), None);
    drop(writer);
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn a_frame_that_failed_after_part_of_it_was_written_is_not_written_again() {
    let Scripted {
        mut writer,
        peer,
        script,
        ..
    } = trickling(1);
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 4]).unwrap());
        let (written, _) = until_ready(buffer.as_mut().write_all(&b"abcd"[..], ()));
        written.unwrap();
        // The stream fails once it took the head of the frame and a byte
        // of the payload.
        Scripted::stop_after(&script, 3);
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(
                error,
                Err(WriteRequestStreamError::Stream {
                    source: StreamWriteError {
                        source: MemoryWriteError::Stopped { .. }
                    }
                })
            ),
            "{error:?}"
        );
        assert_eq!(peer.read_available(), [0x00, 4, b'a']);
        // The buffer kept its bytes and writes them out again as a new
        // frame, which the writer refuses: it would follow the part.
        assert_eq!(buffer.buffer(), b"abcd");
        Scripted::go_on(&script);
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(error, Err(WriteRequestStreamError::Interrupted)),
            "{error:?}"
        );
        let (error, _) = until_ready(buffer.as_mut().write_all(&b"e"[..], ()));
        assert!(
            matches!(
                error,
                Err(WriteAllError::Receiver {
                    source: WriteRequestStreamError::Interrupted,
                    ..
                })
            ),
            "{error:?}"
        );
    }
    assert_eq!(peer.read_available(), Vec::<u8>::new());
    let (error, _) = until_ready(Data(data(b"x")).encode_into(&mut writer));
    assert!(
        matches!(error, Err(WriteRequestStreamError::Interrupted)),
        "{error:?}"
    );
    drop(writer);
    assert_eq!(peer.reset_code(), Some(ErrorCode::H3_REQUEST_CANCELLED));
}

#[test]
fn a_frame_that_failed_before_any_of_it_was_written_leaves_the_writer_as_it_was() {
    let Scripted {
        mut writer,
        peer,
        script,
        ..
    } = trickling(4);
    {
        let mut buffer = pin!(UnitWriteBuffer::new(writer.data_frame_writer(), [0u8; 4]).unwrap());
        let (written, _) = until_ready(buffer.as_mut().write_all(&b"abcd"[..], ()));
        written.unwrap();
        Scripted::stop_after(&script, 0);
        let (error, _) = until_ready(buffer.as_mut().flush());
        assert!(
            matches!(error, Err(WriteRequestStreamError::Stream { .. })),
            "{error:?}"
        );
        assert_eq!(peer.read_available(), Vec::<u8>::new());
        // Nothing was put out: the buffer writes its bytes out again.
        Scripted::go_on(&script);
        let (flushed, _) = until_ready(buffer.as_mut().flush());
        flushed.unwrap();
    }
    assert_eq!(peer.read_available(), [0x00, 4, b'a', b'b', b'c', b'd']);
    writer.finish().unwrap();
    assert!(peer.finished());
}
