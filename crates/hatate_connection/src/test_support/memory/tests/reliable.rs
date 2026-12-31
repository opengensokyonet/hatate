use super::*;
use crate::quic::{ResetStreamAt, WtLayer};
use core::num::NonZeroUsize;
use nitori_call::Receiver;
use nitori_io::Skip;

const GONE: ErrorCode = ErrorCode::new(VarInt::from_u32(0x170d_7b68));
const APP_ZERO: ErrorCode = ErrorCode::new(match VarInt::new(0x52e4_a40f_a8db) {
    Ok(n) => n,
    Err(_) => panic!("application zero fits"),
});
const HEADER: &[u8] = &[0x40, 0x41, 0x40, 4];
const WIRE: &[u8] = &[0x40, 0x41, 0x40, 4, b'a', b'b', b'c', b'd'];
fn n(bytes: u32) -> VarInt {
    VarInt::from_u32(bytes)
}
fn chunk(stream: &mut MemoryReceiveStream, limit: usize) -> Result<Bytes, MemoryReadError> {
    match Pin::new(stream).poll_read_chunk(
        &mut Context::from_waker(Waker::noop()),
        NonZeroUsize::new(limit).unwrap(),
    ) {
        Poll::Ready(Ok(Some(segment))) => Ok(segment.chunk),
        Poll::Ready(Err(e)) => Err(e),
        _ => panic!("expected a chunk or reset"),
    }
}
fn skip(stream: &mut MemoryReceiveStream, max: usize) -> Result<usize, MemoryReadError> {
    let mut view = Pin::new(stream).view();
    match <MemoryReceiveStream as Skip>::poll_skip(
        Pin::new(&mut view),
        &mut Context::from_waker(Waker::noop()),
        max,
    ) {
        Poll::Ready(Ok(Some(count))) => Ok(count),
        Poll::Ready(Err(e)) => Err(e),
        _ => panic!("expected a skip or reset"),
    }
}
fn bytes(stream: &mut MemoryReceiveStream, limit: usize) -> Result<Vec<u8>, MemoryReadError> {
    let mut out = [0; 16];
    match Pin::new(stream).poll_read(
        &mut Context::from_waker(Waker::noop()),
        &mut &mut out[..limit],
    ) {
        Poll::Ready(Ok(Some(seg))) => Ok(out[..seg.count.get()].to_vec()),
        Poll::Ready(Err(e)) => Err(e),
        _ => panic!("expected bytes or reset"),
    }
}
fn state(send: &MemorySendStream) -> End {
    lock(&send.pipe).end
}

#[test]
fn shared_cursors_survive_shrinking_and_rejection() {
    let (client, server) = memory_layers();
    let mut local = client.open_bidirectional();
    let mut other = server.accept_bidirectional().unwrap();
    let mut app = shared(local.send);
    let mut session = app.clone();
    let mut read_app = shared(other.receive);
    let mut read_session = read_app.clone();
    write(&mut app, WIRE).unwrap();
    assert_eq!(bytes(&mut read_session, 1).unwrap(), HEADER[..1]);
    app.reset_stream_at(APP_ZERO, n(7)).unwrap();
    assert_eq!(&chunk(&mut read_app, 2).unwrap()[..], &HEADER[1..3]);
    assert_eq!(skip(&mut read_app, 1).unwrap(), 1);
    session.reset_stream_at(APP_ZERO, n(6)).unwrap();
    let expected = End::Reliable {
        code: APP_ZERO,
        final_size: n(8),
        size: n(6),
    };
    app.reset_stream_at(APP_ZERO, n(6)).unwrap();
    assert_eq!(state(&session), expected);
    assert_eq!(read_app.reliable_size(), Some(n(6)));
    assert_eq!(read_app.final_size(), Some(n(8)));
    for (code, size, error) in [
        (APP_ZERO, 7, MemoryResetError::Increased),
        (GONE, 4, MemoryResetError::CodeChanged),
    ] {
        assert_eq!(app.reset_stream_at(code, n(size)), Err(error));
        assert_eq!(state(&session), expected);
    }
    assert_eq!(
        write(&mut session, b"bad"),
        Err(MemoryWriteError::Reset { code: APP_ZERO })
    );
    assert_eq!(
        app.finish(),
        Err(MemoryWriteError::Reset { code: APP_ZERO })
    );
    assert_eq!(bytes(&mut read_app, 16).unwrap(), b"ab");
    assert_eq!(
        chunk(&mut read_session, 4),
        Err(MemoryReadError::Reset { code: APP_ZERO })
    );
    assert_eq!(
        skip(&mut read_app, 4),
        Err(MemoryReadError::Reset { code: APP_ZERO })
    );
    assert_eq!(
        bytes(&mut read_app, 2),
        Err(MemoryReadError::Reset { code: APP_ZERO })
    );
    write(&mut other.send, b"reply").unwrap();
    assert_eq!(bytes(&mut local.receive, 8).unwrap(), b"reply");
}

#[test]
fn fin_then_reset_retains_the_original_final_size() {
    let (client, server) = memory_layers();
    let mut tx = client.open_unidirectional();
    let mut rx = server.accept_unidirectional().unwrap();
    tx.write(WIRE);
    assert_eq!(
        tx.reset_stream_at(GONE, n(9)),
        Err(MemoryResetError::PastFinalSize)
    );
    assert_eq!(state(&tx), End::Open);
    tx.finish().unwrap();
    assert_eq!(
        tx.reset_stream_at(GONE, n(9)),
        Err(MemoryResetError::PastFinalSize)
    );
    assert_eq!(state(&tx), End::Finished);
    tx.reset_stream_at(GONE, n(4)).unwrap();
    assert_eq!(
        state(&tx),
        End::Reliable {
            code: GONE,
            final_size: n(8),
            size: n(4)
        }
    );
    assert_eq!(&chunk(&mut rx, 8).unwrap()[..], HEADER);
    assert_eq!(rx.reset_code(), Some(GONE));
    assert_ne!(APP_ZERO, GONE);
    assert_eq!(
        bytes(&mut rx, 1),
        Err(MemoryReadError::Reset { code: GONE })
    );
}

#[test]
fn reducing_below_delivered_bytes_cannot_rewind() {
    let (client, server) = memory_layers();
    let mut tx = client.open_unidirectional();
    let mut rx = server.accept_unidirectional().unwrap();
    tx.write(WIRE);
    tx.reset_stream_at(APP_ZERO, n(7)).unwrap();
    assert_eq!(bytes(&mut rx, 6).unwrap(), WIRE[..6]);
    tx.reset_stream_at(APP_ZERO, n(4)).unwrap();
    assert_eq!(
        skip(&mut rx, 100),
        Err(MemoryReadError::Reset { code: APP_ZERO })
    );
    assert!(rx.read_available().is_empty());
}

#[test]
fn ordinary_reset_is_terminal_for_both_senders() {
    let (client, server) = memory_layers();
    let mut tx = shared(client.open_unidirectional());
    let mut other = tx.clone();
    let mut rx = server.accept_unidirectional().unwrap();
    write(&mut tx, WIRE).unwrap();
    other.reset(GONE);
    tx.reset(APP_ZERO);
    assert_eq!(
        tx.reset_stream_at(GONE, n(0)),
        Err(MemoryResetError::OrdinaryReset)
    );
    assert_eq!(
        tx.reset_stream_at(APP_ZERO, n(4)),
        Err(MemoryResetError::OrdinaryReset)
    );
    assert_eq!(
        write(&mut tx, b"more"),
        Err(MemoryWriteError::Reset { code: GONE })
    );
    assert_eq!(rx.reset_code(), Some(GONE));
    assert_eq!(
        bytes(&mut rx, 1),
        Err(MemoryReadError::Reset { code: GONE })
    );
}

#[test]
fn local_fin_and_peer_stop_are_distinct() {
    fn requires_wt<Y: WtLayer<nitori_sync::SyncShare>>(_: &Y) {}
    let (client, server) = memory_layers();
    requires_wt(&client);
    let mut local = shared(client.open_unidirectional());
    let mut other = local.clone();
    let mut peer = server.accept_unidirectional().unwrap();
    write(&mut local, HEADER).unwrap();
    other.finish().unwrap();
    assert_eq!(write(&mut local, b"bad"), Err(MemoryWriteError::Finished));
    assert_eq!(local.final_size(), Some(n(4)));
    assert_eq!(peer.reliable_size(), None);
    peer.stop_sending(GONE);
    assert_eq!(
        write(&mut local, b"bad"),
        Err(MemoryWriteError::Stopped { code: GONE })
    );
    local.reset_stream_at(APP_ZERO, n(4)).unwrap();
    assert_eq!(other.reset_code(), Some(APP_ZERO));
    assert_eq!(other.stopped(), Some(GONE));
    assert_eq!(other.final_size(), Some(n(4)));
    assert_eq!(other.reliable_size(), Some(n(4)));
}
