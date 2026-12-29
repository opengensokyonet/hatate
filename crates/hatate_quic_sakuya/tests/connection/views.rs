//! Short writes through one view of a stream, which it has room for, go to the
//! stream together when the view is dropped.
use std::{
    future::poll_fn,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use bytes::BufMut as _;
use hatate_connection::quic::{
    FinishSending as _, PeerStopCode, SendError, StopSending as _, WtLayer,
};
use hatate_quic_sakuya::{ReceiveAdapter, ReceiveView};
use hatate_wire::error_code::ErrorCode;
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::{Filled, LentOutcome, Read, Skip, Write, WriteLent};
use nitori_sync::{IntoShared, SyncShare};

use crate::{
    Options,
    endpoints::{locked, owned},
    ends::open,
    options, quic_layer, read_to_end, run,
};

const CODE: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;
const ROOM: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

/// Writes `first` and then `second` through one view of `stream`, which has
/// room for them, and does `between` after the first.
fn write_around<W>(stream: &mut W, first: &[u8], between: impl FnOnce(), second: &[u8])
where
    W: Receiver<Family: Write<()>> + Unpin,
{
    let mut view = pin!(Pin::new(stream).view());
    let mut write = |mut input: &[u8]| {
        let cx = &mut Context::from_waker(Waker::noop());
        let written = W::Family::poll_write(view.as_mut(), cx, &mut input, &());
        assert!(matches!(written, Poll::Ready(Ok(Some(_)))));
        assert!(input.is_empty(), "the stream has room");
    };
    write(first);
    between();
    write(second);
}

/// Fills storage the stream lends with `pieces` through one view of `stream`,
/// and gives up those that are not to be kept.
fn lend<W>(stream: &mut W, pieces: &[(&[u8], bool)])
where
    W: Receiver<Family: WriteLent<()>> + Unpin,
{
    let mut view = pin!(Pin::new(stream).view());
    for &(piece, keep) in pieces {
        let cx = &mut Context::from_waker(Waker::noop());
        let lent = W::Family::poll_write_lent(view.as_mut(), cx, ROOM, |buffer| {
            buffer.buffer().put_slice(piece);
            let filled = Filled {
                value: piece,
                options: (),
            };
            if keep { Ok(filled) } else { Err(piece) }
        });
        let Poll::Ready(Ok(Some(outcome))) = lent else {
            panic!("the stream has room");
        };
        match outcome {
            LentOutcome::Kept(segment) => {
                assert!(keep);
                assert_eq!((segment.count.get(), segment.value), (piece.len(), piece));
            }
            LentOutcome::GaveUp(given_up) => assert_eq!((given_up, keep), (piece, false)),
            LentOutcome::NotKept(_) => panic!("the filled storage is kept"),
        }
    }
}

/// Fills storage the stream lends until it lends no more, and gives the
/// failure.
async fn lend_until_failure<W>(stream: &mut W) -> <W::Family as Write<()>>::Error
where
    W: Receiver<Family: WriteLent<()>> + Unpin,
{
    loop {
        let lent = poll_fn(|cx| {
            let view = pin!(Pin::new(&mut *stream).view());
            W::Family::poll_write_lent(view, cx, ROOM, |buffer| {
                assert!(buffer.granted() <= ROOM);
                let count = buffer.granted().get();
                buffer.buffer().put_bytes(0, count);
                Ok::<_, !>(Filled {
                    value: (),
                    options: (),
                })
            })
        })
        .await;
        match lent {
            Ok(Some(LentOutcome::Kept(_))) => tokio::task::yield_now().await,
            Ok(_) => panic!("the filled storage is kept"),
            Err(error) => return error,
        }
    }
}

// Require the actual inner view and native Skip, independently of ReadChunk.
fn skip_prefix<E, W: Unpin>(reader: &mut ReceiveAdapter<E, W>)
where
    E: Receiver<Family = E>
        + ReceiverFamily
        + Skip<Count = usize, Error: std::error::Error + 'static>
        + Unpin,
{
    let view: ReceiveView<'_, E::ReceiverView<'_>> = Pin::new(reader).view();
    let mut view = pin!(view);
    let cx = &mut Context::from_waker(Waker::noop());
    let skipped = ReceiveAdapter::<E>::poll_skip(view.as_mut(), cx, 2usize);
    assert!(matches!(skipped, Poll::Ready(Ok(Some(2)))));
    let mut byte = [0];
    let read = ReceiveAdapter::<E>::poll_read(view.as_mut(), cx, &mut &mut byte[..]);
    assert!(matches!(read, Poll::Ready(Ok(Some(_)))));
    assert_eq!(byte, [b'c']);
}

#[test]
fn reads_and_skips_use_the_reader_view() {
    run(true, async {
        let pair = owned::in_memory().await;
        let client = quic_layer(&pair.client.layer);
        let server = quic_layer(&pair.server.layer);
        let (mut sending, mut receiving) = open(&client, &server, None, b"abcd").await;
        sending.finish().unwrap();
        skip_prefix(&mut receiving);
        let (rest, end) = read_to_end(receiving).await;
        end.unwrap();
        assert_eq!(rest, b"d");
    });
}

async fn check<C, S>(client: C, server: S)
where
    C: WtLayer<SyncShare, SendStream: Receiver<Family: WriteLent<()> + WriteLent<Options>>>,
    S: WtLayer<SyncShare>,
    C::SendStream: PeerStopCode<SendError<C>>,
{
    // what another handle writes meanwhile comes before all that the view took
    let (sending, receiving) = open(&client, &server, None, b"start, ").await;
    let mut sending = sending.into_shared();
    let mut other = sending.clone();
    let between = || write_around(&mut other, b"other 1, ", || (), b"other 2, ");
    write_around(&mut sending, b"first, ", between, b"second");
    sending.finish().unwrap();
    let (bytes, end) = read_to_end(receiving).await;
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        "start, other 1, other 2, first, second"
    );
    assert!(end.is_ok());

    // an end that another handle sets meanwhile comes after what the view takes
    let (sending, receiving) = open(&client, &server, None, b"start, ").await;
    let mut sending = sending.into_shared();
    let mut other = sending.clone();
    write_around(
        &mut sending,
        b"first, ",
        || other.finish().unwrap(),
        b"second",
    );
    let (bytes, end) = read_to_end(receiving).await;
    assert_eq!(bytes, b"start, first, second");
    assert!(end.is_ok());

    // the stream lends its storage, and has only what was kept in it
    let (mut sending, receiving) = open(&client, &server, None, b"start, ").await;
    lend(
        &mut sending,
        &[(b"first, ", true), (b"lost, ", false), (b"second", true)],
    );
    sending.finish().unwrap();
    let (bytes, end) = read_to_end(receiving).await;
    assert_eq!(bytes, b"start, first, second");
    assert!(end.is_ok());

    // Explicit writes and loans share one view, even across option changes.
    let (mut sending, receiving) = open(&client, &server, None, b"start").await;
    {
        let mut view = pin!(Pin::new(&mut sending).view());
        let cx = &mut Context::from_waker(Waker::noop());
        let mut first = &b"first"[..];
        let written = <<C::SendStream as Receiver>::Family as Write<Options>>::poll_write(
            view.as_mut(),
            cx,
            &mut first,
            &options(1),
        );
        assert!(matches!(written, Poll::Ready(Ok(Some(_)))));
        assert!(first.is_empty());
        let lent = <<C::SendStream as Receiver>::Family as WriteLent<Options>>::poll_write_lent(
            view.as_mut(),
            cx,
            ROOM,
            |buffer| {
                buffer.buffer().put_slice(b"second");
                Ok::<_, !>(Filled {
                    value: (),
                    options: options(5),
                })
            },
        );
        assert!(matches!(lent, Poll::Ready(Ok(Some(LentOutcome::Kept(_))))));
    }
    sending.finish().unwrap();
    let (bytes, end) = read_to_end(receiving).await;
    assert_eq!(bytes, b"startfirstsecond");
    assert!(end.is_ok());

    // and tells why it lends none
    let (mut sending, mut receiving) = open(&client, &server, None, b"stopped").await;
    receiving.stop_sending(CODE);
    let error = lend_until_failure(&mut sending).await;
    assert_eq!(C::SendStream::stop_code(&error), Some(CODE));
}

#[test]
fn the_writes_of_one_view() {
    run(true, async {
        let owned::Connected { client, server, .. } = &owned::in_memory().await;
        check(quic_layer(&client.layer), quic_layer(&server.layer)).await;
    });
}

#[test]
fn the_writes_of_one_view_with_a_lock_of_its_own() {
    run(true, async {
        let locked::Connected { client, server, .. } = &locked::in_memory().await;
        check(quic_layer(&client.layer), quic_layer(&server.layer)).await;
    });
}
