//! What each end of a stream does, and what the layer answers.
use std::{
    future::poll_fn,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};

use bytes::Bytes;
use hatate_connection::quic::{
    AbortReading as _, CloseReason, Committed, CommittedEnd, ConnectionClose, FinishSending as _,
    LargestReceivedOffset, LayerEnd, LocalFinalSize, PeerFinalSize, PeerResetCode as _,
    PeerStopCode, PeerTermination, QuicLayer, ReceiveError, RequirePrefix as _, ResetReceived as _,
    ResetStream as _, ResetStreamAt as _, SendError, StopSending as _, StreamIdentity as _,
    WtLayer,
};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf as _};
use nitori_io::{
    ReadChunkHostExt as _, ReadHostExt as _, SkipHostExt as _,
    calls::{WriteAllError, WriteAllHostExt as _},
};
use nitori_sync::{IntoShared, SyncShare};
use sakuya_connection::prelude::CloseConnection as _;
use sakuya_stream_v1::connection::CloseReason as SakuyaCloseReason;
use sakuya_var_int::VarInt;

use crate::{
    endpoints::{CLOSE_PHRASE, locked, owned},
    quic_layer, read_to_end, run,
};

const CODE: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;
const ROOM: NonZeroUsize = NonZeroUsize::new(4096).unwrap();

/// Opens a stream from `from` to `to` that starts with `start`, of which the
/// transport keeps the first `prefix` bytes in the resets it chooses.
pub async fn open<F, T>(
    from: &F,
    to: &T,
    prefix: Option<u32>,
    start: &[u8],
) -> (F::SendStream, T::ReceiveStream)
where
    F: WtLayer<SyncShare>,
    T: WtLayer<SyncShare>,
{
    let mut sending = from.open_unidirectional().await.unwrap();
    if let Some(end) = prefix {
        sending.require_prefix(VarInt::from_u32(end)).unwrap();
    }
    sending
        .write_all_unpin(start, ())
        .await
        .unwrap_or_else(|_| panic!("the stream takes its start"));
    let receiving = to.accept_unidirectional().await.unwrap();
    assert_eq!(sending.stream_id(), receiving.stream_id());
    (sending, receiving)
}

/// Writes until the stream takes no more, and gives the failure.
async fn write_until_failure<Y: QuicLayer>(stream: &mut Y::SendStream) -> SendError<Y> {
    loop {
        match stream.write_all_unpin(&[0; 1024][..], ()).await {
            Ok(_) => tokio::task::yield_now().await,
            Err(WriteAllError::Receiver { source, .. }) => return source,
            Err(_) => panic!("a stream reports why it takes no more"),
        }
    }
}

fn reset_code<Y: QuicLayer>(error: &ReceiveError<Y>) -> Option<ErrorCode> {
    Y::ReceiveStream::reset_code(error)
}

pub async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
}

async fn committed(stream: &mut impl Committed) -> CommittedEnd {
    poll_fn(|cx| stream.poll_committed(cx)).await.unwrap()
}

async fn local_size<T: LocalFinalSize>(stream: &mut T) -> Result<VarInt, T::Error> {
    poll_fn(|cx| stream.poll_final_size(cx)).await
}

async fn peer_end<T: PeerFinalSize>(
    stream: &mut T,
    known: Option<PeerTermination>,
) -> Result<PeerTermination, T::Error> {
    poll_fn(|cx| stream.poll_final_size(cx, known)).await
}

async fn received_beyond<T: LargestReceivedOffset>(
    stream: &mut T,
    offset: u32,
) -> Result<VarInt, T::Error> {
    poll_fn(|cx| stream.poll_received_beyond(cx, VarInt::from_u32(offset))).await
}

#[derive(Default)]
struct Notifications(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Notifications {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

struct Probe {
    count: std::sync::Arc<Notifications>,
    task: std::task::Waker,
}

fn probe() -> Probe {
    let count = std::sync::Arc::new(Notifications::default());
    Probe {
        task: count.clone().into(),
        count,
    }
}

impl Probe {
    fn cx(&self) -> std::task::Context<'_> {
        std::task::Context::from_waker(&self.task)
    }

    fn woken(&self) -> bool {
        self.count.0.load(std::sync::atomic::Ordering::Relaxed) != 0
    }
}

/// The final size of a stream and how far its data reaches, told without a read.
async fn check_sizes<C, S>(client: &C, server: &S)
where
    C: WtLayer<SyncShare>,
    S: WtLayer<SyncShare>,
{
    let size = VarInt::from_u32;

    // Distinct observations on the same handle must all survive, even
    // though the underlying transport has one slot per direction.
    let (sending, receiving) = open(client, server, None, b"start").await;
    let (mut sending, mut receiving) = (sending.into_shared(), receiving.into_shared());
    let (ack, local, peer, offset, failure) = (probe(), probe(), probe(), probe(), probe());
    assert!(sending.poll_committed(&mut ack.cx()).is_pending());
    assert!(sending.poll_final_size(&mut local.cx()).is_pending());
    assert!(receiving.poll_final_size(&mut peer.cx(), None).is_pending());
    assert!(
        receiving
            .poll_received_beyond(&mut offset.cx(), size(5))
            .is_pending()
    );
    assert!(
        receiving
            .poll_reset_received(&mut failure.cx())
            .is_pending()
    );
    sending
        .write_all_unpin(&b"end"[..], ())
        .await
        .unwrap_or_else(|_| panic!("the stream takes the remaining data"));
    // An ordinary reset may discard bytes that have not gone on the wire.
    assert_eq!(
        received_beyond(&mut receiving.clone(), 7).await.unwrap(),
        size(8)
    );
    sending.reset(CODE);
    assert_eq!(
        committed(&mut sending.clone()).await,
        CommittedEnd::Reset {
            code: CODE,
            reliable_size: VarInt::ZERO,
        }
    );
    for task in [&ack, &local, &peer, &offset, &failure] {
        assert!(task.woken());
    }
    assert_eq!(local_size(&mut sending).await.unwrap(), size(8));
    assert_eq!(received_beyond(&mut receiving, 5).await.unwrap(), size(8));
    assert_eq!(
        reset_code::<S>(&poll_fn(|cx| receiving.poll_reset_received(cx)).await),
        Some(CODE)
    );

    let (_sending, mut exclusive) = open(client, server, None, b"single").await;
    let same = probe();
    assert!(exclusive.poll_reset_received(&mut same.cx()).is_pending());
    exclusive.abort_reading(CODE);
    assert!(same.woken());
    assert!(exclusive.poll_reset_received(&mut same.cx()).is_ready());

    // A local abort also releases the reset observer, without waiting
    // for the peer to react to STOP_SENDING.
    let (_sending, receiving) = open(client, server, None, b"abandon").await;
    let mut receiving = receiving.into_shared();
    let abort = probe();
    assert!(receiving.poll_reset_received(&mut abort.cx()).is_pending());
    receiving.clone().abort_reading(CODE);
    assert!(abort.woken());
    let Poll::Ready(error) = receiving.poll_reset_received(&mut abort.cx()) else {
        panic!("a locally abandoned stream cannot wait for a reset");
    };
    assert_eq!(reset_code::<S>(&error), None);

    // the end of a stream of which nothing is read
    let (sending, receiving) = open(client, server, None, b"header").await;
    let (mut sending, mut receiving) = (sending.into_shared(), receiving.into_shared());
    assert_eq!(received_beyond(&mut receiving, 5).await.unwrap(), size(6));
    let mut other = receiving.clone();
    let more = tokio::task::spawn_local(async move { received_beyond(&mut other, 6).await });
    let mut other = receiving.clone();
    let end = tokio::task::spawn_local(async move { peer_end(&mut other, None).await });
    let mut other = sending.clone();
    let local = tokio::task::spawn_local(async move { local_size(&mut other).await });
    tokio::task::yield_now().await;
    assert!(!more.is_finished() && !end.is_finished() && !local.is_finished());
    sending
        .write_all_unpin(&b"body"[..], ())
        .await
        .unwrap_or_else(|_| panic!("the stream goes on"));
    assert_eq!(more.await.unwrap().unwrap(), size(10));
    assert!(!end.is_finished() && !local.is_finished());
    sending.finish().unwrap();
    assert_eq!(local.await.unwrap().unwrap(), size(10));
    let fin = PeerTermination::Fin {
        final_size: size(10),
    };
    assert_eq!(end.await.unwrap().unwrap(), fin);
    assert_eq!(receiving.largest_received_offset().unwrap(), size(10));
    let waits = poll_once(pin!(peer_end(&mut receiving, Some(fin))))
        .await
        .is_pending();
    assert!(waits, "the end is known");
    assert!(!receiving.reading_ended());
    let (bytes, end) = read_to_end(receiving).await;
    assert_eq!(bytes, b"headerbody");
    assert!(end.is_ok());

    // a reliable reset, and one that keeps nothing
    for kept in [Some(8), None] {
        let (sending, receiving) = open(client, server, None, b"reliable, rest").await;
        let (mut sending, mut receiving) = (sending.into_shared(), receiving.into_shared());
        match kept {
            Some(kept) => sending.reset_stream_at(CODE, size(kept)).unwrap(),
            None => sending.reset(CODE),
        }
        assert_eq!(local_size(&mut sending).await.unwrap(), size(14));
        let reset = PeerTermination::Reset {
            final_size: size(14),
            reliable_size: size(kept.unwrap_or(0)),
        };
        assert_eq!(peer_end(&mut receiving, None).await.unwrap(), reset);
        let waits = poll_once(pin!(peer_end(&mut receiving, Some(reset))))
            .await
            .is_pending();
        assert!(waits, "the end is known");
        if let Some(length) = kept {
            let prefix = probe();
            assert!(receiving.poll_reset_received(&mut prefix.cx()).is_pending());
            let mut other = receiving.clone();
            assert_eq!(
                other.skip_unpin(length as usize).await.unwrap(),
                Some(length as usize)
            );
            assert!(prefix.woken());
            let error = poll_fn(|cx| receiving.poll_reset_received(cx)).await;
            assert_eq!(reset_code::<S>(&error), Some(CODE));
        }
    }

    // the transport's answer to a reader that gave up
    let (sending, receiving) = open(client, server, Some(4), b"head, rest").await;
    let (mut sending, mut receiving) = (sending.into_shared(), receiving.into_shared());
    receiving.abort_reading(CODE);
    assert_eq!(local_size(&mut sending).await.unwrap(), size(10));
    let reset = PeerTermination::Reset {
        final_size: size(10),
        reliable_size: size(4),
    };
    assert_eq!(peer_end(&mut receiving, None).await.unwrap(), reset);
    assert_eq!(receiving.largest_received_offset().unwrap(), size(10));
}

async fn check<C, S>(client: C, server: S)
where
    C: WtLayer<SyncShare>,
    S: WtLayer<SyncShare>,
    C::SendStream: PeerStopCode<SendError<C>>,
{
    // a reset is told to a task that waits for it without reading, and the
    // reads come to it as well
    let (mut sending, mut receiving) = open(&client, &server, None, b"unread").await;
    let waiting = tokio::task::spawn_local(async move {
        let error = poll_fn(|cx| receiving.poll_reset_received(cx)).await;
        (error, receiving)
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    sending.reset(CODE);
    let (error, mut receiving) = waiting.await.unwrap();
    assert_eq!(reset_code::<S>(&error), Some(CODE));
    assert_eq!(error.error_code(), None);
    assert!(!receiving.reading_ended());
    while let Ok(read) = receiving.read_chunk_unpin(ROOM).await {
        assert!(read.is_some(), "a reset is no normal end");
    }
    assert!(receiving.reading_ended());
    // a request for nothing reports the failure too
    let mut nothing: &mut [u8] = &mut [];
    let Err(error) = receiving.read_unpin(&mut nothing).await else {
        panic!("an empty read reports the failure");
    };
    assert_eq!(reset_code::<S>(&error), Some(CODE));
    let error = receiving.skip_unpin(0_usize).await.unwrap_err();
    assert_eq!(reset_code::<S>(&error), Some(CODE));

    // skipping, and the end of a stream that is never shared
    let (mut sending, mut receiving) = open(&client, &server, None, b"skipped").await;
    assert_eq!(receiving.skip_unpin(0_usize).await.unwrap(), Some(0));
    assert_eq!(receiving.skip_unpin(4_usize).await.unwrap(), Some(4));
    sending.finish().unwrap();
    sending.require_prefix(VarInt::from_u32(1)).unwrap_err();
    let (bytes, end) = read_to_end(receiving).await;
    assert_eq!(bytes, b"ped");
    assert!(end.is_ok());

    // the peer's request to stop
    let (mut sending, mut receiving) = open(&client, &server, None, b"stopped").await;
    receiving.stop_sending(CODE);
    assert!(!receiving.reading_ended());
    let error = write_until_failure::<C>(&mut sending).await;
    assert_eq!(C::SendStream::stop_code(&error), Some(CODE));
    let error = sending.finish().unwrap_err();
    assert_eq!(C::SendStream::stop_code(&error), Some(CODE));

    // giving up reading, while another handle waits for more
    let (mut sending, receiving) = open(&client, &server, None, b"read").await;
    let mut waiting = receiving.into_shared();
    let mut other = waiting.clone();
    assert!(waiting.read_chunk_unpin(ROOM).await.unwrap().is_some());
    let waiting = tokio::task::spawn_local(async move {
        let read = waiting.read_chunk_unpin(ROOM).await;
        (read.map(|_| ()), waiting)
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    other.abort_reading(CODE);
    let (failed, waiting) = waiting.await.unwrap();
    let Err(error) = failed else {
        panic!("a read fails once reading was given up");
    };
    assert_eq!(reset_code::<S>(&error), None);
    assert!(waiting.reading_ended() && other.reading_ended());
    let error = write_until_failure::<C>(&mut sending).await;
    assert_eq!(C::SendStream::stop_code(&error), Some(CODE));

    // a reset that answers a request to stop keeps the required prefix
    let (mut sending, mut receiving) = open(&client, &server, Some(4), b"head").await;
    receiving.stop_sending(CODE);
    write_until_failure::<C>(&mut sending).await;
    let (bytes, end) = read_to_end(receiving).await;
    assert!(bytes.starts_with(b"head"), "{bytes:?}");
    assert_eq!(reset_code::<S>(&end.unwrap_err()), Some(CODE));
    // the bytes may have come before the reset: this tells that it kept them
    let kept = CommittedEnd::Reset {
        code: CODE,
        reliable_size: VarInt::from_u32(4),
    };
    assert_eq!(committed(&mut sending.into_shared()).await, kept);

    // a reliable reset keeps nothing that was not written
    let (mut sending, receiving) = open(&client, &server, None, b"short").await;
    let past = VarInt::from_u32(6);
    sending.reset_stream_at(CODE, past).unwrap_err();
    // and refusing it leaves the stream as it was
    sending
        .write_all_unpin(&b"er"[..], ())
        .await
        .unwrap_or_else(|_| panic!("the stream goes on"));

    // every handle is told the acknowledged end, whichever ended the stream
    let mut sending = sending.into_shared();
    let mut waiting = sending.clone();
    let waiting = tokio::task::spawn_local(async move { committed(&mut waiting).await });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    sending.finish().unwrap();
    let end = waiting.await.unwrap();
    assert_eq!(end, CommittedEnd::Fin);
    let (bytes, end) = read_to_end(receiving).await;
    assert_eq!(bytes, b"shorter");
    assert!(end.is_ok());
    let (reset, _receiving) = open(&client, &server, None, b"reliable, rest").await;
    let mut reset = reset.into_shared();
    let mut other = reset.clone();
    reset.reset_stream_at(CODE, VarInt::from_u32(8)).unwrap();
    let kept = CommittedEnd::Reset {
        code: CODE,
        reliable_size: VarInt::from_u32(8),
    };
    assert_eq!(committed(&mut reset).await, kept);

    // datagrams come in the order they were sent, and a wait that is dropped
    // when it could have taken one leaves it to the next
    let mut dropped = Box::pin(server.receive_datagram());
    assert!(poll_once(dropped.as_mut()).await.is_pending());
    client.send_datagram(Bytes::from_static(b"one")).unwrap();
    client.send_datagram(Bytes::from_static(b"two")).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(dropped);
    for sent in [b"one", b"two"] {
        let datagram = server.receive_datagram().await.unwrap();
        assert_eq!(&*datagram.value, sent);
    }
    // the wait of another task is woken for it
    let mut dropped = Box::pin(server.receive_datagram());
    assert!(poll_once(dropped.as_mut()).await.is_pending());
    let other_task = tokio::task::spawn_local({
        let server = server.clone();
        async move { server.receive_datagram().await.unwrap().value }
    });
    tokio::task::yield_now().await;
    client.send_datagram(Bytes::from_static(b"three")).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(dropped);
    assert_eq!(&*other_task.await.unwrap(), b"three");

    check_sizes(&client, &server).await;

    // No peer update can reach either target. Only layer closure can
    // finish these waits, and a ready query must not replace the other.
    let (mut finished, received) = open(&client, &server, None, b"done").await;
    let mut received = received.into_shared();
    finished.reset(CODE);
    let known = peer_end(&mut received, None).await.unwrap();
    let (unchanged, unreachable) = (probe(), probe());
    assert!(
        received
            .poll_final_size(&mut unchanged.cx(), Some(known))
            .is_pending()
    );
    assert!(
        received
            .poll_received_beyond(&mut unreachable.cx(), VarInt::MAX)
            .is_pending()
    );

    // what the peer takes, and the end of the layer
    let (sized, sized_end) = open(&client, &server, None, b"sized").await;
    let mut sized = sized.into_shared();
    let mut sized_end = sized_end.into_shared();
    let mut other_end = sized_end.clone();
    let local = tokio::task::spawn_local(async move { local_size(&mut sized).await.is_err() });
    let peer =
        tokio::task::spawn_local(async move { peer_end(&mut sized_end, None).await.is_err() });
    let beyond =
        tokio::task::spawn_local(async move { received_beyond(&mut other_end, 5).await.is_err() });
    let (_unread_end, mut unread) = open(&client, &server, None, b"unread").await;
    assert!(!unread.reading_ended());
    let limits = client.datagram_frame_limits().unwrap().unwrap();
    assert!(limits.peer >= limits.guaranteed && limits.guaranteed > 0);
    assert!(client.local_advertises_datagrams().unwrap());
    assert!(client.local_advertises_reset_stream_at().unwrap());
    assert!(client.peer_advertises_reset_stream_at().unwrap());
    client.close(ErrorCode::H3_NO_ERROR);
    let close = ConnectionClose::Application {
        code: ErrorCode::H3_NO_ERROR,
        reason_phrase: Bytes::from_static(CLOSE_PHRASE.as_bytes()),
    };
    assert_eq!(
        server.ended().await,
        LayerEnd::ConnectionClosed {
            reason: CloseReason::Peer(close.clone())
        }
    );
    assert_eq!(
        client.ended().await,
        LayerEnd::ConnectionClosed {
            reason: CloseReason::Local(close)
        }
    );
    assert!(unchanged.woken() && unreachable.woken());
    assert!(peer_end(&mut received, Some(known)).await.is_err());
    assert!(received_beyond(&mut received, 4).await.is_err());
    // no end of the stream came before that of the layer
    assert!(local.await.unwrap() && peer.await.unwrap() && beyond.await.unwrap());
    // what one handle was told stays, for the others too
    assert_eq!(committed(&mut sending).await, CommittedEnd::Fin);
    assert_eq!(committed(&mut other).await, kept);
    assert!(unread.reading_ended());
    unread.skip_unpin(0_usize).await.unwrap_err();
    server.datagram_frame_limits().unwrap_err();
    server.local_advertises_datagrams().unwrap_err();
    server.local_advertises_reset_stream_at().unwrap_err();
    server.peer_advertises_reset_stream_at().unwrap_err();
    assert!(server.open_unidirectional().await.is_err());
    assert!(server.receive_datagram().await.is_err());
}

#[test]
fn the_ends_of_a_stream() {
    run(true, async {
        let owned::Connected { client, server, .. } = &owned::in_memory().await;
        check(quic_layer(&client.layer), quic_layer(&server.layer)).await;
        let reason = server.connection.closed().await;
        assert!(matches!(reason, SakuyaCloseReason::Peer(_)), "{reason:?}");
    });
}

#[test]
fn the_ends_of_a_stream_with_a_lock_of_its_own() {
    run(true, async {
        let locked::Connected { client, server, .. } = &locked::in_memory().await;
        check(quic_layer(&client.layer), quic_layer(&server.layer)).await;
        let reason = server.connection.closed().await;
        assert!(matches!(reason, SakuyaCloseReason::Peer(_)), "{reason:?}");
    });
}
