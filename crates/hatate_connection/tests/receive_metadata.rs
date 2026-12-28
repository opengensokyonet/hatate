//! Mark each read with its bytes. By default every byte is a separate segment.
#![feature(impl_trait_in_assoc_type)]
mod common;
#[path = "receive_metadata/control.rs"]
mod control;
#[path = "receive_metadata/origins.rs"]
mod origins;

use std::{
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll},
};

use bytes::{BufMut, Bytes};
use common::{CONTROL_WITH_SETTINGS, poll_once, qpack::static_get};
use hatate_connection::{
    ConnectionDriver, ConnectionHandle, Headers, LayerChoices, ReceiveEnd, ReleasedReceiveStream,
    RequestStreamFrame, Server, SharedConnectionDriver,
    quic::{
        AbortReading, BidirectionalStream, PeerResetCode, QuicLayer, ResetReceived, StopSending,
        StreamId, StreamIdentity,
    },
    test_support::{
        MemoryLayer, MemoryReadError, MemoryReceiveStream, MemorySendStream, memory_layers,
    },
};
use hatate_wire::{Role, error_code::ErrorCode};
use nitori_call::{Receiver, family_receiver};
use nitori_io::{
    ChunkResult, ChunkSegment, Combine, ExactLenExt as _, Min, Read, ReadChunk, ReadChunkExt as _,
    ReadChunkHostExt as _, ReadResult, ReadSegment, Skip, calls::ReadToEndHostExt as _,
};
use sakuya_var_int::VarIntWidth;

thread_local! {
    static LIMIT: Cell<NonZeroUsize> = const { Cell::new(NonZeroUsize::MIN) };
    static CLONES: Cell<usize> = const { Cell::new(0) };
}

// Send but neither Sync nor Debug.
#[derive(Default)]
struct Marks(Vec<u8>, std::marker::PhantomData<Cell<()>>);

impl Clone for Marks {
    fn clone(&self) -> Self {
        CLONES.set(CLONES.get() + 1);
        Self(self.0.clone(), std::marker::PhantomData)
    }
}

impl Combine for Marks {
    fn combine(mut self, next: Self) -> Self {
        self.0.extend(next.0);
        self
    }
}

struct Marked(MemoryReceiveStream);
family_receiver!(impl [] for Marked);

impl Read for Marked {
    type Error = MemoryReadError;
    type Metadata = Marks;
    fn poll_read<'v, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        out: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        let Some(maximum) = NonZeroUsize::new(out.remaining_mut()) else {
            return Poll::Ready(Ok(None));
        };
        Self::poll_read_chunk(host, cx, maximum).map_ok(|chunk| {
            chunk.map(|segment| {
                out.put_slice(&segment.chunk);
                ReadSegment {
                    count: NonZeroUsize::new(segment.chunk.len()).unwrap(),
                    metadata: segment.metadata,
                }
            })
        })
    }
}

impl ReadChunk for Marked {
    type Chunk = Bytes;
    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        let mut view = Pin::new(&mut host.get_pin_mut().get_mut().0).view();
        MemoryReceiveStream::poll_read_chunk(
            Pin::new(&mut view),
            cx,
            std::cmp::min(maximum, LIMIT.get()),
        )
        .map_ok(|chunk| {
            chunk.map(|segment| ChunkSegment {
                metadata: Marks(segment.chunk.to_vec(), std::marker::PhantomData),
                chunk: segment.chunk,
            })
        })
    }
}

impl Skip for Marked {
    type Count = usize;
    fn poll_skip<'v, M: Min<usize, Output = usize> + Clone>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<usize>, MemoryReadError>>
    where
        Self: 'v,
    {
        let mut view = Pin::new(&mut host.get_pin_mut().get_mut().0).view();
        MemoryReceiveStream::poll_skip(Pin::new(&mut view), cx, maximum)
    }
}

impl nitori_sync::IsExclusive for Marked {
    fn is_exclusive(&self) -> bool {
        nitori_sync::IsExclusive::is_exclusive(&self.0)
    }
}

impl StreamIdentity for Marked {
    fn stream_id(&self) -> StreamId {
        self.0.stream_id()
    }
}

impl StopSending for Marked {
    fn stop_sending(&mut self, code: ErrorCode) {
        self.0.stop_sending(code)
    }
}

impl AbortReading for Marked {
    fn abort_reading(&mut self, code: ErrorCode) {
        self.0.abort_reading(code)
    }

    fn reading_ended(&self) -> bool {
        self.0.reading_ended()
    }
}

impl ResetReceived for Marked {
    type Error = MemoryReadError;

    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<MemoryReadError> {
        self.0.poll_reset_received(cx)
    }
}

impl PeerResetCode<MemoryReadError> for Marked {
    fn reset_code(error: &MemoryReadError) -> Option<ErrorCode> {
        <MemoryReceiveStream as PeerResetCode<_>>::reset_code(error)
    }
}

#[derive(Clone)]
struct MarkedLayer(MemoryLayer);

type Bidi = BidirectionalStream<Marked, MemorySendStream>;

impl QuicLayer for MarkedLayer {
    type Error = <MemoryLayer as QuicLayer>::Error;
    type DefaultShare = nitori_sync::LocalShare;
    type SendStream = MemorySendStream;
    type ReceiveStream = Marked;
    type AcceptUnidirectional<'a> = impl Future<Output = Result<Marked, Self::Error>> + 'a;
    type OpenUnidirectional<'a> = <MemoryLayer as QuicLayer>::OpenUnidirectional<'a>;
    type AcceptBidirectional<'a> = impl Future<Output = Result<Bidi, Self::Error>> + 'a;
    type OpenBidirectional<'a> = impl Future<Output = Result<Bidi, Self::Error>> + 'a;
    type Ended<'a> = <MemoryLayer as QuicLayer>::Ended<'a>;

    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_> {
        async { QuicLayer::accept_unidirectional(&self.0).await.map(Marked) }
    }

    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_> {
        QuicLayer::open_unidirectional(&self.0)
    }

    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_> {
        async {
            let stream = QuicLayer::accept_bidirectional(&self.0).await?;
            Ok(Bidi {
                receive: Marked(stream.receive),
                send: stream.send,
            })
        }
    }

    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_> {
        async {
            let stream = QuicLayer::open_bidirectional(&self.0).await?;
            Ok(Bidi {
                receive: Marked(stream.receive),
                send: stream.send,
            })
        }
    }

    fn close(&self, code: ErrorCode) {
        self.0.close(code)
    }
    fn ended(&self) -> Self::Ended<'_> {
        self.0.ended()
    }
}

type Shared = Rc<RefCell<ConnectionDriver<LayerChoices<MarkedLayer>>>>;

fn with_request(test: impl AsyncFnOnce(ReceiveEnd<Shared, Server>, MemorySendStream)) {
    let (peer, server) = memory_layers();
    let shared: Shared = Rc::new(RefCell::new(ConnectionDriver::new(
        MarkedLayer(server),
        Role::Server,
    )));
    let handle = ConnectionHandle::new(shared.clone());
    let driver = SharedConnectionDriver::new(shared);
    let control = peer.open_unidirectional();
    control.write(&CONTROL_WITH_SETTINGS);
    let raw = peer.open_bidirectional();
    let request = static_get();
    raw.send.write(&[0x40, 1, 0x80, 0, 0, request[1]]);
    raw.send.write(&request[2..]);
    drive(driver, async {
        let request = handle.accept_request().await.unwrap();
        test(request.receive, raw.send).await;
    });
}

fn drive(mut driver: impl Future + Unpin, task: impl Future<Output = ()>) {
    let mut task = pin!(task);
    for _ in 0..100 {
        assert!(poll_once(&mut driver).is_pending());
        if poll_once(&mut task).is_ready() {
            return;
        }
    }
    panic!("request did not complete");
}

#[test]
fn separate_header_fields_and_payload_segments() {
    with_request(async |mut reader, send| {
        assert!(matches!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap(),
            Some(RequestStreamFrame::Headers(_))
        ));
        send.write(&[0x40, 0, 0x80, 0, 0, 0]);
        {
            let Some(RequestStreamFrame::Data(payload)) = reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("missing empty DATA")
            };
            assert_eq!(payload.header().length().get().get(), 0);
            assert_eq!(payload.header().type_metadata().0, [0x40, 0]);
            assert_eq!(payload.header().r#type().width(), VarIntWidth::Two);
            assert_eq!(payload.header().length_metadata().0, [0x80, 0, 0, 0]);
            assert_eq!(payload.header().length().width(), VarIntWidth::Four);
        }
        // Only the header has arrived. The payload must not be read yet.
        send.write(&[0x40, 0, 0x40, 2]);
        {
            let Some(RequestStreamFrame::Data(mut payload)) = reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
            else {
                panic!("missing DATA")
            };
            assert_eq!(payload.header().length().get().get(), 2);
            assert_eq!(payload.header().length_metadata().0, [0x40, 2]);
            send.write(b"ax");
            let first = payload
                .read_chunk(NonZeroUsize::MIN)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&first.chunk[..], b"a");
            assert_eq!(first.metadata.0, b"a");
            assert_eq!(payload.remaining_len().await.unwrap(), 1);
            assert_eq!(payload.header().length().get().get(), 2);
        }
        // Continue the first payload, skip unknown, reserved and empty frames.
        send.write(&[0x2a, 1, b'y', 0x21, 0, 0, 0, 0, 2, b'b', b'c', 0, 1, b'd']);
        send.end();
        let mut reader = pin!(reader.into_only().into_data_stream().unwrap());
        let mut stream = reader.as_mut();
        let mut rest = Vec::new();
        let read = stream.as_mut().read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"xbcd");
        assert_eq!(read.metadata.0, b"xbcd");
    });
}

#[test]
fn release_retains_the_original_fields() {
    with_request(async |reader, _send| {
        let Ok(ReleasedReceiveStream::Frames(mut frames)) =
            reader.take::<hatate_connection::Http>().value.into_stream()
        else {
            panic!("missing frame stream")
        };
        let mut frame = frames.frame();
        assert_eq!(frame.r#type().width(), VarIntWidth::Two);
        assert_eq!(frame.length().width(), VarIntWidth::Four);
        assert_eq!(frame.type_metadata().0, [0x40, 1]);
        assert_eq!(frame.length_metadata().0, [0x80, 0, 0, static_get()[1]]);
        let first = frame
            .payload()
            .read_chunk_unpin(NonZeroUsize::MIN)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.metadata.0, [0]);
    });
}

#[test]
fn next_byte_read_finishes_a_cancelled_data_stream_header() {
    with_request(async |mut reader, send| {
        assert!(matches!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap(),
            Some(RequestStreamFrame::Headers(_))
        ));
        let mut reader = pin!(reader.into_only().into_data_stream().unwrap());
        send.write(&[0x40, 0, 0x40]);
        {
            let mut stream = reader.as_mut();
            let mut read = pin!(stream.as_mut().read_chunk(NonZeroUsize::MIN));
            assert!(poll_once(&mut read).is_pending());
        }
        send.write(&[1, b'z']);
        send.end();
        let payload = reader.as_mut();
        let byte = payload
            .read_chunk(NonZeroUsize::MIN)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(byte.metadata.0, b"z");
    });
}

#[test]
fn continuing_one_data_payload_does_not_clone_header_metadata() {
    with_request(async |mut reader, send| {
        assert!(matches!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap(),
            Some(RequestStreamFrame::Headers(_))
        ));
        send.write(&[0, 61]);
        send.write(&[b'a'; 61]);
        let mut reader = pin!(reader.into_only().into_data_stream().unwrap());
        let mut stream = reader.as_mut();
        // The first read advances to DATA. Count only reads within that frame.
        let first = stream
            .as_mut()
            .read_chunk(NonZeroUsize::MIN)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.metadata.0, b"a");
        CLONES.set(0);
        for _ in 0..60 {
            let segment = stream
                .as_mut()
                .read_chunk(NonZeroUsize::MIN)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(segment.metadata.0, b"a");
        }
        assert_eq!(CLONES.get(), 0);
    });
}

#[test]
fn advancing_to_data_clones_only_the_two_fields_the_payload_owns() {
    with_request(async |mut reader, send| {
        assert!(matches!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap(),
            Some(RequestStreamFrame::Headers(_))
        ));
        send.write(&[0x40, 0, 0x40, 1, b'x']);
        CLONES.set(0);
        let Some(RequestStreamFrame::Data(payload)) = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("missing DATA")
        };
        assert_eq!(payload.header().type_metadata().0, [0x40, 0]);
        assert_eq!(payload.header().length_metadata().0, [0x40, 1]);
        assert_eq!(CLONES.get(), 2);
    });
}

#[test]
fn advancing_to_trailers_skips_unread_data_and_unknown_frames_without_cloning() {
    with_request(async |mut reader, send| {
        assert!(matches!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap(),
            Some(RequestStreamFrame::Headers(_))
        ));
        send.write(&[0, 1, b'x']);
        assert!(matches!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap(),
            Some(RequestStreamFrame::Data(_))
        ));
        // Unknown, reserved, then HEADERS with an empty field section.
        send.write(&[0x2a, 1, b'y', 0x21, 1, b'z', 1, 2, 0, 0]);
        send.end();
        CLONES.set(0);
        assert!(matches!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap(),
            Some(RequestStreamFrame::Headers(_))
        ));
        assert_eq!(CLONES.get(), 0);
    });
}
