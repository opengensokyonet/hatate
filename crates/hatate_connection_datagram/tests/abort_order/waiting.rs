//! A datagram that aborts a request wakes the reads and writes that wait on
//! its stream: each fails with the abort, though the peer sends nothing more
//! and grants no more room.
use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use bytes::BufMut;
use hatate_connection::{Removed, Server};
use nitori_call::{
    AccessPlan, AtHand, BorrowedReceiver, Direct, DirectAccess, Lent, ProvideAccess, ViewLoan,
    ViewProjection, project_access,
};
use nitori_codec::payload::Chunks;
use nitori_io::{
    AtEnd, ChunkResult, ExactLen, Read, ReadChunk, ReadResult, adapters::UnitWriteBuffer,
    prelude::*,
};

use super::*;

mod registered;

#[derive(Default)]
pub(super) struct Wakes(pub(super) AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// What `operation` gives, which waits until a datagram aborts the first
/// request of `case`.
fn aborted<F: Future>(case: &mut Case, operation: F) -> F::Output {
    let (first, last) = (Arc::new(Wakes::default()), Arc::new(Wakes::default()));
    let mut operation = pin!(operation);
    for wakes in [&first, &last] {
        let waker = Waker::from(wakes.clone());
        let polled = operation.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending(), "the operation waits");
    }
    case.receive_datagram();
    // The task that waited last is the one to wake.
    assert_ne!(last.0.load(Ordering::Relaxed), 0, "the operation is woken");
    assert_eq!(first.0.load(Ordering::Relaxed), 0);
    match poll(operation) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the operation still waits"),
    }
}

/// A client whose ordinary request, which has no datagram semantics, has the
/// response `bytes` so far.
pub(super) fn requesting(bytes: &[u8]) -> (Case, Stream<Client>, MemoryBidirectionalStream) {
    let mut case = Case::new(Role::Client);
    let shared = case.shared.clone();
    let (stream, peer) = requesting_on(&mut case, shared, bytes);
    (case, stream, peer)
}

fn requesting_on<S>(
    case: &mut Case,
    shared: S,
    bytes: &[u8],
) -> (Stream<Client, S>, MemoryBidirectionalStream)
where
    S: SharedConnection<Choices = LayerChoices<MemoryLayer>, Composition = Datagrams>,
{
    let (stream, peer) = case.open(shared);
    peer.send.write(bytes);
    (stream, peer)
}

/// A server that has read the head of a request without datagram semantics,
/// and has room for `room` octets of the response.
pub(super) fn responding(room: usize) -> (Case, Stream<Server>, MemoryBidirectionalStream) {
    let mut case = Case::new(Role::Server);
    let shared = case.shared.clone();
    let (stream, peer) = responding_on(&mut case, shared, room);
    (case, stream, peer)
}

fn responding_on<S>(
    case: &mut Case,
    shared: S,
    room: usize,
) -> (Stream<Server, S>, MemoryBidirectionalStream)
where
    S: SharedConnection<Choices = LayerChoices<MemoryLayer>, Composition = Datagrams>,
{
    let (stream, peer) = accept(case, shared);
    peer.receive.limit_new_response(room);
    (stream, peer)
}

/// A server that has read the head of an ordinary request.
fn accept<S>(case: &mut Case, shared: S) -> (Stream<Server, S>, MemoryBidirectionalStream)
where
    S: SharedConnection<Choices = LayerChoices<MemoryLayer>, Composition = Datagrams>,
{
    // HEADERS with a static QPACK section for GET https://x/.
    let head = [1, 8, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 1, b'x'];
    accept_head(case, shared, &head)
}

/// A server that has read the head of an extended CONNECT, whose datagram
/// semantics are open until the application uses or forbids its datagrams.
fn accept_undecided<S>(case: &mut Case, shared: S) -> (Stream<Server, S>, MemoryBidirectionalStream)
where
    S: SharedConnection<Choices = LayerChoices<MemoryLayer>, Composition = Datagrams>,
{
    // HEADERS with :method CONNECT, :protocol u, :scheme https, :path / and
    // :authority x.
    let head = b"\x01\x15\0\0\xcf\x27\x02:protocol\x01u\xd7\xc1\x50\x01x";
    accept_head(case, shared, head)
}

fn accept_head<S>(
    case: &mut Case,
    shared: S,
    head: &[u8],
) -> (Stream<Server, S>, MemoryBidirectionalStream)
where
    S: SharedConnection<Choices = LayerChoices<MemoryLayer>, Composition = Datagrams>,
{
    let peer = case.peer.open_bidirectional();
    peer.send.write(head);
    let handle = ConnectionHandle::new(shared).unwrap();
    let mut stream = complete(&mut case.driver, handle.accept_request()).unwrap();
    read_head(case, &mut stream);
    (stream, peer)
}

pub(super) fn ok() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(field(StatusCode::new(200).unwrap())),
        fields: FieldSection::new(),
    }
}

/// Both directions were aborted, whichever the application uses.
pub(super) fn assert_both_aborted(peer: &MemoryBidirectionalStream) {
    assert_eq!(peer.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(peer.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
}

pub(super) const MOST: NonZeroUsize = NonZeroUsize::new(8).unwrap();

#[test]
fn a_read_that_waits_for_a_frame_is_woken() {
    // Before the response, in the head of its first frame, in the field
    // section, after the response, and in the head of a DATA frame.
    for (bytes, heads) in [
        (&[][..], 0),
        (&OK[..1], 0),
        (&OK[..4], 0),
        (OK, 1),
        (&[1, 3, 0, 0, 0xd9, 0][..], 1),
    ] {
        let (mut case, mut stream, peer) = requesting(bytes);
        for _ in 0..heads {
            read_head(&mut case, &mut stream);
        }
        let read = aborted(
            &mut case,
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        assert!(
            matches!(
                read,
                Err(ReadRequestStreamError::RequestAborted {
                    source: hatate_connection::RequestAbortedError {
                        reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                    }
                })
            ),
            "{bytes:?}"
        );
        assert_both_aborted(&peer);
        assert!(matches!(
            poll(
                stream
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
            ),
            Poll::Ready(Err(ReadRequestStreamError::Failed))
        ));
    }
}

#[test]
fn a_read_that_waits_for_the_dynamic_table_is_woken() {
    // A field section that refers to an entry the encoder has not sent.
    let (mut case, mut stream, peer) = requesting(&[1, 3, 2, 0, 0x80]);
    let read = aborted(
        &mut case,
        stream
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(matches!(
        read,
        Err(ReadRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    assert_both_aborted(&peer);
}

#[test]
fn a_read_or_a_skip_that_waits_in_a_payload_is_woken() {
    for operation in 0..3 {
        let (mut case, mut stream, peer) = requesting(&[1, 3, 0, 0, 0xd9, 0, 5, b'h']);
        read_head(&mut case, &mut stream);
        let frame = complete(
            &mut case.driver,
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        let Ok(Some(RequestStreamFrame::Data(mut payload))) = frame else {
            panic!("expected DATA");
        };
        let Poll::Ready(Ok(Some(_))) = poll(payload.read_chunk(MOST)) else {
            panic!("expected an octet");
        };
        let failure = match operation {
            0 => aborted(&mut case, payload.read_chunk(MOST)).map(drop),
            1 => {
                let mut room = Vec::with_capacity(8);
                aborted(&mut case, payload.read(&mut room)).map(drop)
            }
            _ => aborted(&mut case, payload.skip(8usize)).map(drop),
        };
        assert!(matches!(
            failure,
            Err(ReadRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            })
        ));
        assert_both_aborted(&peer);
        // The payload still says what it read.
        assert_eq!(payload.header().length().get().get(), 5);
        assert!(matches!(poll(payload.remaining_len()), Poll::Ready(Ok(4))));
    }
}

#[test]
fn a_read_of_the_data_stream_that_waits_is_woken() {
    // At the head of the next frame, inside it, and in the payload.
    for more in [&[][..], &[0], &[0, 5]] {
        let bytes = [&[1, 3, 0, 0, 0xd9, 0, 1, b'a'][..], more].concat();
        let (mut case, mut stream, peer) = requesting(&bytes);
        read_head(&mut case, &mut stream);
        let mut reader = stream.receive.take::<hatate_connection::Http>().value;
        let frame = complete(&mut case.driver, reader.next_frame::<Headers>());
        assert!(matches!(frame, Ok(Some(RequestStreamFrame::Data(_)))));
        let mut reader = pin!(reader.into_data_stream().unwrap());
        let mut data = reader.as_mut();
        let Poll::Ready(Ok(Some(_))) = poll(data.as_mut().read_chunk(MOST)) else {
            panic!("expected an octet");
        };
        let read = aborted(&mut case, data.as_mut().read_chunk(MOST));
        assert!(
            matches!(
                read,
                Err(ReadRequestStreamError::RequestAborted {
                    source: hatate_connection::RequestAbortedError {
                        reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                    }
                })
            ),
            "{more:?}"
        );
        assert_both_aborted(&peer);
    }
}

#[test]
fn a_write_that_waits_for_room_is_woken() {
    // Part of the HEADERS frame of the response fits.
    for room in [0, 2] {
        let (mut case, mut stream, peer) = responding(room);
        let written = aborted(
            &mut case,
            HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        );
        assert!(matches!(
            written,
            Err(WriteRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            })
        ));
        assert_both_aborted(&peer);
        assert!(matches!(
            poll(HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>())),
            Poll::Ready(Err(WriteRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
        ));
    }
    // All of it, and part of the DATA frame.
    for room in [OK.len(), OK.len() + 1, OK.len() + 3] {
        for buffered in [false, true] {
            let (mut case, mut stream, peer) = responding(room);
            complete(
                &mut case.driver,
                HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
            )
            .unwrap();
            if buffered {
                let sink = stream
                    .send
                    .part_mut::<hatate_connection::Http>()
                    .data_frame_writer();
                let mut buffer = pin!(UnitWriteBuffer::new(sink, [0_u8; 5]).unwrap());
                let written = aborted(
                    &mut case,
                    buffer.as_mut().write_all(&b"hello world"[..], ()),
                );
                assert!(written.is_err());
            } else {
                let written = aborted(
                    &mut case,
                    Data(*b"hello").encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                );
                assert!(matches!(
                    written,
                    Err(WriteRequestStreamError::RequestAborted {
                        source: hatate_connection::RequestAbortedError {
                            reason:
                                hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                        }
                    })
                ));
            }
            assert_both_aborted(&peer);
            assert!(matches!(
                poll(Data(*b"x").encode_into(stream.send.part_mut::<hatate_connection::Http>())),
                Poll::Ready(Err(WriteRequestStreamError::RequestAborted {
                    source: hatate_connection::RequestAbortedError {
                        reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                    }
                }))
            ));
        }
    }
}

#[test]
fn a_write_that_waits_for_its_payload_is_woken() {
    // For its octets, or for its length, before the frame begins.
    for length in [Some(5), None] {
        let (mut case, mut stream, peer) = responding(64);
        complete(
            &mut case.driver,
            HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let written = aborted(
            &mut case,
            Data(silent(length)).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        );
        assert!(matches!(
            written,
            Err(WriteRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            })
        ));
        assert_both_aborted(&peer);
    }
}

/// A payload whose octets never come, nor its length without `length`.
pub(super) fn silent(length: Option<usize>) -> Chunks<Silent> {
    Chunks {
        source: Silent {
            gate: DirectAccess(()),
            source: Source { length },
        },
        chunk_maximum: MOST,
    }
}

/// A source whose octets never come, nor its length unless it has one.
pub(super) struct Source {
    length: Option<usize>,
}

nitori_call::family_receiver!(impl [] for Source);

impl AtEnd for Source {
    type RemainderError = !;

    fn poll_at_end<'v>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<bool, !>>
    where
        Self: 'v,
    {
        Poll::Ready(Ok(false))
    }
}

impl ExactLen for Source {
    type Length = usize;

    fn poll_remaining_len<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<usize, !>>
    where
        Self: 'v,
    {
        host.get_pin_mut()
            .length
            .map_or(Poll::Pending, |length| Poll::Ready(Ok(length)))
    }
}

impl Read for Source {
    type Error = !;
    type Metadata = ();

    fn poll_read<'v, B: BufMut + ?Sized>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        _: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        Poll::Pending
    }
}

impl ReadChunk for Source {
    type Chunk = Bytes;

    fn poll_read_chunk<'v>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        _: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        Poll::Pending
    }
}

/// The access of a [`Source`], which nothing else holds.
pub(super) struct Silent {
    gate: DirectAccess<()>,
    source: Source,
}

struct AsSource;

impl ViewProjection<Lent<Direct<()>>> for AsSource {
    type State = Source;
    type Family = Source;

    fn project<'v>(
        _: ViewLoan<'v, Direct<()>>,
        source: &'v mut Source,
    ) -> BorrowedReceiver<'v, Source>
    where
        Lent<Direct<()>>: 'v,
        Source: 'v,
    {
        BorrowedReceiver(Pin::new(source))
    }
}

impl ProvideAccess for Silent {
    type AccessFamily = Source;
    type Lentness = AtHand;

    fn access_plan<'a>(&'a mut self) -> impl AccessPlan<'a, Family = Source, Lentness = AtHand> {
        project_access::<_, AsSource>(&mut self.gate, &mut self.source)
    }
}

#[test]
fn a_waiting_end_of_a_request_with_semantics_is_not_disturbed() {
    let mut case = Case::new(Role::Client);
    let (stream, peer) = case.open_undecided(case.shared.clone());
    let mut reader = stream.receive;
    let mut receiver = reader
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    assert!(poll(receiver.receive_item_unpin()).is_pending());
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    {
        let mut read = pin!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        );
        let mut cx = Context::from_waker(&waker);
        assert!(read.as_mut().poll(&mut cx).is_pending());
        case.receive_datagram();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        assert!(read.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(peer.send.stopped(), None);
}
