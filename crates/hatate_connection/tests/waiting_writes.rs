//! Writes of DATA that wait for the application, not for the stream: for the
//! length of the payload, or for its octets. The end of the connection wakes
//! them, and they fail with it.
mod common;

use nitori_codec::EncodeInto as _;
use std::{
    cell::Cell,
    fmt::Debug,
    future::Future,
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::{BufMut, Bytes};
use common::{
    Counting, Played, Reader, Writer, counting, played, poll_once, request_headers, woken,
};
use hatate_connection::{
    Client, Data, HeadersFrame, HttpSendEnd, HttpSendSource, HttpSendView, LendHttpSend,
    RequestStreamWriter, SendEnd, WriteRequestStreamError,
    driver_declarations::LocalSide,
    error::ConnectionEnd,
    quic::{BidirectionalStream, QuicLayer as _},
    test_support::{MemoryWriteError, closed_by_peer},
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::method::Method;
use nitori_call::{
    AccessPlan, AtHand, BorrowedReceiver, CallSlot, Direct, DirectAccess, Lent, ProvideAccess,
    ViewLoan, ViewProjection, project_access,
};
use nitori_codec::{EncodeOn, host::EncodeOperation, payload::Chunks};
use nitori_driver::need::Ref;
use nitori_io::{AtEnd, ChunkResult, ChunkSegment, ExactLen, Read, ReadChunk, ReadResult};

type WriteError = WriteRequestStreamError<MemoryWriteError>;

/// What a payload waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum For {
    /// Its length, before the frame begins.
    Length,
    /// Its octets, once the head of the frame is written.
    Octets,
}

const WAITS: [For; 2] = [For::Length, For::Octets];

/// A payload that waits until `come` is set, and wakes nothing. It encodes no
/// octets; [`Chunks`] of it encodes those of its source.
struct Held {
    gate: DirectAccess<()>,
    source: Source,
}

struct Source {
    waits: For,
    come: Rc<Cell<bool>>,
    octets: Bytes,
    /// Runs in the first poll that waits.
    meanwhile: Option<Box<dyn FnOnce()>>,
}

impl Held {
    fn new(waits: For) -> Self {
        Self {
            gate: DirectAccess(()),
            source: Source {
                waits,
                come: Rc::default(),
                octets: Bytes::new(),
                meanwhile: None,
            },
        }
    }

    fn octets(mut self, octets: &'static [u8]) -> Self {
        self.source.octets = Bytes::from_static(octets);
        self
    }

    fn meanwhile(mut self, run: impl FnOnce() + 'static) -> Self {
        self.source.meanwhile = Some(Box::new(run));
        self
    }
}

impl Source {
    fn poll(&mut self, asked: For) -> Poll<()> {
        if self.waits != asked || self.come.get() {
            return Poll::Ready(());
        }
        if let Some(run) = self.meanwhile.take() {
            run();
        }
        Poll::Pending
    }
}

nitori_call::family_receiver!(impl [] for Source);

impl AtEnd for Source {
    type RemainderError = !;

    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<bool, !>>
    where
        Self: 'v,
    {
        Poll::Ready(Ok(host.get_pin_mut().octets.is_empty()))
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
        let mut source = host.get_pin_mut();
        source.poll(For::Length).map(|()| Ok(source.octets.len()))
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
        unreachable!("it is read by the chunk")
    }
}

impl ReadChunk for Source {
    type Chunk = Bytes;

    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        let mut source = host.get_pin_mut();
        source.poll(For::Octets).map(|()| {
            let count = source.octets.len().min(maximum.get());
            Ok((count > 0).then(|| ChunkSegment {
                chunk: source.octets.split_to(count),
                metadata: (),
            }))
        })
    }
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

impl ProvideAccess for Held {
    type AccessFamily = Source;
    type Lentness = AtHand;

    fn access_plan<'a>(&'a mut self) -> impl AccessPlan<'a, Family = Source, Lentness = AtHand> {
        project_access::<_, AsSource>(&mut self.gate, &mut self.source)
    }
}

impl<'x, K> EncodeOn<&'x mut K> for Held {
    type Output = ();
    type Error = !;
    type EncodingOn = Pin<Box<dyn Future<Output = Result<(), !>>>>;

    fn encode_on(mut self, _: &'x mut K) -> Self::EncodingOn {
        Box::pin(std::future::poll_fn(move |_| {
            self.source.poll(For::Octets).map(Ok)
        }))
    }
}

/// How the connection ends.
#[derive(Clone, Copy, Debug)]
enum End {
    Closed,
    ClosedByPeer,
    DriverDropped,
    Panicked,
}

const ENDS: [End; 4] = [
    End::Closed,
    End::ClosedByPeer,
    End::DriverDropped,
    End::Panicked,
];

impl End {
    /// Ends the connection this way: what it then says of its end.
    fn of(self, mut played: Played) -> ConnectionEnd {
        let code = ErrorCode::H3_NO_ERROR;
        let end = match self {
            Self::Closed => {
                played.driver.close(code).unwrap();
                ConnectionEnd::Closed { code }
            }
            Self::ClosedByPeer => {
                played.peer.close(code);
                ConnectionEnd::LayerEnded {
                    end: closed_by_peer(code),
                }
            }
            Self::DriverDropped => return ConnectionEnd::DriverDropped,
            Self::Panicked => {
                let handle = played.driver.handle();
                let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle.lend_connection::<Ref<LocalSide>, (), _>(|_| panic!("in an operation"));
                }));
                assert!(panicked.is_err());
                ConnectionEnd::Panicked
            }
        };
        assert!(played.settle());
        end
    }
}

/// A client that wrote the head of a request.
fn requesting() -> (Played, Reader<Client>, Writer<Client>) {
    let mut played = played(Role::Client);
    played.settle();
    let handle = played.driver.handle();
    let Poll::Ready(Ok(BidirectionalStream { receive, mut send })) =
        poll_once(&mut pin!(handle.open_request()))
    else {
        panic!("the stream opens at once");
    };
    let head = request_headers(Method::POST, "/", &[]);
    let written = poll_once(&mut pin!(HeadersFrame(&head).encode_into(&mut send)));
    assert!(matches!(written, Poll::Ready(Ok(()))));
    (played, receive, send)
}

/// Polls `write`, which waits, once: the wakes of its task.
fn wait<F: Future>(write: Pin<&mut F>) -> Arc<Counting> {
    let (counter, waker) = counting();
    assert!(write.poll(&mut Context::from_waker(&waker)).is_pending());
    counter
}

/// The end of the connection wakes `write` once, which then fails with it.
fn fails_with_the_end<F>(played: Played, end: End, case: &str, write: F)
where
    F: Future<Output = Result<(), WriteError>>,
{
    let mut write = pin!(write);
    let first = wait(write.as_mut());
    let last = wait(write.as_mut());
    let end = end.of(played);
    assert_eq!(
        woken(&last),
        1,
        "{case}: the task that waited last is woken"
    );
    assert_eq!(woken(&first), 0, "{case}");
    let written = poll_once(&mut write);
    assert!(
        matches!(
            &written,
            Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { source }))
                if source.end == end
        ),
        "{case}: {written:?}"
    );
    assert_eq!(Arc::strong_count(&last), 1, "{case}: the waker is dropped");
}

/// A later write fails with the end as well.
fn later_fails(writer: &mut RequestStreamWriter<SendEnd<common::Shared, Client>>) {
    let later = poll_once(&mut pin!(Data(*b"late").encode_into(&mut *writer)));
    assert!(
        matches!(
            later,
            Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { .. }))
        ),
        "{later:?}"
    );
}

#[test]
fn a_write_that_waits_for_its_payload_fails_when_the_connection_ends() {
    for waits in WAITS {
        for end in ENDS {
            let case = format!("{waits:?}, {end:?}");
            let (played, _reader, mut writer) = requesting();
            let write = Data(Held::new(waits)).encode_into(&mut writer);
            fails_with_the_end(played, end, &case, write);
            later_fails(&mut writer);
        }
    }
}

/// What `write` waits for comes once the connection ended, and before it is
/// polled again: it fails with the end all the same.
fn fails_with_the_end_late<F, T, L, E>(
    played: Played,
    end: End,
    case: &str,
    come: &Cell<bool>,
    write: F,
) where
    F: Future<Output = Result<T, WriteRequestStreamError<MemoryWriteError, L, E>>>,
    T: Debug,
    L: Debug,
    E: Debug,
{
    let mut write = pin!(write);
    wait(write.as_mut());
    let end = end.of(played);
    come.set(true);
    let written = poll_once(&mut write);
    assert!(
        matches!(
            &written,
            Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { source }))
                if source.end == end
        ),
        "{case}: {written:?}"
    );
}

#[test]
fn a_payload_that_comes_after_the_end_of_the_connection_fails_with_it() {
    for waits in WAITS {
        for end in ENDS {
            let case = format!("{waits:?}, {end:?}");
            let (played, _reader, mut writer) = requesting();
            let source = Held::new(waits).octets(b"hello");
            let come = source.source.come.clone();
            let write = Data(Chunks {
                source,
                chunk_maximum: NonZeroUsize::MAX,
            })
            .encode_into(&mut writer);
            fails_with_the_end_late(played, end, &case, &come, write);
            later_fails(&mut writer);
        }
    }
}

#[test]
fn a_payload_that_ends_short_after_the_end_of_the_connection_fails_with_it() {
    for waits in WAITS {
        for end in ENDS {
            let case = format!("{waits:?}, {end:?}");
            let (played, _reader, mut writer) = requesting();
            // It has the length of the octets, and encodes none of them.
            let payload = Held::new(waits).octets(b"hello");
            let come = payload.source.come.clone();
            let write = Data(payload).encode_into(&mut writer);
            fails_with_the_end_late(played, end, &case, &come, write);
            later_fails(&mut writer);
        }
    }
}

#[test]
fn a_frame_that_waits_for_its_payload_fails_when_the_connection_ends() {
    for waits in WAITS {
        for end in ENDS {
            let case = format!("{waits:?}, {end:?}");
            let (played, _reader, mut writer) = requesting();
            let write = Data(Held::new(waits)).encode_into(&mut writer);
            fails_with_the_end(played, end, &case, write);
        }
    }
}

/// What `end` lends to one poll.
fn lend<E: HttpSendEnd>(
    end: &mut E,
) -> HttpSendView<'_, <E::Family as LendHttpSend>::Connection, <E::Family as LendHttpSend>::Role> {
    <E::Family as LendHttpSend>::http_send(Pin::new(end).view())
}

/// The operation that borrows the end anew on each poll.
#[test]
fn a_payload_on_the_lent_end_that_waits_fails_when_the_connection_ends() {
    for waits in WAITS {
        for end in ENDS {
            let case = format!("{waits:?}, {end:?}");
            let (played, _reader, writer) = requesting();
            let mut send = writer.into_inner();
            let mut data = Some(EncodeOperation::new(Data(Held::new(waits))));
            let mut call = pin!(CallSlot::<HttpSendSource<common::Shared, Client>, _>::new());
            let write = std::future::poll_fn(|cx| {
                let mut view = lend(&mut send);
                call.as_mut()
                    .poll_with(Pin::new(&mut view), cx, |_| data.take())
                    .map(|written| written.expect("the operation is started"))
            });
            fails_with_the_end(played, end, &case, write);
        }
    }
}

#[test]
fn a_payload_that_ends_the_connection_and_waits_fails_at_once() {
    for waits in WAITS {
        let (played, _reader, mut writer) = requesting();
        let payload = Held::new(waits).meanwhile(move || drop(played));
        let (counter, waker) = counting();
        let written =
            pin!(Data(payload).encode_into(&mut writer)).poll(&mut Context::from_waker(&waker));
        assert!(
            matches!(
                &written,
                Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { source }))
                    if source.end == ConnectionEnd::DriverDropped
            ),
            "{waits:?}: {written:?}"
        );
        drop(waker);
        assert_eq!(woken(&counter), 0, "{waits:?}");
        assert_eq!(Arc::strong_count(&counter), 1, "{waits:?}");
    }
}

#[test]
fn the_connection_drops_the_waker_of_a_write_that_is_over() {
    for waits in WAITS {
        for completes in [false, true] {
            let (played, _reader, mut writer) = requesting();
            let payload = Held::new(waits);
            let come = payload.source.come.clone();
            let counter = {
                let mut write = pin!(Data(payload).encode_into(&mut writer));
                let counter = wait(write.as_mut());
                assert_eq!(Arc::strong_count(&counter), 2, "the connection has it");
                if completes {
                    come.set(true);
                    assert!(matches!(poll_once(&mut write), Poll::Ready(Ok(()))));
                }
                counter
            };
            assert_eq!(Arc::strong_count(&counter), 1, "{waits:?}, {completes}");
            drop(played);
            assert_eq!(woken(&counter), 0, "{waits:?}, {completes}");
        }
    }
}

#[test]
fn the_connection_keeps_the_waker_of_each_stream_apart() {
    for waits in WAITS {
        let (played, _reader, mut writer) = requesting();
        let handle = played.driver.handle();
        let Poll::Ready(Ok(BidirectionalStream { mut send, .. })) =
            poll_once(&mut pin!(handle.open_request()))
        else {
            panic!("the stream opens at once");
        };
        let head = request_headers(Method::POST, "/", &[]);
        let written = poll_once(&mut pin!(HeadersFrame(&head).encode_into(&mut send)));
        assert!(matches!(written, Poll::Ready(Ok(()))));

        let mut dropped = Box::pin(Data(Held::new(waits)).encode_into(&mut writer));
        let mut stays = pin!(Data(Held::new(waits)).encode_into(&mut send));
        let (gone, kept) = (wait(dropped.as_mut()), wait(stays.as_mut()));
        drop(dropped);
        assert_eq!(Arc::strong_count(&gone), 1, "{waits:?}");
        assert_eq!(Arc::strong_count(&kept), 2, "{waits:?}");
        drop(played);
        assert_eq!((woken(&gone), woken(&kept)), (0, 1), "{waits:?}");
    }
}

/// No protocol part of this connection tracks the request stream, whose end
/// then drops nothing.
#[test]
fn the_waker_of_a_forgotten_write_stays_until_the_connection_ends() {
    for waits in WAITS {
        let (played, reader, mut writer) = requesting();
        let mut write = Box::pin(Data(Held::new(waits)).encode_into(&mut writer));
        let counter = wait(write.as_mut());
        std::mem::forget(write);
        drop((reader, writer));
        assert_eq!(Arc::strong_count(&counter), 2, "{waits:?}");
        drop(played);
        assert_eq!(woken(&counter), 1, "{waits:?}");
        assert_eq!(Arc::strong_count(&counter), 1, "{waits:?}");
    }
}
