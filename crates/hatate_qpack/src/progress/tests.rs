use super::{Progress, TrackProgress};
use bytes::{Buf, BufMut};
use core::{
    cell::Cell,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use nitori_call::{Direct, Receiver, family_receiver};
use nitori_io::{
    ChunkResult, ChunkSegment, Filled, LentBuffer, LentOutcome, LentSegment, Min, ReadResult,
    ReadSegment, WriteLentResult, WriteResult, WriteSegment, prelude::*,
};

struct Tracker<'a>(&'a Cell<usize>);

impl TrackProgress for Tracker<'_> {
    fn progressed(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reset;

const TWO: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1);

fn context() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

#[test]
fn read_tracks_one_event_for_a_nonempty_segment() {
    let events = Cell::new(0);
    let mut tracker = Tracker(&events);
    let mut source = Progress::borrowing(&b"ab"[..], &mut tracker);
    let mut cx = context();

    assert_eq!(
        Pin::new(&mut source).poll_read(&mut cx, &mut &mut [0u8; 0][..]),
        Poll::Ready(Ok(None))
    );
    assert_eq!(events.get(), 0);

    let mut output = [0; 2];
    assert_eq!(
        Pin::new(&mut source).poll_read(&mut cx, &mut &mut output[..]),
        Poll::Ready(Ok(Some(ReadSegment {
            count: TWO,
            metadata: ()
        }))),
    );
    assert_eq!(&output, b"ab");
    assert_eq!(events.get(), 1);

    assert_eq!(
        Pin::new(&mut source).poll_read(&mut cx, &mut &mut output[..]),
        Poll::Ready(Ok(None))
    );
    assert_eq!(events.get(), 1);
}

#[test]
fn read_chunk_tracks_one_event_for_a_nonempty_chunk() {
    let events = Cell::new(0);
    let mut tracker = Tracker(&events);
    let mut source = Progress::borrowing(&b"ab"[..], &mut tracker);
    let mut cx = context();

    assert_eq!(
        Pin::new(&mut source).poll_read_chunk(&mut cx, TWO),
        Poll::Ready(Ok(Some(ChunkSegment {
            chunk: &b"ab"[..],
            metadata: ()
        }))),
    );
    assert_eq!(events.get(), 1);

    assert_eq!(
        Pin::new(&mut source).poll_read_chunk(&mut cx, TWO),
        Poll::Ready(Ok(None))
    );
    assert_eq!(events.get(), 1);
}

#[test]
fn skip_tracks_one_event_for_a_nonzero_count() {
    let events = Cell::new(0);
    let mut tracker = Tracker(&events);
    let mut source = Progress::borrowing(&b"ab"[..], &mut tracker);

    assert_eq!(source.sync_skip_unpin(0u8), Ok(Some(0)));
    assert_eq!(events.get(), 0);
    assert_eq!(source.sync_skip_unpin(2u64), Ok(Some(2)));
    assert_eq!(events.get(), 1);
    assert_eq!(source.sync_skip_unpin(2usize), Ok(None));
    assert_eq!(events.get(), 1);
}

fn poll_at_end<S: Receiver + Unpin>(
    source: &mut S,
) -> Poll<Result<bool, <S::Family as AtEnd>::RemainderError>>
where
    S::Family: AtEnd,
{
    S::Family::poll_at_end(pin!(Pin::new(source).view()), &mut context())
}

type RemainingLen<F> = Result<<F as ExactLen>::Length, <F as AtEnd>::RemainderError>;

fn poll_remaining_len<S: Receiver + Unpin>(source: &mut S) -> Poll<RemainingLen<S::Family>>
where
    S::Family: ExactLen,
{
    S::Family::poll_remaining_len(pin!(Pin::new(source).view()), &mut context())
}

#[test]
fn at_end_never_tracks_progress() {
    let events = Cell::new(0);
    let mut tracker = Tracker(&events);

    for (bytes, expected) in [(&b"ab"[..], false), (&b""[..], true)] {
        let mut source = Progress::borrowing(bytes, &mut tracker);
        assert_eq!(poll_at_end(&mut source), Poll::Ready(Ok(expected)));
        assert_eq!(events.get(), 0);
    }

    let mut source = Progress::borrowing(FailingSource, &mut tracker);
    assert_eq!(poll_at_end(&mut source), Poll::Ready(Err(Reset)));
    assert_eq!(events.get(), 0);
}

#[test]
fn exact_len_never_tracks_progress() {
    let events = Cell::new(0);
    let mut tracker = Tracker(&events);

    for bytes in [&b"ab"[..], &b""[..]] {
        let mut source = Progress::borrowing(bytes, &mut tracker);
        assert_eq!(
            poll_remaining_len(&mut source),
            Poll::Ready(Ok(bytes.len()))
        );
        assert_eq!(events.get(), 0);
    }

    let mut source = Progress::borrowing(FailingSource, &mut tracker);
    assert_eq!(poll_remaining_len(&mut source), Poll::Ready(Err(Reset)));
    assert_eq!(events.get(), 0);
}

#[test]
fn read_errors_are_forwarded_without_tracking() {
    let events = Cell::new(0);
    let mut tracker = Tracker(&events);
    let mut source = Progress::borrowing(FailingSource, &mut tracker);
    let mut cx = context();

    assert_eq!(
        Pin::new(&mut source).poll_read(&mut cx, &mut &mut [0; 2][..]),
        Poll::Ready(Err(Reset))
    );
    assert_eq!(
        Pin::new(&mut source).poll_read(&mut cx, &mut &mut [0u8; 0][..]),
        Poll::Ready(Err(Reset))
    );
    assert_eq!(events.get(), 0);
    assert_eq!(
        Pin::new(&mut source).poll_read_chunk(&mut cx, TWO),
        Poll::Ready(Err(Reset))
    );
    assert_eq!(events.get(), 0);
    assert_eq!(source.sync_skip_unpin(2usize), Err(Reset));
    assert_eq!(source.sync_skip_unpin(0usize), Err(Reset));
    assert_eq!(events.get(), 0);
}

#[test]
fn write_tracks_one_event_for_the_accepted_prefix() {
    let events = Cell::new(0);
    let mut tracker = Tracker(&events);
    let mut output = [0; 2];
    let mut sink = Progress::borrowing(&mut output[..], &mut tracker);
    let mut cx = context();

    assert_eq!(
        Pin::new(&mut sink).poll_write(&mut cx, &mut &b""[..], &()),
        Poll::Ready(Ok(None))
    );
    assert_eq!(events.get(), 0);

    let mut input = &b"abc"[..];
    assert_eq!(
        Pin::new(&mut sink).poll_write(&mut cx, &mut input, &()),
        Poll::Ready(Ok(Some(WriteSegment {
            count: TWO,
            report: ()
        }))),
    );
    assert_eq!(input, b"c");
    assert_eq!(events.get(), 1);
    assert_eq!(
        Pin::new(&mut sink).poll_write(&mut cx, &mut input, &()),
        Poll::Ready(Ok(None))
    );
    assert_eq!(input, b"c");
    assert_eq!(events.get(), 1);
    assert_eq!(&output, b"ab");
}

#[test]
fn write_lent_tracks_only_kept_bytes() {
    let events = Cell::new(0);
    let mut tracker = Tracker(&events);
    let mut output = [0; 2];
    let mut sink = Progress::borrowing(&mut output[..], &mut tracker);
    let mut cx = context();

    assert_eq!(
        Pin::new(&mut sink).poll_write_lent(&mut cx, TWO, |_| Ok::<_, ()>(Filled {
            value: "empty",
            options: ()
        })),
        Poll::Ready(Ok(Some(LentOutcome::NotKept("empty")))),
    );
    assert_eq!(events.get(), 0);

    assert_eq!(
        Pin::new(&mut sink).poll_write_lent(&mut cx, TWO, |loan| {
            loan.buffer().put_slice(b"xy");
            Err::<Filled<(), ()>, _>("abandoned")
        }),
        Poll::Ready(Ok(Some(LentOutcome::GaveUp("abandoned")))),
    );
    assert_eq!(events.get(), 0);

    assert_eq!(
        Pin::new(&mut sink).poll_write_lent(&mut cx, TWO, |loan| {
            loan.buffer().put_slice(b"ab");
            Ok::<_, ()>(Filled {
                value: "filled",
                options: (),
            })
        }),
        Poll::Ready(Ok(Some(LentOutcome::Kept(LentSegment {
            count: TWO,
            report: (),
            value: "filled"
        })))),
    );
    assert_eq!(events.get(), 1);

    assert_eq!(
        Pin::new(&mut sink)
            .poll_write_lent::<(), (), _>(&mut cx, TWO, |_| panic!("full sink lent bytes")),
        Poll::Ready(Ok(None)),
    );
    assert_eq!(events.get(), 1);
    assert_eq!(&output, b"ab");
}

#[test]
fn write_errors_are_forwarded_without_tracking() {
    let events = Cell::new(0);
    let mut tracker = Tracker(&events);
    let mut sink = Progress::borrowing(FailingSink, &mut tracker);
    let mut cx = context();

    let mut input = &b"ab"[..];
    assert_eq!(
        Pin::new(&mut sink).poll_write(&mut cx, &mut input, &()),
        Poll::Ready(Err(Reset))
    );
    assert_eq!(input, b"ab");
    assert_eq!(
        Pin::new(&mut sink).poll_write(&mut cx, &mut &b""[..], &()),
        Poll::Ready(Err(Reset))
    );
    assert_eq!(events.get(), 0);
    assert_eq!(
        Pin::new(&mut sink)
            .poll_write_lent::<(), (), _>(&mut cx, TWO, |_| panic!("failed sink lent bytes")),
        Poll::Ready(Err(Reset)),
    );
    assert_eq!(events.get(), 0);
}

#[test]
fn dropping_a_pending_read_keeps_progress_already_reported() {
    let events = Cell::new(0);
    let tracker: &mut dyn TrackProgress = &mut Tracker(&events);
    let mut source = Progress::borrowing(PauseAtEnd(&b"ab"[..]), tracker);

    {
        let mut read = pin!(source.read_array_unpin::<3>());
        assert!(read.as_mut().poll(&mut context()).is_pending());
        assert_eq!(events.get(), 1);
    }

    assert_eq!(events.get(), 1);
}

struct FailingSource;
family_receiver!(impl [] for FailingSource);

impl Read for FailingSource {
    type Error = Reset;
    type Metadata = ();

    fn poll_read<'v, B: BufMut + ?Sized>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        _: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        Poll::Ready(Err(Reset))
    }
}

impl ReadChunk for FailingSource {
    type Chunk = &'static [u8];

    fn poll_read_chunk<'v>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        _: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        Poll::Ready(Err(Reset))
    }
}

impl Skip for FailingSource {
    type Count = usize;

    fn poll_skip<'v, M: Min<usize, Output = usize> + Clone>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        _: M,
    ) -> Poll<Result<Option<usize>, Reset>>
    where
        Self: 'v,
    {
        Poll::Ready(Err(Reset))
    }
}

impl AtEnd for FailingSource {
    type RemainderError = Reset;

    fn poll_at_end<'v>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<bool, Reset>>
    where
        Self: 'v,
    {
        Poll::Ready(Err(Reset))
    }
}

impl ExactLen for FailingSource {
    type Length = usize;

    fn poll_remaining_len<'v>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<usize, Reset>>
    where
        Self: 'v,
    {
        Poll::Ready(Err(Reset))
    }
}

struct FailingSink;
family_receiver!(impl [] for FailingSink);

impl Write<()> for FailingSink {
    type Error = Reset;
    type Report = ();

    fn poll_write<'v, B: Buf + ?Sized>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        _: &mut B,
        _: &(),
    ) -> Poll<WriteResult<Self, ()>>
    where
        Self: 'v,
    {
        Poll::Ready(Err(Reset))
    }
}

impl WriteLent<()> for FailingSink {
    type Buffer<'l> = &'l mut [u8];

    fn poll_write_lent<'v, T, A, Fill>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        _: NonZeroUsize,
        _: Fill,
    ) -> Poll<WriteLentResult<Self, (), T, A>>
    where
        Self: 'v,
        Fill: for<'l> FnOnce(&mut LentBuffer<Self::Buffer<'l>>) -> Result<Filled<T, ()>, A>,
    {
        Poll::Ready(Err(Reset))
    }
}

struct PauseAtEnd(&'static [u8]);
family_receiver!(impl [] for PauseAtEnd);

impl Read for PauseAtEnd {
    type Error = !;
    type Metadata = ();

    fn poll_read<'v, B: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        output: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        let source = &mut host.get_pin_mut().get_mut().0;
        if source.is_empty() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        <Direct<&[u8]> as Read>::poll_read(pin!(Pin::new(source).view()), cx, output)
    }
}

struct PartialTransfer;
family_receiver!(impl [] for PartialTransfer);

impl Read for PartialTransfer {
    type Error = !;
    type Metadata = ();

    fn poll_read<'v, B: BufMut + ?Sized>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        output: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        output.put_u8(1);
        panic!("after reading")
    }
}

impl Write<()> for PartialTransfer {
    type Error = !;
    type Report = ();

    fn poll_write<'v, B: Buf + ?Sized>(
        _: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        input: &mut B,
        _: &(),
    ) -> Poll<WriteResult<Self, ()>>
    where
        Self: 'v,
    {
        input.advance(1);
        panic!("after writing")
    }
}

#[test]
fn unwinding_polls_leave_the_instruction_interrupted() {
    extern crate std;
    use crate::instruction::InstructionProgress::{Boundary, Inside};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut progress = Boundary;
    let mut output = [0; 2];
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let mut source = Progress::borrowing(PartialTransfer, &mut progress);
            let _ = Pin::new(&mut source).poll_read(&mut context(), &mut &mut output[..]);
        }))
        .is_err()
    );
    assert_eq!(output, [1, 0]);
    assert!(matches!(progress, Inside));

    let mut progress = Boundary;
    let mut input = &b"ab"[..];
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let mut sink = Progress::borrowing(PartialTransfer, &mut progress);
            let _ = Pin::new(&mut sink).poll_write(&mut context(), &mut input, &());
        }))
        .is_err()
    );
    assert_eq!(input, b"b");
    assert!(matches!(progress, Inside));
}
