//! The receiver the receiver-layer tests hold by pin, and the script runner
//! they share: the same script on the call layer and on every way of holding
//! a receiver.
use core::{
    borrow::BorrowMut,
    fmt::Debug,
    marker::PhantomPinned,
    pin::Pin,
    task::{Context, Poll},
};
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::payload::{DecodePayloadValue, FramePayload, PayloadLimit},
    test_support::{RecordedSlice, RecordedSliceError},
};
use nitori_call::{AccessMode, AccessOperation, BorrowedReceiver, Receiver, ReceiverAccess};
use nitori_codec::{DecodeOn, Poison, PoisonState};
use nitori_io::{AtEnd, ExactLen, Read, ReadChunk, Skip, prelude::*};

/// A receiver that is not Unpin: at most three bytes per read or skip. It
/// wraps a [`RecordedSlice`], so it keeps the record of the values read from
/// it, and limits what the slice gives.
pub struct Fixed<'a> {
    inner: RecordedSlice<'a>,
    _pinned: PhantomPinned,
}

impl<'a> Fixed<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self {
            inner: RecordedSlice::new(input),
            _pinned: PhantomPinned,
        }
    }
    pub fn rest(&self) -> &'a [u8] {
        self.inner.rest()
    }
}

/// Runs `with` on the view of the wrapped slice of a pinned `Fixed`.
fn with_inner<'a, R>(
    host: Pin<&mut BorrowedReceiver<'_, Fixed<'a>>>,
    with: impl FnOnce(Pin<&mut BorrowedReceiver<'_, RecordedSlice<'a>>>) -> R,
) -> R {
    // SAFETY: only the `inner` slice, which is Unpin, is borrowed out of the
    // pinned receiver; the receiver itself is never moved.
    let this = unsafe { host.get_pin_mut().get_unchecked_mut() };
    let mut view = Receiver::view(Pin::new(&mut this.inner));
    with(Pin::new(&mut view))
}

nitori_call::family_receiver!(impl ['a] for Fixed<'a>);

impl Poison for Fixed<'_> {
    fn visit_poison_state<'v, R>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        visit: impl FnOnce(&mut PoisonState) -> R,
    ) -> R
    where
        Self: 'v,
    {
        with_inner(view, |inner| {
            RecordedSlice::visit_poison_state(inner, visit)
        })
    }
}

impl Read for Fixed<'_> {
    type Error = RecordedSliceError;
    type Metadata = ();
    fn poll_read<'visit, B: bytes::BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        dst: &mut B,
    ) -> Poll<Result<Option<nitori_io::ReadSegment<()>>, Self::Error>>
    where
        Self: 'visit,
    {
        with_inner(host, |inner| {
            <RecordedSlice as Read>::poll_read(inner, cx, &mut bytes::BufMut::limit(&mut *dst, 3))
        })
    }
}

/// Hands out chunks like it reads: at most three bytes.
impl<'a> ReadChunk for Fixed<'a> {
    type Chunk = &'a [u8];
    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: core::num::NonZeroUsize,
    ) -> Poll<Result<Option<nitori_io::ChunkSegment<&'a [u8], ()>>, Self::Error>>
    where
        Self: 'visit,
    {
        let maximum = maximum.min(core::num::NonZeroUsize::new(3).unwrap());
        with_inner(host, |inner| {
            <RecordedSlice as ReadChunk>::poll_read_chunk(inner, cx, maximum)
        })
    }
}

impl Skip for Fixed<'_> {
    type Count = usize;
    fn poll_skip<'visit, M: nitori_io::Min<usize, Output = usize> + Clone>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'visit,
    {
        let allowed = nitori_io::Min::min(maximum, 3usize);
        with_inner(host, |inner| RecordedSlice::poll_skip(inner, cx, allowed))
    }
}

impl AtEnd for Fixed<'_> {
    type RemainderError = RecordedSliceError;
    fn poll_at_end<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, RecordedSliceError>>
    where
        Self: 'visit,
    {
        with_inner(host, |inner| RecordedSlice::poll_at_end(inner, cx))
    }
}

impl ExactLen for Fixed<'_> {
    type Length = usize;
    fn poll_remaining_len<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<usize, RecordedSliceError>>
    where
        Self: 'visit,
    {
        with_inner(host, |inner| RecordedSlice::poll_remaining_len(inner, cx))
    }
}

pub type Outcome = (Vec<String>, Option<Vec<u8>>);

/// The bytes the access `$io` has left, up to 1000, or `None` if the source
/// refuses the read because a value was dropped or failed midway on it
/// (any other failure is a test failure). Use inside an async block.
#[allow(unused_macros)]
macro_rules! leftover {
    ($io:expr) => {
        match $crate::common::read_some(&mut $io, 1000).await {
            Ok(bytes) => Some(bytes),
            Err(::hatate_wire::test_support::RecordedSliceError::Refused { .. }) => None,
            Err(error) => panic!("the source failed: {error:?}"),
        }
    };
}

/// Runs a script on every layer and every way of holding a receiver, and
/// checks that all agree with the call layer on a slice. The call-layer
/// function ends with the bytes the access has left (if the stream was
/// given back); the receiver-layer function gives the access back.
#[allow(unused_macros)]
macro_rules! agree {
    ($sync:ident, $suspended:ident, $recv:ident, $input:expr $(, $arg:expr)*) => {{
        let input: &[u8] = $input;
        let mut slice = ::hatate_wire::test_support::RecordedSlice::new(input);
        let expected: $crate::common::receiver_layer::Outcome = slice.$sync($($arg),*);
        let mut host = ::hatate_wire::test_support::RecordedSlice::dribbling(input, 1);
        let (dribbled, _) = $crate::common::run(host.$suspended($($arg),*));
        assert_eq!(dribbled, expected, "call layer, suspended");
        let check = |way: &str, got: $crate::common::receiver_layer::Outcome| {
            assert_eq!(got.0, expected.0, "{way}");
            if expected.1.is_some() {
                assert_eq!(got.1, expected.1, "{way}");
            }
        };
        let (log, io) = $recv(::hatate_wire::test_support::RecordedSlice::dribbling(input, 1) $(, $arg)*);
        check("by value", (log, io.map(|io| io.rest().to_vec())));
        let (log, io) = $recv(::hatate_wire::test_support::RecordedSlice::new(input) $(, $arg)*);
        check("a slice by value", (log, io.map(|io| io.rest().to_vec())));
        let mut borrowed = ::hatate_wire::test_support::RecordedSlice::new(input);
        let (log, _) = $recv(&mut borrowed $(, $arg)*);

        check("borrowed", (log, Some(borrowed.rest().to_vec())));
        let (log, io) = $recv(Box::pin($crate::common::receiver_layer::Fixed::new(input)) $(, $arg)*);
        check("pinned in a box", (log, io.map(|io| io.rest().to_vec())));
        let mut pinned = ::core::pin::pin!($crate::common::receiver_layer::Fixed::new(input));
        let (log, _) = $recv(pinned.as_mut() $(, $arg)*);

        check("pinned on the stack", (log, Some(pinned.rest().to_vec())));
        expected
    }};
}

#[allow(unused_macros)]
macro_rules! aw {
    ($step:expr) => {
        $step.await
    };
}
#[allow(unused_macros)]
macro_rules! ru {
    ($step:expr) => {
        $crate::common::run($step).0
    };
}

/// Whether a step ended the stream (end or failure), and how, as text.
pub fn step_text<T, E: ErrorCodeOf<ErrorCode> + Debug>(
    result: Result<Option<T>, E>,
) -> (bool, String) {
    match result {
        Ok(Some(_)) => (false, "frame".to_string()),
        Ok(None) => (true, "end".to_string()),
        Err(error) => (true, format!("error {:?} {error:?}", error.error_code())),
    }
}

pub struct PayloadOctet(Option<u8>);

impl<A: ReceiverAccess<Family: Read<Metadata = ()>>> DecodeOn<A> for PayloadOctet {
    type Error = <A::Family as Read>::Error;

    async fn decode_on(io: &mut A) -> Result<Self, Self::Error> {
        let mut byte = [0];
        let segment = io.read(&mut byte.as_mut_slice()).await?;
        Ok(Self(segment.map(|_| byte[0])))
    }
}

/// Reads at most `take` bytes from a frame payload, stopping at its end.
pub async fn read_payload<S, B, How: AccessMode, E>(
    payload: &mut FramePayload<S, B>,
    take: usize,
) -> Result<Vec<u8>, E>
where
    B: BorrowMut<PayloadLimit>,
    for<'a> DecodePayloadValue<'a, PayloadOctet>:
        AccessOperation<S, How, Output = Result<PayloadOctet, E>>,
{
    let mut bytes = Vec::new();
    for _ in 0..take {
        let PayloadOctet(Some(byte)) = payload.decode::<PayloadOctet, How>().await? else {
            break;
        };
        bytes.push(byte);
    }
    Ok(bytes)
}

/// From the current frame of `$stream`: its type and at most `$take` payload
/// bytes, then the next frame (`$known` skips reserved and unknown), until
/// `$stop` frames were seen or the stream ended or failed; the step after
/// that is logged once more.
#[allow(unused_macros)]
macro_rules! walk_stream {
    ($w:ident, $stream:ident, $log:ident, $take:expr, $known:expr, $stop:expr) => {{
        let mut seen = 0usize;
        loop {
            {
                let mut frame = $stream.frame();
                let payload = $w!($crate::common::receiver_layer::read_payload(
                    frame.payload(),
                    $take
                ))
                .map_err(|error| format!("payload error {:?}", error.error_code()));
                $log.push(format!(
                    "{:?} {:?}",
                    $crate::common::ty(frame.frame_type()),
                    payload
                ));
            }
            seen += 1;
            if seen >= $stop {
                break;
            }
            let (over, text) = if $known {
                $crate::common::receiver_layer::step_text($w!($stream.next_known_frame()))
            } else {
                $crate::common::receiver_layer::step_text($w!($stream.next_frame()))
            };
            if over {
                $log.push(text);
                let (_, again) =
                    $crate::common::receiver_layer::step_text($w!($stream.next_frame()));
                $log.push(format!("again: {again}"));
                break;
            }
        }
    }};
}
