//! A sending end that takes octets as the test says, and writers on it.
use alloc::rc::Rc;
use core::{
    cell::{Cell, RefCell},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use bytes::Buf;
use hatate_wire::{Role, error_code::ErrorCode};
use nitori_call::{Receiver as _, family_receiver};
use nitori_codec::EncodeInto as _;
use nitori_io::WriteSegment;

use super::*;
use crate::{
    ConnectionDriver, LayerChoices, Server,
    quic::{
        BidirectionalStream, FinishSending, LayerEnd, QuicLayer, ResetStream, StreamId,
        StreamIdentity,
    },
    request_stream::tests::written::response,
    test_support::{
        MemoryLayer, MemoryLayerError, MemoryLayerFuture, MemoryWriteError, memory_layers,
    },
};

/// How the sending end takes what is written to it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Script {
    /// It waits before each write.
    pub(super) waits: bool,
    /// The most octets that one write takes.
    pub(super) step: usize,
    /// The octets it takes before `then`.
    pub(super) room: usize,
    pub(super) then: Then,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Then {
    /// A write takes nothing, and says so.
    TakesNothing,
    /// A write fails as on a stream that the peer stopped.
    Stopped,
    /// A write takes octets, and unwinds.
    Unwinds,
}

impl Script {
    /// It takes everything at once.
    pub(super) const ALL: Self = Self {
        waits: false,
        step: usize::MAX,
        room: usize::MAX,
        then: Then::TakesNothing,
    };

    pub(super) const fn until(room: usize, then: Then) -> Self {
        Self {
            room,
            then,
            ..Self::ALL
        }
    }
}

pub(super) const STOPPED: MemoryWriteError = MemoryWriteError::Stopped {
    code: ErrorCode::H3_REQUEST_REJECTED,
};

pub(super) struct ScriptedStream {
    inner: MemorySendStream,
    /// It has waited before the write to come.
    waited: bool,
    script: Rc<Cell<Script>>,
    resets: Rc<Cell<usize>>,
}

family_receiver!(impl [] for ScriptedStream);

impl nitori_io::Write<()> for ScriptedStream {
    type Error = MemoryWriteError;
    type Report = ();

    fn poll_write<'visit, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, MemoryWriteError>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        let mut script = this.script.get();
        if script.waits && !core::mem::replace(&mut this.waited, true) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        this.waited = false;
        let unwinds = script.room == 0 && matches!(script.then, Then::Unwinds);
        let room = match (script.room, script.then) {
            (0, Then::TakesNothing) => return Poll::Ready(Ok(None)),
            (0, Then::Stopped) => return Poll::Ready(Err(STOPPED)),
            (0, Then::Unwinds) => usize::MAX,
            (room, _) => room,
        };
        let count = input.chunk().len().min(script.step).min(room);
        let mut part = &input.chunk()[..count];
        let written = <MemorySendStream as nitori_io::Write<()>>::poll_write(
            pin!(Pin::new(&mut this.inner).view()),
            cx,
            &mut part,
            options,
        );
        assert!(!unwinds, "the stream unwinds");
        if let Poll::Ready(Ok(Some(segment))) = &written {
            input.advance(segment.count.get());
            script.room -= segment.count.get();
            this.script.set(script);
        }
        written
    }
}

impl nitori_sync::IsExclusive for ScriptedStream {
    fn is_exclusive(&self) -> bool {
        self.inner.is_exclusive()
    }
}

impl StreamIdentity for ScriptedStream {
    fn stream_id(&self) -> StreamId {
        self.inner.stream_id()
    }
}

impl FinishSending for ScriptedStream {
    type Error = MemoryWriteError;

    fn finish(&mut self) -> Result<(), MemoryWriteError> {
        self.inner.finish()
    }
}

impl ResetStream for ScriptedStream {
    fn reset(&mut self, code: ErrorCode) {
        self.resets.update(|resets| resets + 1);
        self.inner.reset(code);
    }
}

/// The in-memory layer, whose streams are opened by the test.
#[derive(Clone)]
pub(super) struct ScriptedLayer(MemoryLayer);

type Opened = BidirectionalStream<MemoryReceiveStream, ScriptedStream>;
type Opens<'a, T> = MemoryLayerFuture<'a, Result<T, MemoryLayerError>>;

impl QuicLayer for ScriptedLayer {
    type Error = MemoryLayerError;
    type DefaultShare = nitori_sync::LocalShare;
    type ReceiveStream = MemoryReceiveStream;
    type SendStream = ScriptedStream;
    type AcceptUnidirectional<'a> = Opens<'a, MemoryReceiveStream>;
    type OpenUnidirectional<'a> = Opens<'a, ScriptedStream>;
    type AcceptBidirectional<'a> = Opens<'a, Opened>;
    type OpenBidirectional<'a> = Opens<'a, Opened>;
    type Ended<'a> = MemoryLayerFuture<'a, LayerEnd>;

    fn accept_unidirectional(&self) -> Opens<'_, MemoryReceiveStream> {
        unreachable!("the connection is not polled")
    }
    fn open_unidirectional(&self) -> Opens<'_, ScriptedStream> {
        unreachable!("the connection is not polled")
    }
    fn accept_bidirectional(&self) -> Opens<'_, Opened> {
        unreachable!("the connection is not polled")
    }
    fn open_bidirectional(&self) -> Opens<'_, Opened> {
        unreachable!("the connection is not polled")
    }
    fn close(&self, code: ErrorCode) {
        self.0.close(code);
    }
    fn ended(&self) -> Self::Ended<'_> {
        self.0.ended()
    }
}

pub(super) type ScriptedConnection = Rc<RefCell<ConnectionDriver<LayerChoices<ScriptedLayer>>>>;

/// A writer of a server on a [`ScriptedStream`].
pub(super) struct Scripted {
    pub(super) writer: HttpSend<ScriptedConnection, Server>,
    pub(super) peer: MemoryReceiveStream,
    pub(super) script: Rc<Cell<Script>>,
    /// How often the stream was reset, also when that changed nothing.
    pub(super) resets: Rc<Cell<usize>>,
}

/// A sending end on which nothing was written, and its connection.
pub(super) struct Opening {
    pub(super) shared: ScriptedConnection,
    pub(super) stream: ScriptedStream,
    pub(super) peer: MemoryReceiveStream,
    pub(super) script: Rc<Cell<Script>>,
    pub(super) resets: Rc<Cell<usize>>,
}

pub(super) fn opening(script: Script) -> Opening {
    opening_with_limit(script, None)
}

pub(super) fn opening_with_limit(script: Script, limit: Option<usize>) -> Opening {
    let (own, peer) = memory_layers();
    let shared = Rc::new(RefCell::new(
        ConnectionDriver::<LayerChoices<ScriptedLayer>>::new(
            ScriptedLayer(own.clone()),
            Role::Server,
        ),
    ));
    if let Some(limit) = limit {
        own.limit_next_write(limit);
    }
    let stream = own.open_bidirectional();
    let raw = peer.accept_bidirectional().expect("the stream is opened");
    let script = Rc::new(Cell::new(script));
    let resets = Rc::default();
    let send = ScriptedStream {
        inner: stream.send,
        waited: false,
        script: script.clone(),
        resets: Rc::clone(&resets),
    };
    Opening {
        shared,
        stream: send,
        peer: raw.receive,
        script,
        resets,
    }
}

/// A writer that wrote nothing.
pub(super) fn scripted(script: Script) -> Scripted {
    let Opening {
        shared,
        stream,
        peer,
        script,
        resets,
    } = opening(script);
    Scripted {
        writer: HttpSend::new(shared, stream, RequestRecord::new()),
        peer,
        script,
        resets,
    }
}

/// A writer that wrote the head of a response, and is on a stream that takes
/// what follows as `script` says.
pub(super) fn after_head(script: Script) -> Scripted {
    let mut scripted = scripted(Script::ALL);
    scripted
        .writer
        .0
        .0
        .request
        .set(&iku_semantics::method::Method::GET);
    let (written, _) =
        until_ready(HeadersFrame(response(200, &[])).encode_into(&mut scripted.writer));
    written.unwrap();
    scripted.peer.read_available();
    scripted.script.set(script);
    scripted
}

/// The same on a stream that waits before each write, and takes at most
/// `step` octets with it.
pub(super) fn trickling(step: usize) -> Scripted {
    after_head(Script {
        waits: true,
        step,
        ..Script::ALL
    })
}

impl Scripted {
    /// The stream fails once it took `room` octets more.
    pub(super) fn stop_after(script: &Cell<Script>, room: usize) {
        script.set(Script {
            room,
            then: Then::Stopped,
            ..script.get()
        });
    }

    /// The stream takes everything again.
    pub(super) fn go_on(script: &Cell<Script>) {
        script.set(Script {
            room: usize::MAX,
            ..script.get()
        });
    }
}

/// Polls `future` until it is ready: its output, and how many polls were
/// pending.
pub(super) fn until_ready<F: Future>(future: F) -> (F::Output, usize) {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for pending in 0..1000 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return (output, pending);
        }
    }
    panic!("the future is stuck")
}

pub(super) fn ready<F: Future>(future: F) -> F::Output {
    until_ready(future).0
}
