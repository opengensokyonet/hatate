//! The components of the connection node: what is shared among its calls
//! and the nodes below it.
use alloc::{collections::VecDeque, vec::Vec};
use core::task::{Context, Poll, Waker};

use frunk_core::HList;
use hatate_wire::{
    Part, Role,
    error_code::ErrorCode,
    frame::{GoawayId, PushId},
    settings::set::{Settings, SettingsOf},
    stream::{FrameStream, kind::RequestStreamKind},
};
use iku_semantics::head::RequestHead;
use nitori_driver::id::Numbered;

use crate::{
    codeless::{Answered, StoppedOnDrop},
    error::{ConnectionEnd, ConnectionError, SendGoawayError},
    quic::{QuicLayer, SendStream as _, StreamId},
};

/// The setting types of this connection's list of parts.
pub type PeerSettingList = <HList![Part] as SettingsOf>::Settings;

#[derive(Numbered)]
pub struct QuicTag;

/// The layer of QUIC the connection runs on, and the role of this endpoint.
pub struct Quic<Y> {
    pub(crate) layer: Y,
    pub(crate) role: Role,
}

impl<Y> Numbered for Quic<Y> {
    type Number = <QuicTag as Numbered>::Number;
}

impl<Y> Quic<Y> {
    pub(crate) const fn new(layer: Y, role: Role) -> Self {
        Self { layer, role }
    }
}

/// Why the connection is closed: the failure that ended it, or the
/// application closing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CloseReason {
    /// A failure of the connection.
    Failure(ConnectionError),
    /// The application closed the connection with the code.
    Application(ErrorCode),
}

/// What ends the connection: the first reason to close it, and the call
/// waiting for one, and how the connection ended once the closing call has
/// settled it.
#[derive(Debug, Default, Numbered)]
pub struct Closing {
    pub(crate) reason: Option<CloseReason>,
    /// How the connection ended, which the driver takes to complete with.
    pub(crate) end: Option<ConnectionEnd>,
    waker: Option<Waker>,
}

impl Closing {
    /// Records the failure that ends the connection, unless an earlier
    /// reason does, and wakes the call that closes the layer.
    pub(crate) fn fail(&mut self, error: ConnectionError) {
        self.record(CloseReason::Failure(error));
    }

    /// Records that the application closes the connection with `code`,
    /// unless an earlier reason ends it, and wakes the call that closes the
    /// layer.
    pub(crate) fn close(&mut self, code: ErrorCode) {
        self.record(CloseReason::Application(code));
    }

    fn record(&mut self, reason: CloseReason) {
        if self.reason.is_none() {
            self.reason = Some(reason);
        }
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// Waits for a reason to close: `Ready` with it once there is one.
    pub(crate) fn poll_reason(&mut self, cx: &mut Context<'_>) -> Poll<CloseReason> {
        if let Some(reason) = &self.reason {
            return Poll::Ready(reason.clone());
        }
        self.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// What the peer's control stream and QPACK streams have given so far.
#[derive(Numbered)]
pub struct PeerSide {
    pub(crate) control: bool,
    pub(crate) qpack_encoder: bool,
    pub(crate) qpack_decoder: bool,
    pub(crate) settings: Option<Settings<PeerSettingList>>,
    pub(crate) goaway: Option<GoawayId>,
    pub(crate) max_push_id: Option<PushId>,
}

impl PeerSide {
    pub(crate) fn new() -> Self {
        Self {
            control: false,
            qpack_encoder: false,
            qpack_decoder: false,
            settings: None,
            goaway: None,
            max_push_id: None,
        }
    }
}

/// Whether the control stream and the QPACK encoder stream of this endpoint
/// are open, which the call that opens the QPACK decoder stream waits for.
#[derive(Debug)]
enum EarlierStreams {
    /// They are yet to be opened; the call that waits is woken when they are.
    Opening {
        /// The call that waits, if one does.
        waker: Option<Waker>,
    },
    /// They are open.
    Open,
}

impl Default for EarlierStreams {
    fn default() -> Self {
        Self::Opening { waker: None }
    }
}

/// What this endpoint is asked to send on its control stream after its
/// SETTINGS: the GOAWAY frame asked for last, which is the only one that is
/// sent, since an identifier only ever lowers. It also orders the opening of
/// this endpoint's unidirectional streams: the QPACK decoder stream is
/// opened after the other two.
#[derive(Debug, Default, Numbered)]
pub struct LocalSide {
    /// The identifier asked for last.
    requested: Option<GoawayId>,
    /// Whether the frame for `requested` is yet to be sent.
    unsent: bool,
    waker: Option<Waker>,
    /// The control stream and the QPACK encoder stream, which the call that
    /// opens the QPACK decoder stream waits for.
    earlier_streams: EarlierStreams,
}

impl LocalSide {
    /// Asks for a GOAWAY frame with `id` ([RFC 9114 §5.2]), by an endpoint
    /// in `role`. A frame asked for before the previous one was sent
    /// replaces it.
    ///
    /// # Errors
    ///
    /// [`SendGoawayError::NotRequestStream`] for a server naming a stream
    /// that is not a client-initiated bidirectional one,
    /// [`SendGoawayError::Increased`] for an identifier above the one asked
    /// for before, [`SendGoawayError::Accepted`] for one that does not lie
    /// above the stream of a request the application has taken, `accepted`
    /// being the highest such stream.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn request_goaway(
        &mut self,
        id: GoawayId,
        role: Role,
        accepted: Option<StreamId>,
    ) -> Result<(), SendGoawayError> {
        if role == Role::Server && id.get().get() % 4 != 0 {
            return Err(SendGoawayError::NotRequestStream { id });
        }
        if let Some(previous) = self.requested
            && id.get().get() > previous.get().get()
        {
            return Err(SendGoawayError::Increased {
                previous,
                requested: id,
            });
        }
        if let Some(accepted) = accepted
            && id.get().get() <= accepted.get().get()
        {
            return Err(SendGoawayError::Accepted { id, accepted });
        }
        self.requested = Some(id);
        self.unsent = true;
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
        Ok(())
    }

    /// The GOAWAY frame to send next, waiting for one.
    pub(crate) fn poll_goaway(&mut self, cx: &mut Context<'_>) -> Poll<GoawayId> {
        match self.requested {
            Some(id) if self.unsent => {
                self.unsent = false;
                Poll::Ready(id)
            }
            _ => {
                self.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl LocalSide {
    /// Records that the control stream and the QPACK encoder stream are open:
    /// the QPACK decoder stream may be opened.
    pub(crate) fn open_earlier_streams(&mut self) {
        if let EarlierStreams::Opening { waker } =
            core::mem::replace(&mut self.earlier_streams, EarlierStreams::Open)
            && let Some(waker) = waker
        {
            waker.wake();
        }
    }

    /// Waits for the control stream and the QPACK encoder stream to be open.
    pub(crate) fn poll_earlier_streams_open(&mut self, cx: &Context<'_>) -> Poll<()> {
        match &mut self.earlier_streams {
            EarlierStreams::Open => Poll::Ready(()),
            EarlierStreams::Opening { waker } => {
                *waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl LocalSide {
    /// Whether a request on the stream `id` is to be turned away: the GOAWAY
    /// frame asked for last, if any, says the requests on its stream and
    /// those above were not and will not be processed ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn rejects(&self, id: StreamId) -> bool {
        self.requested
            .is_some_and(|goaway| id.get().get() >= goaway.get().get())
    }
}

/// The frames of a request stream whose first frame, HEADERS, was read whole,
/// and that stops the peer when it is dropped.
pub(crate) type RequestFrames<Y> = FrameStream<
    HList![Part],
    RequestStreamKind,
    StoppedOnDrop<<Y as QuicLayer>::ReceiveStream>,
    (),
>;

/// A request whose head was read: what the application takes over, or what
/// is turned away.
pub(crate) struct ReceivedRequestParts<Y: QuicLayer> {
    /// The identifier of the stream.
    pub(crate) id: StreamId,
    /// The head of the request.
    pub(crate) head: RequestHead,
    /// The frames of the stream, at the HEADERS frame the head came from,
    /// whose payload is read.
    pub(crate) frames: RequestFrames<Y>,
    /// The sending end of the stream.
    pub(crate) send: Y::SendStream,
    /// Whether the final response was sent whole, which the receiving end in
    /// `frames` reads when it is dropped.
    pub(crate) answered: Answered,
}

impl<Y: QuicLayer> ReceivedRequestParts<Y> {
    /// Turns the request away as one that was not processed, so that the
    /// client may send it again elsewhere: the stream is stopped and reset
    /// with H3_REQUEST_REJECTED ([RFC 9114 §4.1.1]).
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    pub(crate) fn reject(mut self) {
        self.frames.into_io().stop(ErrorCode::H3_REQUEST_REJECTED);
        self.send.reset(ErrorCode::H3_REQUEST_REJECTED);
    }
}

#[derive(Numbered)]
pub struct IncomingTag;

/// The requests whose head was read and that the application has not taken
/// over, and the wakers of the tasks of the application waiting for one. A
/// request is queued once its head is read, so the number queued is limited
/// by the streams the peer may open.
pub struct Incoming<Y: QuicLayer> {
    queue: VecDeque<ReceivedRequestParts<Y>>,
    /// The wakers of the tasks waiting for a request: one for each task, and
    /// so no more than there are tasks.
    wakers: Vec<Waker>,
    /// The highest stream of a request the application took, if it took one.
    accepted: Option<StreamId>,
}

impl<Y: QuicLayer> Numbered for Incoming<Y> {
    type Number = <IncomingTag as Numbered>::Number;
}

impl<Y: QuicLayer> Incoming<Y> {
    pub(crate) const fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            wakers: Vec::new(),
            accepted: None,
        }
    }

    /// The highest stream of a request the application took, if it took one.
    pub(crate) const fn accepted(&self) -> Option<StreamId> {
        self.accepted
    }

    /// Turns the queued requests on the streams `id` and above away, as ones
    /// that were not processed: a GOAWAY frame with `id` says so ([RFC 9114
    /// §5.2]).
    ///
    /// `stopped` is called with the stream of each request turned away, whose
    /// stream is no longer read.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn reject_from(&mut self, id: GoawayId, mut stopped: impl FnMut(StreamId)) {
        let queued = core::mem::take(&mut self.queue);
        for request in queued {
            if request.id.get().get() >= id.get().get() {
                let stream = request.id;
                request.reject();
                stopped(stream);
            } else {
                self.queue.push_back(request);
            }
        }
    }

    /// Queues a request, and wakes the tasks waiting for one: each looks
    /// again, and the first takes it.
    pub(crate) fn push(&mut self, request: ReceivedRequestParts<Y>) {
        self.queue.push_back(request);
        self.wake_all();
    }

    /// Wakes the tasks waiting for a request, to look again or for the
    /// connection ended. Each wake costs as much as there are tasks waiting,
    /// which no more than the tasks of the application are; a task that
    /// dropped its wait leaves its waker until the next wake.
    pub(crate) fn wake_all(&mut self) {
        for waker in self.wakers.drain(..) {
            waker.wake();
        }
    }

    /// The request that was queued first, waiting for one. Any number of
    /// tasks may wait: each is woken when a request is queued.
    pub(crate) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<ReceivedRequestParts<Y>> {
        match self.queue.pop_front() {
            Some(request) => {
                self.accepted = self.accepted.max(Some(request.id));
                Poll::Ready(request)
            }
            None => {
                if !self.wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
                    self.wakers.push(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }
}
