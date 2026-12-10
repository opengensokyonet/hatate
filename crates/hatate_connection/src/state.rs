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
use nitori_driver::id::Numbered;

use crate::{
    codeless::StoppedOnDrop,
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

/// Which of this endpoint's local unidirectional critical streams have been
/// opened so far, enforcing the strict opening order: control stream, then
/// QPACK encoder stream, then QPACK decoder stream.
#[derive(Debug)]
enum LocalStreamStage {
    /// The control stream is yet to be opened; the encoder and decoder stream
    /// tasks wait if polled.
    OpeningControl {
        encoder_waker: Option<Waker>,
        decoder_waker: Option<Waker>,
    },
    /// The control stream is open; the QPACK encoder stream is yet to be
    /// opened, and the decoder stream task waits.
    OpeningEncoder { decoder_waker: Option<Waker> },
    /// The control stream and the QPACK encoder stream are open; the QPACK
    /// decoder stream may be opened.
    Opened,
}

impl Default for LocalStreamStage {
    fn default() -> Self {
        Self::OpeningControl {
            encoder_waker: None,
            decoder_waker: None,
        }
    }
}

/// What this endpoint is asked to send on its control stream after its
/// SETTINGS: the GOAWAY frame asked for last, which is the only one that is
/// sent, since an identifier only ever lowers. It also orders the opening of
/// this endpoint's unidirectional streams: control stream first, then QPACK
/// encoder stream, then QPACK decoder stream.
#[derive(Debug, Default, Numbered)]
pub struct LocalSide {
    /// The identifier asked for last.
    requested: Option<GoawayId>,
    /// Whether the frame for `requested` is yet to be sent.
    unsent: bool,
    waker: Option<Waker>,
    /// Opening progress of local unidirectional critical streams.
    stream_stage: LocalStreamStage,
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
    /// above the stream of a request that was dispatched to the application,
    /// `accepted` being the highest such stream.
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
    /// Records that the control stream is open and wakes the task that opens
    /// the QPACK encoder stream.
    pub(crate) fn open_control_stream(&mut self) {
        let prev = core::mem::replace(&mut self.stream_stage, LocalStreamStage::Opened);
        match prev {
            LocalStreamStage::OpeningControl {
                encoder_waker,
                decoder_waker,
            } => {
                self.stream_stage = LocalStreamStage::OpeningEncoder { decoder_waker };
                if let Some(waker) = encoder_waker {
                    waker.wake();
                }
            }
            other => {
                self.stream_stage = other;
                debug_assert!(false, "open_control_stream called out of phase");
            }
        }
    }

    /// Waits for the control stream to be open before opening the QPACK encoder
    /// stream.
    pub(crate) fn poll_control_stream_open(&mut self, cx: &Context<'_>) -> Poll<()> {
        match &mut self.stream_stage {
            LocalStreamStage::OpeningControl { encoder_waker, .. } => {
                *encoder_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            LocalStreamStage::OpeningEncoder { .. } | LocalStreamStage::Opened => Poll::Ready(()),
        }
    }

    /// Records that the QPACK encoder stream is open and wakes the task that
    /// opens the QPACK decoder stream.
    pub(crate) fn open_encoder_stream(&mut self) {
        let prev = core::mem::replace(&mut self.stream_stage, LocalStreamStage::Opened);
        match prev {
            LocalStreamStage::OpeningEncoder { decoder_waker } => {
                if let Some(waker) = decoder_waker {
                    waker.wake();
                }
            }
            other => {
                self.stream_stage = other;
                debug_assert!(false, "open_encoder_stream called out of phase");
            }
        }
    }

    /// Waits for the control stream and the QPACK encoder stream to be open
    /// before opening the QPACK decoder stream.
    pub(crate) fn poll_encoder_stream_open(&mut self, cx: &Context<'_>) -> Poll<()> {
        match &mut self.stream_stage {
            LocalStreamStage::OpeningControl { decoder_waker, .. }
            | LocalStreamStage::OpeningEncoder { decoder_waker } => {
                *decoder_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            LocalStreamStage::Opened => Poll::Ready(()),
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

/// The frames of a request stream, at the first frame that the dispatch of the
/// stream read: its type and its Length, not its payload. The receiving end
/// stops the peer when it is dropped.
pub(crate) type RequestFrames<Y> = FrameStream<
    HList![Part],
    RequestStreamKind,
    StoppedOnDrop<<Y as QuicLayer>::ReceiveStream>,
    (),
>;

/// A request stream the connection dispatched: what the application takes
/// over, or what is turned away.
pub(crate) struct DispatchedRequest<Y: QuicLayer> {
    /// The identifier of the stream.
    pub(crate) id: StreamId,
    /// The frames of the stream, at the first frame whose type is one of a
    /// request stream. Its payload is not read: the application's reader
    /// reads the frames from there.
    pub(crate) frames: RequestFrames<Y>,
    /// The sending end of the stream.
    pub(crate) send: Y::SendStream,
}

impl<Y: QuicLayer> DispatchedRequest<Y> {
    /// Turns the request away as one that was not processed, so that the
    /// client may send it again elsewhere: the stream is stopped and reset
    /// with H3_REQUEST_REJECTED ([RFC 9114 §4.1.1]).
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    pub(crate) fn reject(self) {
        let Self {
            frames, mut send, ..
        } = self;
        frames.into_io().stop(ErrorCode::H3_REQUEST_REJECTED);
        send.reset(ErrorCode::H3_REQUEST_REJECTED);
    }
}

#[derive(Numbered)]
pub struct IncomingTag;

/// The request streams that were dispatched and that the application has not
/// taken over, and the wakers of the tasks of the application waiting for
/// one. A stream is queued once its first frame is read, which is when it is
/// dispatched, so the number queued is limited by the streams the peer may
/// open.
pub struct Incoming<Y: QuicLayer> {
    queue: VecDeque<DispatchedRequest<Y>>,
    /// The wakers of the tasks waiting for a request: one for each task, and
    /// so no more than there are tasks.
    wakers: Vec<Waker>,
    /// The highest stream of a request that was queued, if one was: the
    /// application has taken it, or it waits to be taken.
    dispatched: Option<StreamId>,
}

impl<Y: QuicLayer> Numbered for Incoming<Y> {
    type Number = <IncomingTag as Numbered>::Number;
}

impl<Y: QuicLayer> Incoming<Y> {
    pub(crate) const fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            wakers: Vec::new(),
            dispatched: None,
        }
    }

    /// The highest stream of a request that was dispatched, if one was: it
    /// waits for the application to take it, or the application took it.
    pub(crate) const fn dispatched(&self) -> Option<StreamId> {
        self.dispatched
    }

    /// Queues a request stream, and wakes the tasks waiting for one: each looks
    /// again, and the first takes it.
    pub(crate) fn push(&mut self, request: DispatchedRequest<Y>) {
        self.dispatched = self.dispatched.max(Some(request.id));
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
    pub(crate) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<DispatchedRequest<Y>> {
        match self.queue.pop_front() {
            Some(request) => Poll::Ready(request),
            None => {
                if !self.wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
                    self.wakers.push(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }
}
