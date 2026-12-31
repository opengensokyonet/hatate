//! The sending component of a request stream, and the capability of an end to
//! lend it.
use core::{
    future::poll_fn,
    marker::PhantomData,
    num::NonZeroU64,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use hatate_wire::{Role, error_code::ErrorCode};
use nitori_call::{
    AccessPlan, AtHand, Direct, DirectAccess, Lent, ProvideAccess, Receiver, ReceiverAccess,
    ReceiverFamily, ViewLoan, ViewProjection, project_access,
};

use super::{
    Marker,
    checks::Stage,
    noting::{Noting, NotingView},
};
use crate::{
    ConnectionCore, ConnectionHandle, FinishRequestStreamError, LayerOf, RequestStreamRole,
    SharedConnection, WriteRequestStreamError,
    error::{ConnectionEndedError, StreamWriteError},
    message::{
        CloseSideOnDrop, Interrupted, SendFailure, SendFamily, SendStreamOf, connection_ended,
    },
    protocol::{
        RequestAbort, StreamSide,
        request_ends::{ReleasedSend, hand_send},
        stream_ends::SendStart,
    },
    quic::{FinishSending as _, ResetStream as _, SendError, StreamId, StreamIdentity as _},
    request_record::RequestRecord,
    shared::Operate as _,
    waiting::WaitingWrite,
};

/// The failure of the stream of a request on the connection `S`.
pub(super) type SendErrorOf<S> = SendError<LayerOf<<S as SharedConnection>::Choices>>;
/// The error of writing a request stream of the connection `S`.
pub(super) type WriteErrorOf<S, L = !, E = !> = WriteRequestStreamError<SendErrorOf<S>, L, E>;
/// The sending end of the stream, as a frame is written to it.
pub(super) type FrameSink<S> = Noting<SendFamily<S>>;

/// The sending HTTP component of a request stream of the connection `S`, for
/// an endpoint in the role `R`.
///
/// It keeps where the message is, and whether the stream is inside a frame.
/// A write that is dropped before the stream took an octet of its frame
/// leaves it as it was; one dropped after that leaves it abandoned
/// ([`WriteRequestStreamError::Interrupted`]). A frame of which the stream
/// takes nothing though it has room for it is cut short, and leaves it
/// abandoned too.
///
/// Writes may query payload lengths concurrently. From encoding through
/// completion the first writer has exclusive use. A competing write returns
/// [`WriteBusy`](WriteRequestStreamError::WriteBusy) without touching QPACK.
///
/// A borrower cannot take the underlying stream.
///
/// ```compile_fail,E0507
/// use hatate_connection::{HttpSend, Server, SharedConnection};
/// fn take<S: SharedConnection>(component: &mut HttpSend<S, Server>) {
///     component.into_stream();
/// }
/// ```
#[must_use = "dropping this end abandons the unfinished stream direction"]
pub struct HttpSend<S: SharedConnection, R: RequestStreamRole>(
    pub(super) DirectAccess<SendState<S, R>>,
);
impl<S: SharedConnection, R: RequestStreamRole> core::fmt::Debug for HttpSend<S, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpSend")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}
pub(super) struct SendState<S: SharedConnection, R: RequestStreamRole> {
    pub(super) connection: ConnectionHandle<S>,
    pub(super) id: StreamId,
    pub(super) request: RequestRecord,
    /// The stream, until it is handed out.
    pub(super) stream: Option<SendStreamOf<S>>,
    pub(super) step: Step,
    pub(super) stage: Stage,
    /// Whether the stream took an octet of the message.
    begun: bool,
    /// Whether the stream failed: it takes nothing more.
    pub(super) stream_failed: bool,

    _role: PhantomData<R>,
    /// Tells the connection that this side closed when the stream is finished
    /// or reset, and that the end is no longer held when it is dropped.
    pub(super) side: CloseSideOnDrop<S>,
}

/// Where the stream is between the frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// At a frame boundary.
    Ready,
    /// Inside a frame that one operation writes.
    InFrame,
    /// Inside a DATA frame whose head was written: so many octets of its
    /// payload are missing.
    InPayload { remaining: NonZeroU64 },
    /// Reset for an abort of the request, which every later write tells.
    Aborted(RequestAbort),
    /// Finished, reset by the application, or handed out.
    Ended,
}

/// Nothing of it is pinned structurally.
impl<S: SharedConnection, R: RequestStreamRole> Unpin for SendState<S, R> {}

impl<S: SharedConnection, R: RequestStreamRole> HttpSend<S, R> {
    /// Whether cancellation of a pending framed write would leave a partial frame.
    pub fn frame_started(&self) -> bool {
        matches!(self.0.0.step, Step::InFrame | Step::InPayload { .. })
    }

    /// The component that takes the stream of `start`.
    pub(super) fn start(start: &mut SendStart<S>) -> Self {
        // invariant: HTTP/3 is one part of a connection, and makes one
        // component from a start.
        let stream = start.take_stream().expect("the stream is taken once");
        Self::new(
            start.connection().shared().clone(),
            stream,
            start.request().clone(),
        )
    }

    /// The component of `stream`, to which nothing was written.
    pub(crate) fn new(shared: S, stream: SendStreamOf<S>, request: RequestRecord) -> Self {
        let id = stream.stream_id();
        Self(DirectAccess(SendState {
            side: CloseSideOnDrop::new(&shared, id, StreamSide::Send),
            connection: ConnectionHandle::from_claimed(shared),
            id,
            request,
            stream: Some(stream),
            step: Step::Ready,
            stage: Stage::Head,
            begun: false,
            stream_failed: false,

            _role: PhantomData,
        }))
    }
}
impl<S: SharedConnection, R: RequestStreamRole> SendState<S, R> {
    pub(super) const fn connection(&self) -> &ConnectionHandle<S> {
        &self.connection
    }

    /// The abort of the request, carried out now if it is due.
    pub(super) fn aborted(&mut self) -> Option<RequestAbort> {
        match self.step {
            Step::Aborted(reason) => return Some(reason),
            Step::Ended => return None,
            Step::Ready | Step::InFrame | Step::InPayload { .. } => {}
        }
        let reason = self
            .request
            .pending_abort(self.connection.shared(), StreamSide::Send)?;
        self.abort(reason);
        Some(reason)
    }

    pub(super) fn abort(&mut self, reason: RequestAbort) {
        self.close(Step::Aborted(reason), reason.code());
    }

    /// Resets the stream with `code`, which leaves it at `step`.
    fn close(&mut self, step: Step, code: ErrorCode) {
        self.step = step;
        let Ok(()) = self.side.close_after(|| {
            if let Some(stream) = &mut self.stream {
                stream.reset(code);
            }
            Ok::<_, !>(())
        });
    }

    /// Whether a frame may begin.
    pub(super) fn ready<E: Interrupted>(&mut self) -> Result<(), E> {
        if let Some(reason) = self.aborted() {
            return Err(E::aborted(reason));
        }
        match self.step {
            Step::Ready => Ok(()),
            _ => Err(E::interrupted()),
        }
    }

    /// The error of a write that failed with `failure`.
    pub(super) fn failed<E>(&mut self, failure: SendFailure<SendErrorOf<S>>) -> E
    where
        E: From<ConnectionEndedError> + From<StreamWriteError<SendErrorOf<S>>> + Interrupted,
    {
        match failure {
            SendFailure::Stream(source) => {
                self.stream_failed = true;
                self.write_failed(StreamWriteError { source }.into())
            }
            SendFailure::Abandoned => self.aborted().map_or_else(E::interrupted, E::aborted),
        }
    }

    /// The error of a write whose stream or payload failed with `failure`:
    /// that of an abort, or the end of the connection, if one of them came
    /// since the write looked for it, for it fails both. The frame that the
    /// write was inside matters no more then, so that later writes tell the
    /// end too.
    pub(super) fn write_failed<E>(&mut self, failure: E) -> E
    where
        E: From<ConnectionEndedError> + Interrupted,
    {
        match self.over() {
            Some(over) => {
                self.leave_frame();
                over
            }
            None => failure,
        }
    }

    /// The same for a write that has not begun its frame. The stream may be
    /// inside the frame of another write, and stays there.
    pub(super) fn refused<E>(&mut self, failure: E) -> E
    where
        E: From<ConnectionEndedError> + Interrupted,
    {
        self.over().unwrap_or(failure)
    }

    /// The error of every write once the request is aborted, or the connection
    /// ended.
    fn over<E>(&mut self) -> Option<E>
    where
        E: From<ConnectionEndedError> + Interrupted,
    {
        if let Some(reason) = self.aborted() {
            return Some(E::aborted(reason));
        }
        connection_ended(self.connection.shared()).map(E::from)
    }

    const fn leave_frame(&mut self) {
        if let Step::InFrame | Step::InPayload { .. } = self.step {
            self.step = Step::Ready;
        }
    }

    /// The request that every view lent to this write must belong to.
    pub(super) fn waiting(&self) -> WaitingWrite<S> {
        WaitingWrite::new(self.id, &self.request)
    }

    /// A write waits: its task is woken as [`WaitingWrite::on`] says.
    /// Ready with the error of the write if the request was aborted or the
    /// connection ended before.
    pub(super) fn waits<T, E>(
        &mut self,
        waiting: &mut WaitingWrite<S>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<T, E>>
    where
        E: From<ConnectionEndedError> + Interrupted,
    {
        let ended = waiting.on(self.connection.shared(), cx);
        if let Some(reason) = self.aborted() {
            return Poll::Ready(Err(E::aborted(reason)));
        }
        ended.map_or(Poll::Pending, |ended| Poll::Ready(Err(ended.into())))
    }

    /// Polls the operation that writes one frame of a message at `stage`, on
    /// one view of the stream. `taken` says whether the stream took an octet
    /// of the frame. The writer holds exclusive use even at the boundary,
    /// where cancellation still permits another write.
    ///
    /// The stream may keep the waker of the write that polled it last only, and
    /// does not know of a payload that waits. So the connection keeps one in
    /// `waiting` as well.
    ///
    /// Once the operation is over, the stream is inside the frame until the
    /// caller, which knows how the operation ended, says otherwise.
    pub(super) fn poll_frame<T, E>(
        &mut self,
        cx: &mut Context<'_>,
        stage: Stage,
        taken: &mut bool,
        waiting: &mut WaitingWrite<S>,
        poll: impl FnOnce(
            Pin<&mut <FrameSink<S> as ReceiverFamily>::ReceiverView<'_>>,
            &mut Context<'_>,
        ) -> Poll<T>,
    ) -> Poll<Result<T, E>>
    where
        E: From<ConnectionEndedError> + Interrupted,
    {
        if let Some(reason) = self.aborted() {
            return Poll::Ready(Err(E::aborted(reason)));
        }
        match self.poll_stream(cx, stage, taken, poll) {
            Some(Poll::Ready(written)) => Poll::Ready(Ok(written)),
            Some(Poll::Pending) => {
                // Once the frame has begun, the payload alone may have kept
                // the poll pending, even if the stream took every octet offered.
                let waits = self.waits(waiting, cx);
                if waits.is_ready() {
                    self.leave_frame();
                }
                waits
            }
            None => Poll::Ready(Err(E::interrupted())),
        }
    }
    /// The same without looking for an abort, which takes the connection:
    /// this touches the stream only. `None` if the frame may not follow what
    /// was written.
    pub(super) fn poll_stream<T>(
        &mut self,
        cx: &mut Context<'_>,
        stage: Stage,
        taken: &mut bool,
        poll: impl FnOnce(
            Pin<&mut <FrameSink<S> as ReceiverFamily>::ReceiverView<'_>>,
            &mut Context<'_>,
        ) -> Poll<T>,
    ) -> Option<Poll<T>> {
        let expected = if *taken { Step::InFrame } else { Step::Ready };
        if self.step != expected || self.stage != stage {
            return None;
        }
        let stream = self.stream.as_mut()?;
        // This is what stays if the stream unwinds, which may have taken some.
        self.step = Step::InFrame;
        let begun = core::mem::replace(&mut self.begun, true);
        let polled = poll(
            pin!(NotingView {
                end: Pin::new(stream).view(),
                taken: &mut *taken,
            }),
            cx,
        );
        self.begun = begun || *taken;
        if polled.is_pending() && !*taken {
            self.step = Step::Ready;
        }
        Some(polled)
    }

    /// Ends the message: the peer reads the end of the stream after it. A
    /// message that cannot be completed, or that the stream failed to end, is
    /// abandoned.
    pub(super) fn finish(&mut self) -> Result<(), FinishRequestStreamError<SendErrorOf<S>>> {
        let finished = self.finish_stream();
        if let Err(
            FinishRequestStreamError::Incomplete
            | FinishRequestStreamError::Interrupted
            | FinishRequestStreamError::Stream { .. },
        ) = finished
        {
            self.reset(ErrorCode::H3_REQUEST_CANCELLED);
        }
        finished
    }

    fn finish_stream(&mut self) -> Result<(), FinishRequestStreamError<SendErrorOf<S>>> {
        self.ready::<FinishRequestStreamError<_>>()?;
        if self.stage == Stage::Head {
            return Err(FinishRequestStreamError::Incomplete);
        }
        if let Some(ended) = connection_ended(self.connection.shared()) {
            return Err(ended.into());
        }
        let Some(stream) = &mut self.stream else {
            return Err(FinishRequestStreamError::Interrupted);
        };
        // This is what stays if a task that the stream wakes unwinds: the
        // stream may have ended by then, and is not reset after that.
        self.step = Step::Ended;
        self.side.close_after(|| stream.finish()).map_err(|source| {
            self.step = Step::Ready;
            self.failed(SendFailure::Stream(source))
        })
    }

    /// Resets the stream with `code`, unless it has ended.
    pub(super) fn reset(&mut self, code: ErrorCode) {
        if self.aborted().is_none() && self.step != Step::Ended {
            self.close(Step::Ended, code);
        }
    }

    /// Hands the stream out as it is, once an abort of the request that is due
    /// is carried out.
    fn release(&mut self) -> ReleasedSend<S> {
        let _ = self.aborted();
        let stream = self
            .stream
            .take()
            .expect("only release or destruction can take the stream");
        let open = !matches!(self.step, Step::Aborted(_) | Step::Ended);
        // A head of which nothing was written may have settled, and does not
        // count, also after a reset. One that the stream failed inside does:
        // the peer may answer what it has of it.
        let unwritten = !self.begun && matches!(self.step, Step::Ready | Step::Ended);
        if R::ROLE == Role::Client && unwritten {
            // The connection will not learn what the request is, and the
            // response is not read as one to that head.
            self.request.forget_request();
            if ConnectionCore::<S::Composition>::TRACKS {
                let id = self.id;
                self.connection
                    .shared()
                    .operate(|driver| driver.request_head_given_up(id));
            }
        }
        if open {
            self.step = Step::Ended;
        }
        hand_send::<S>(stream, self.side.take())
    }
}

/// The family of [`HttpSend`].
pub struct HttpSendSource<S, R>(Marker<(S, R)>);

/// An `HttpSend` lent to one poll. What it holds is private: it is passed
/// on to the frames of this crate, and gives no access to the stream.
///
/// The underlying component stays private.
///
/// ```compile_fail,E0616
/// use hatate_connection::{HttpSendView, RequestStreamRole, SharedConnection};
/// fn exchange<S:SharedConnection,R:RequestStreamRole>(one:HttpSendView<'_,S,R>,other:HttpSendView<'_,S,R>) {
///     core::mem::swap(one.http,other.http);
/// }
/// ```
///
/// A holder cannot shorten the lifetime of a saved view to lend it again.
///
/// ```compile_fail,E0597
/// use hatate_connection::{HttpSendView, Server, SharedConnection};
/// fn lend<'v, S: SharedConnection>(_: &'v (), _: HttpSendView<'v, S, Server>) {}
/// fn reuse<S: SharedConnection + 'static>(view: HttpSendView<'static, S, Server>) {
///     let loan = ();
///     lend(&loan, view);
/// }
/// ```
pub struct HttpSendView<'v, S: SharedConnection, R: RequestStreamRole> {
    pub(super) http: &'v mut SendState<S, R>,
    /// Keeps a view from being shortened to the borrow of another end.
    _invariant: Marker<&'v ()>,
}

impl<S: SharedConnection, R: RequestStreamRole> ReceiverFamily for HttpSendSource<S, R> {
    type ReceiverView<'v>
        = HttpSendView<'v, S, R>
    where
        Self: 'v;
}

pub(super) async fn poll_http<A, S, R, T>(
    io: &mut A,
    mut body: impl FnMut(&mut SendState<S, R>, &mut Context<'_>) -> Poll<T>,
) -> T
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpSendSource<S, R>>,
{
    poll_fn(|cx| io.poll_access(cx, |access, cx| body(access.into_pin().get_mut().http, cx))).await
}

/// Each view must lend the request on which the write began. Another
/// request interrupts the write and is left as it is.
pub(super) async fn poll_stream<A, S, R, T, E>(
    io: &mut A,
    waiting: &mut WaitingWrite<S>,
    mut body: impl FnMut(
        &mut SendState<S, R>,
        &mut WaitingWrite<S>,
        &mut Context<'_>,
    ) -> Poll<Result<T, E>>,
) -> Result<T, E>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpSendSource<S, R>>,
    E: Interrupted,
{
    poll_http(io, |http, cx| {
        if waiting.is_for(http.id, &http.request) {
            body(http, waiting, cx)
        } else {
            Poll::Ready(Err(E::interrupted()))
        }
    })
    .await
}

/// Runs `body` on the component that the next view of `io` lends.
pub(super) async fn with_http<A, S, R, T>(
    io: &mut A,
    body: impl FnOnce(&mut SendState<S, R>) -> T,
) -> T
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpSendSource<S, R>>,
{
    let mut body = Some(body);
    // invariant: the poll that runs the body is ready.
    poll_http(io, |http, _| {
        Poll::Ready(body.take().expect("the body runs once")(http))
    })
    .await
}

struct Project;
impl<S: SharedConnection, R: RequestStreamRole> ViewProjection<Lent<Direct<SendState<S, R>>>>
    for Project
{
    type State = [(); 0];
    type Family = HttpSendSource<S, R>;
    fn project<'v>(
        view: ViewLoan<'v, Direct<SendState<S, R>>>,
        _: &'v mut [(); 0],
    ) -> HttpSendView<'v, S, R>
    where
        Lent<Direct<SendState<S, R>>>: 'v,
        Self::Family: 'v,
    {
        HttpSendView {
            http: view
                .project(|access| access.into_pin().get_pin_mut())
                .get_mut(),
            _invariant: PhantomData,
        }
    }
}
impl<S: SharedConnection, R: RequestStreamRole> ProvideAccess for HttpSend<S, R> {
    type AccessFamily = HttpSendSource<S, R>;
    type Lentness = AtHand;
    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = AtHand> {
        project_access::<_, Project>(&mut self.0, &mut [])
    }
}
impl<S: SharedConnection, R: RequestStreamRole> HttpSend<S, R> {
    /// Ends a complete message, resetting the stream on an incomplete write.
    pub fn finish(mut self) -> Result<(), FinishRequestStreamError<SendErrorOf<S>>> {
        self.0.0.finish()
    }
    /// Resets this sending direction with the supplied code.
    pub fn reset(mut self, code: ErrorCode) {
        self.0.0.reset(code)
    }
    /// Hands out the sending stream at its current position, even after a reset.
    pub fn into_stream(mut self) -> ReleasedSend<S> {
        // Only consuming operations can release the stream.
        self.0.0.release()
    }
}
