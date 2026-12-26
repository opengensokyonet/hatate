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
use nitori_call::{Receiver, ReceiverAccess, ReceiverFamily};

use super::{
    Marker,
    checks::Stage,
    headers::LastSection,
    noting::{Noting, NotingView},
};
use crate::{
    ConnectionDriver, ConnectionHandle, FinishRequestStreamError, LayerOf, RequestStreamRole,
    SharedConnection, WriteRequestStreamError,
    composition::WriteWaitsFor,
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
/// A holder that lends it to each poll of a write on its own can begin another
/// write before the stream took an octet of the first. A HEADERS frame is then
/// given up once another one is encoded, and its write is interrupted: it tells
/// so when it is polled again, and need not be woken for that. An abort of the
/// request and the end of the connection wake each write that waits.
///
/// When the holder itself resets or finishes the component, or takes the stream
/// out of it, only some of the writes that wait may be woken, so it polls each
/// once more or drops it. One that waits for the length of its payload then still
/// waits for that, and tells that it is interrupted if the length is valid.
///
/// When there is room, the stream may wake only the last write to wait on it.
/// Of the writes that polled the stream, the last to wait wakes the others
/// when it completes or is dropped. It skips a write if
/// [`will_wake`](core::task::Waker::will_wake) says both wakers wake the same
/// task. A write that waited inside a frame wakes every write still waiting
/// for its first octet, even on the same task. It may have waited for the
/// payload alone, leaving no waker with the stream. If polling the stream or
/// registering the wait unwinds, the other writes waiting for their first
/// octet are woken too.
///
/// A completing write schedules the wakes before it gives the component back.
/// Unless deferred, a waker may run its task while the component is still
/// lent. Tasks that each try and drop a write whenever they run while others
/// wait keep each other running. Even one task can keep itself running if
/// `will_wake` does not recognize it.
pub struct HttpSend<S: SharedConnection, R: RequestStreamRole> {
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
    pub(super) last_section: LastSection,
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
impl<S: SharedConnection, R: RequestStreamRole> Unpin for HttpSend<S, R> {}

/// The stream can replace another write's waker before this write registers
/// its wait. If the poll unwinds in between, wake those writes here.
struct PollingFrame<'a, S: SharedConnection, R: RequestStreamRole> {
    http: &'a mut HttpSend<S, R>,
    waiting: &'a mut WaitingWrite<S>,
}

impl<S: SharedConnection, R: RequestStreamRole> Drop for PollingFrame<'_, S, R> {
    fn drop(&mut self) {
        self.waiting.unwound(
            self.http.connection.shared(),
            self.http.id,
            &self.http.request,
        );
    }
}

impl<S: SharedConnection, R: RequestStreamRole> HttpSend<S, R> {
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
        Self {
            side: CloseSideOnDrop::new(&shared, id, StreamSide::Send),
            connection: ConnectionHandle::new(shared),
            id,
            request,
            stream: Some(stream),
            step: Step::Ready,
            stage: Stage::Head,
            begun: false,
            stream_failed: false,
            last_section: LastSection::default(),
            _role: PhantomData,
        }
    }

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

    /// A write waits for `what`: its task is woken as [`WaitingWrite::on`] says.
    /// Ready with the error of the write if the request was aborted or the
    /// connection ended before.
    pub(super) fn waits<T, E>(
        &mut self,
        what: WriteWaitsFor,
        waiting: &mut WaitingWrite<S>,
        cx: &Context<'_>,
    ) -> Poll<Result<T, E>>
    where
        E: From<ConnectionEndedError> + Interrupted,
    {
        let ended = waiting.on(self.connection.shared(), what, cx);
        if let Some(reason) = self.aborted() {
            return Poll::Ready(Err(E::aborted(reason)));
        }
        ended.map_or(Poll::Pending, |ended| Poll::Ready(Err(ended.into())))
    }

    /// Polls the operation that writes one frame of a message at `stage`, on
    /// one view of the stream. `taken` says whether the stream took an octet
    /// of the frame. As long as it did not, the stream stays at the boundary,
    /// where another write may come first: then the frame may not follow.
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
        let guard = PollingFrame {
            http: self,
            waiting,
        };
        let result = match guard.http.poll_stream(cx, stage, taken, poll) {
            Some(Poll::Ready(written)) => Poll::Ready(Ok(written)),
            Some(Poll::Pending) => {
                // Once the frame has begun, the payload alone may have kept
                // the poll pending, even if the stream took every octet offered.
                let what = if *taken {
                    WriteWaitsFor::InFrame
                } else {
                    WriteWaitsFor::FirstOctet
                };
                let waits = guard.http.waits(what, guard.waiting, cx);
                if waits.is_ready() {
                    guard.http.leave_frame();
                }
                waits
            }
            None => Poll::Ready(Err(E::interrupted())),
        };
        // Only an unwind needs the guard. A pending write now owns its key.
        core::mem::forget(guard);
        result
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
    /// is carried out. `None` if it was handed out before.
    pub(super) fn take_stream(&mut self) -> Option<ReleasedSend<S>> {
        let _ = self.aborted();
        let stream = self.stream.take()?;
        let open = !matches!(self.step, Step::Aborted(_) | Step::Ended);
        // A head of which nothing was written may have settled, and does not
        // count, also after a reset. One that the stream failed inside does:
        // the peer may answer what it has of it.
        let unwritten = !self.begun && matches!(self.step, Step::Ready | Step::Ended);
        if R::ROLE == Role::Client && unwritten {
            // The connection will not learn what the request is, and the
            // response is not read as one to that head.
            self.request.forget_request();
            if ConnectionDriver::<S::Composition>::TRACKS {
                let id = self.id;
                self.connection
                    .shared()
                    .operate(|driver| driver.request_head_given_up(id));
            }
        }
        if open {
            self.step = Step::Ended;
        }
        Some(hand_send::<S>(stream, self.side.take()))
    }
}

/// The family of [`HttpSend`].
pub struct HttpSendSource<S, R>(Marker<(S, R)>);

/// An `HttpSend` lent to one poll. What it holds is private: it is passed
/// on to the frames of this crate, and gives no access to the stream.
///
/// Code that is generic over the end gets the view:
///
/// ```
/// use core::pin::Pin;
/// use hatate_connection::{HttpSendView, LendHttpSend};
/// use nitori_call::Receiver;
///
/// fn lent<E: Receiver<Family: LendHttpSend> + Unpin>(
///     end: &mut E,
/// ) -> HttpSendView<
///     '_,
///     <E::Family as LendHttpSend>::Connection,
///     <E::Family as LendHttpSend>::Role,
/// > {
///     <E::Family as LendHttpSend>::http_send(Pin::new(end).view())
/// }
/// ```
///
/// It cannot exchange the components of two ends under their frames:
///
/// ```compile_fail,E0616
/// use core::pin::Pin;
/// use hatate_connection::LendHttpSend;
/// use nitori_call::Receiver;
///
/// fn exchange<E: Receiver<Family: LendHttpSend> + Unpin>(one: &mut E, other: &mut E) {
///     let one = <E::Family as LendHttpSend>::http_send(Pin::new(one).view());
///     let other = <E::Family as LendHttpSend>::http_send(Pin::new(other).view());
///     core::mem::swap(one.http, other.http);
/// }
/// ```
///
/// Nor can it be kept and lent on by an end of the application, which would
/// take the stream from a holder that lends the view of an access only:
///
/// ```compile_fail
/// use core::pin::Pin;
/// use hatate_connection::{HttpSendView, RequestStreamRole, SharedConnection};
/// use nitori_call::Receiver;
///
/// struct Kept<'k, S: SharedConnection, R: RequestStreamRole>(Option<HttpSendView<'k, S, R>>);
///
/// impl<S: SharedConnection, R: RequestStreamRole> Receiver for Kept<'_, S, R> {
///     type Family = hatate_connection::HttpSendSource<S, R>;
///
///     fn view<'v>(self: Pin<&'v mut Self>) -> HttpSendView<'v, S, R>
///     where
///         Self::Family: 'v,
///     {
///         self.get_mut().0.take().unwrap()
///     }
/// }
/// ```
pub struct HttpSendView<'v, S: SharedConnection, R: RequestStreamRole> {
    pub(super) http: &'v mut HttpSend<S, R>,
    /// Keeps a view from being shortened to the borrow of another end.
    _invariant: Marker<&'v ()>,
}

impl<S: SharedConnection, R: RequestStreamRole> ReceiverFamily for HttpSendSource<S, R> {
    type ReceiverView<'v>
        = HttpSendView<'v, S, R>
    where
        Self: 'v;
}

impl<S: SharedConnection, R: RequestStreamRole> Receiver for HttpSend<S, R> {
    type Family = HttpSendSource<S, R>;

    fn view<'v>(self: Pin<&'v mut Self>) -> HttpSendView<'v, S, R>
    where
        Self::Family: 'v,
    {
        HttpSendView {
            http: self.get_mut(),
            _invariant: PhantomData,
        }
    }
}

/// The family of a sending end that has an [`HttpSend`], and lends it.
///
/// The families of the ends of this crate have it. Code that is generic over
/// the end names it to fix the role of the end or to bound its connection, for
/// example `E: HttpSendEnd<Family: LendHttpSend<Role = Server>>`. An
/// application implements it for the family of an end of its own that wraps
/// one of these, by passing on the view of the inner end; a
/// [`RequestStreamWriter`](crate::RequestStreamWriter) then writes through it.
pub trait LendHttpSend: ReceiverFamily {
    /// The connection of the stream.
    type Connection: SharedConnection;
    /// The role of this endpoint.
    type Role: RequestStreamRole;

    /// The component, out of the view of the end.
    fn http_send<'v>(
        view: Self::ReceiverView<'v>,
    ) -> HttpSendView<'v, Self::Connection, Self::Role>
    where
        Self: 'v;
}

impl<S: SharedConnection, R: RequestStreamRole> LendHttpSend for HttpSendSource<S, R> {
    type Connection = S;
    type Role = R;

    fn http_send<'v>(view: HttpSendView<'v, S, R>) -> HttpSendView<'v, S, R>
    where
        Self: 'v,
    {
        view
    }
}

/// A sending end that lends its [`HttpSend`], or a borrow of one.
pub trait HttpSendEnd: Receiver<Family: LendHttpSend> + Unpin {}
impl<E: Receiver<Family: LendHttpSend> + Unpin> HttpSendEnd for E {}

/// The connection of the end `E`.
pub(super) type SendConnectionOf<E> = <<E as Receiver>::Family as LendHttpSend>::Connection;
/// The role of the end `E`.
pub(super) type SendRoleOf<E> = <<E as Receiver>::Family as LendHttpSend>::Role;

/// Polls `body` on the component that each view of `io` lends.
pub(super) async fn poll_http<A, S, R, T>(
    io: &mut A,
    mut body: impl FnMut(&mut HttpSend<S, R>, &mut Context<'_>) -> Poll<T>,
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
        &mut HttpSend<S, R>,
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
    body: impl FnOnce(&mut HttpSend<S, R>) -> T,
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
