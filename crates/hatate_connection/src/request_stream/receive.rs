//! The receiving component of a request stream, and the capability of an end
//! to lend it.
use core::marker::PhantomData;
use nitori_codec::Poisonable;

use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{DataFrameType, FrameHeader, FrameType, RequestFrameType},
    stream::{
        FrameStream, FrameStreamParts, FrameStreamState, NextFrameError, ReadFirstFrameError,
        kind::RequestStreamKind,
    },
};
use nitori_call::{
    AccessPlan, AtHand, Direct, DirectAccess, Lent, ProvideAccess, ReceiverFamily, ViewLoan,
    ViewProjection, project_access,
};

use super::{
    Marker,
    expected_content::Content,
    fault::{Breach, Fault},
    given_up::GivenUp,
    known_head::{Head, known_head},
    let_go::stop_on_drop,
};
use crate::{
    ConnectionComposition, ConnectionHandle, HeadersKind, LayerOf, ReadRequestStreamError,
    RequestStreamRole, SharedConnection,
    codeless::{CodelessReceiveStream, StoppedOnDrop},
    error::{FrameOrderError, StreamReadError},
    head::MalformedMessageError,
    message::{CancelOnDrop, connection_ended, maximum_payload_length},
    origins::Meta,
    protocol::{
        RequestAbort,
        stream_ends::{ReceiveStart, StartedStream},
        streams::{RequestType as _, Wires},
    },
    quic::{ReceiveError, StreamId},
    request_record::RequestRecord,
    state::{RequestFrames, RequestIo, RequestReceiveEnd},
    unwinding::Steps,
};

/// The failure of the stream of a request on the connection `S`.
pub(super) type StreamErrorOf<S> =
    StreamReadError<ReceiveError<LayerOf<<S as SharedConnection>::Choices>>>;
/// The error of reading a request stream of the connection `S`.
pub(super) type ReadErrorOf<S> =
    ReadRequestStreamError<ReceiveError<LayerOf<<S as SharedConnection>::Choices>>>;
/// The metadata of what is read on the connection `S`.
pub(super) type MetaOf<S> = Meta<<S as SharedConnection>::Choices>;
/// What moving to the next known frame of a lent frame stream gave.
pub(super) type Advanced<S> = Option<Result<bool, NextFrameError<StreamErrorOf<S>>>>;
type FirstState<S> =
    FrameStreamState<Wires<<S as SharedConnection>::Composition>, RequestStreamKind, MetaOf<S>>;

/// What reading the first frame of a lent stream gave.
pub(super) type First<S> =
    Option<Result<Option<FirstState<S>>, ReadFirstFrameError<StreamErrorOf<S>>>>;

/// The receiving HTTP component of a request stream of the connection `S`,
/// for an endpoint in the role `R`.
///
/// It keeps where the message is and which frame the stream is at. The
/// progress of a read is in the read itself: one dropped inside a frame head
/// or a field section leaves the component abandoned
/// ([`ReadRequestStreamError::Interrupted`]).
///
/// A borrower cannot take the underlying stream.
///
/// ```compile_fail,E0507
/// use hatate_connection::{HttpReceive, Server, SharedConnection};
/// fn take<S: SharedConnection>(component: &mut HttpReceive<S, Server>) {
///     component.into_stream();
/// }
/// ```
#[must_use = "dropping this end abandons the unfinished stream direction"]
pub struct HttpReceive<S: SharedConnection, R: RequestStreamRole>(
    pub(super) DirectAccess<ReceiveState<S, R>>,
);
impl<S: SharedConnection, R: RequestStreamRole> core::fmt::Debug for HttpReceive<S, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpReceive")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}
pub(super) struct ReceiveState<S: SharedConnection, R: RequestStreamRole> {
    connection: ConnectionHandle<S>,
    pub(super) id: StreamId,
    pub(super) request: RequestRecord,
    pub(super) input: Input<S>,
    pub(super) stage: Stage,
    /// The octets of the DATA frames so far, as their lengths say.
    received: u64,
    pub(super) data_use: DataUse,
    /// What was left of the DATA frame that was given when the stream was given
    /// up inside it.
    pub(super) left: Option<u64>,
    _role: PhantomData<R>,
    pub(super) cancellation: CancelOnDrop<S>,
    pub(super) given_up: GivenUp<S>,
}

/// Who may consume the remaining DATA. A canceled skip is reversible only
/// if the payload cursor has not moved.
#[derive(Clone, Copy)]
pub(super) enum DataUse {
    Frame,
    Stream,
    Skipping(u64),
    Incomplete,
}

/// What the component has of its stream.
pub(super) enum Input<S: SharedConnection> {
    /// Nothing was read.
    Unread(Poisonable<RequestIo<S::Composition>>),
    /// At a frame.
    Frames {
        frames: RequestFrames<S::Composition>,
        at: At,
    },
    /// The stream ended after a whole message.
    Ended,
    /// Stopped for an abort that no read has told yet.
    Aborted(RequestAbort),
    /// A read failed, or the application stopped the stream or took it.
    Failed,
}

/// What became of the frame the stream is at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum At {
    /// Only its head was read, and no read gave it.
    NotGiven,
    /// It was given.
    Given,
    /// Its field section is being read.
    InSection,
}

/// Where the message is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    /// Before the request, or before the final response.
    Head,
    /// After it.
    Content(Content),
    /// After the trailers.
    Trailers,
}

/// What a read of the next frame has to do.
pub(super) enum Next<M> {
    /// Read the first frame of the stream.
    First,
    /// Move to the next frame.
    Advance,
    /// Give this frame.
    Give(Seen<M>),
    /// Nothing: the message ended.
    Ended,
}

/// A frame whose head was checked against the message.
pub(super) enum Seen<M> {
    /// HEADERS, whose field section is to be read.
    Headers(HeadersKind),
    Data(FrameHeader<DataFrameType, M>),
}

/// What is left unread of the frame that `frames` is at, if it is a DATA frame
/// that was given.
pub(super) fn left_of_data<T: ConnectionComposition>(
    frames: &RequestFrames<T>,
    at: At,
) -> Option<u64> {
    let FrameType::Known(known) = frames.frame_type() else {
        return None;
    };
    (at == At::Given && known.into_http() == RequestFrameType::Data)
        .then(|| frames.payload_remaining())
}

/// Nothing of it is pinned structurally.
impl<S: SharedConnection, R: RequestStreamRole> Unpin for ReceiveState<S, R> {}

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    /// The component that takes the stream of `start`.
    pub(super) fn start(start: &mut ReceiveStart<S>) -> Self {
        let shared = start.connection().shared().clone();
        let id = start.stream_id();
        let request = start.request().clone();
        // invariant: HTTP/3 is one part of a connection, and makes one
        // component from a start.
        match start.take_stream().expect("the stream is taken once") {
            StartedStream::Frames(frames) => Self::new(shared, id, frames, request),
            StartedStream::Unread(stream) => Self::unread(shared, id, stream, request),
        }
    }

    /// The component of the stream `id`, whose `frames` are at the first
    /// one, which no read gave.
    pub(crate) fn new(
        shared: S,
        id: StreamId,
        frames: RequestFrames<S::Composition>,
        request: RequestRecord,
    ) -> Self {
        let at = At::NotGiven;
        Self::with_input(shared, id, Input::Frames { frames, at }, request)
    }

    /// The component of the stream `id`, of which nothing was read.
    pub(crate) fn unread(
        shared: S,
        id: StreamId,
        stream: RequestReceiveEnd<S::Composition>,
        request: RequestRecord,
    ) -> Self {
        let io = StoppedOnDrop::new(CodelessReceiveStream::new(stream), stop_on_drop(R::ROLE));
        Self::with_input(shared, id, Input::Unread(Poisonable::new(io)), request)
    }

    fn with_input(shared: S, id: StreamId, input: Input<S>, request: RequestRecord) -> Self {
        Self(DirectAccess(ReceiveState {
            cancellation: CancelOnDrop::new(shared.clone(), id),
            connection: ConnectionHandle::from_claimed(shared),
            id,
            request,
            input,
            stage: Stage::Head,
            received: 0,
            data_use: DataUse::Frame,
            left: None,
            _role: PhantomData,
            given_up: GivenUp::new(),
        }))
    }
}
impl<S: SharedConnection, R: RequestStreamRole> ReceiveState<S, R> {
    pub(super) const fn connection(&self) -> &ConnectionHandle<S> {
        &self.connection
    }

    /// Gives the stream up; nothing is read after it.
    pub(super) fn take_io(&mut self) -> Option<RequestIo<S::Composition>> {
        match core::mem::replace(&mut self.input, Input::Failed) {
            Input::Unread(io) => Some(io.into_inner()),
            Input::Frames { frames, at } => {
                self.left = left_of_data::<S::Composition>(&frames, at);
                Some(frames.into_io())
            }
            Input::Ended | Input::Aborted(_) | Input::Failed => None,
        }
    }

    /// Gives the stream up with `leave`, and then has `tell` tell the
    /// connection. The first wakes the tasks that wait on the stream.
    fn give_up(
        &mut self,
        leave: impl FnOnce(&mut GivenUp<S>, RequestIo<S::Composition>),
        tell: impl FnOnce(&mut CancelOnDrop<S>),
    ) {
        let mut steps = Steps::new();
        if let Some(io) = self.take_io() {
            steps.run(|| leave(&mut self.given_up, io));
        }
        steps.run(|| tell(&mut self.cancellation));
        steps.finish();
    }

    /// Stops the peer with `code`, and reads no more.
    pub(super) fn stop(&mut self, code: ErrorCode) {
        self.give_up(
            |given_up, io| given_up.stop(io, code),
            CancelOnDrop::cancel_now,
        );
    }

    /// Carries out an abort of the request that is due.
    pub(super) fn aborted(&mut self) -> Option<RequestAbort> {
        let reason = self.cancellation.pending_abort(&self.request)?;
        self.stop(reason.code());
        Some(reason)
    }

    /// Stop for a pending abort and preserve its cause until a read reports it.
    pub(super) fn abort_in_read(&mut self) {
        if let Some(reason) = self.aborted() {
            self.input = Input::Aborted(reason);
        }
    }

    /// What a read that found no stream to read reports.
    pub(super) fn no_stream(&mut self) -> ReadErrorOf<S> {
        match core::mem::replace(&mut self.input, Input::Failed) {
            Input::Aborted(reason) => ReadRequestStreamError::aborted(reason),
            // The read was lent the component of another stream.
            other @ (Input::Unread(_) | Input::Frames { .. }) => {
                self.input = other;
                ReadRequestStreamError::Interrupted
            }
            other @ (Input::Ended | Input::Failed) => {
                self.input = other;
                ReadRequestStreamError::Failed
            }
        }
    }

    /// An earlier read was dropped inside a frame head or a field section.
    /// Dropped here, the stream stops the peer with the code it was given.
    pub(super) fn interrupted(&mut self) -> ReadErrorOf<S> {
        self.give_up(GivenUp::leave, CancelOnDrop::cancel_now);
        ReadRequestStreamError::Interrupted
    }

    /// From now on a read that gives the stream up keeps it, and does not stop
    /// the peer: dropping the component does, with the code of the read. A stop
    /// asked for meanwhile finds no stream. The QUIC layer may wake the tasks
    /// that wait on the stream from the very call that stops it, and a holder
    /// that reads while it has something borrowed that they use has to stop the
    /// peer later. Not stable.
    #[doc(hidden)]
    pub const fn defer_stops(&mut self) {
        self.given_up.defers = true;
    }

    pub(super) fn read_failed(&mut self, fault: Fault<StreamErrorOf<S>>) -> ReadErrorOf<S> {
        if let Input::Aborted(_) = self.input {
            return self.no_stream();
        }
        match fault {
            Fault::Breach(breach) => self.fail_connection(breach),
            // An abort that came since the read looked for one fails it.
            Fault::Stream(source) => match self.aborted() {
                Some(reason) => ReadRequestStreamError::aborted(reason),
                None => self.stream_failed(Some(source)),
            },
            Fault::Interrupted => self.interrupted(),
            Fault::Failed => match self.input {
                // Not this stream: the read was lent that of another component.
                Input::Unread(_) | Input::Frames { .. } => self.interrupted(),
                Input::Ended | Input::Aborted(_) | Input::Failed => self.stream_failed(None),
            },
        }
    }

    pub(super) fn fail_connection(&mut self, breach: Breach) -> ReadErrorOf<S> {
        self.give_up(GivenUp::done, |cancellation| {
            cancellation.fail_connection(breach.connection_error());
        });
        breach.into_error()
    }

    /// The message is malformed: stops the peer with H3_MESSAGE_ERROR.
    pub(super) fn malformed(&mut self, source: MalformedMessageError) -> ReadErrorOf<S> {
        self.stop(ErrorCode::H3_MESSAGE_ERROR);
        ReadRequestStreamError::Malformed { source }
    }

    /// The stream failed with `source`, or because the connection ended.
    pub(super) fn stream_failed(&mut self, source: Option<StreamErrorOf<S>>) -> ReadErrorOf<S> {
        self.give_up(GivenUp::done, CancelOnDrop::cancel_now);
        match (connection_ended(self.connection.shared()), source) {
            (Some(ended), _) => ended.into(),
            (None, Some(source)) => source.into(),
            (None, None) => ReadRequestStreamError::Failed,
        }
    }

    /// Begins a read of the next frame, or goes on with one.
    pub(super) fn next(&mut self) -> Result<Next<MetaOf<S>>, ReadErrorOf<S>> {
        match self.input {
            Input::Ended => return Ok(Next::Ended),
            Input::Aborted(_) | Input::Failed => return Err(self.no_stream()),
            Input::Unread(_) | Input::Frames { .. } => {}
        }
        if let Some(reason) = self.aborted() {
            return Err(ReadRequestStreamError::aborted(reason));
        }
        let remaining = self.remaining_data();
        if let DataUse::Skipping(before) = self.data_use
            && remaining != Some(before)
        {
            // A previous frame read was canceled after discarding body bytes.
            self.data_use = DataUse::Incomplete;
        }
        if let Some(left @ 1..) = remaining {
            match self.data_use {
                DataUse::Stream => return Err(ReadRequestStreamError::UnreadDataPayload),
                DataUse::Frame => self.data_use = DataUse::Skipping(left),
                DataUse::Skipping(_) | DataUse::Incomplete => {}
            }
        } else if matches!(self.data_use, DataUse::Stream) {
            self.data_use = DataUse::Frame;
        }
        let head = match &mut self.input {
            Input::Unread(_) => return Ok(Next::First),
            Input::Frames {
                at: At::InSection, ..
            } => return Err(self.interrupted()),
            Input::Frames {
                frames,
                at: At::NotGiven,
            } => known_head(&frames.frame_ref()),
            _ => None,
        };
        head.map_or(Ok(Next::Advance), |head| self.give(head).map(Next::Give))
    }

    /// The first frame was read, as `read` says: whether there is one.
    pub(super) fn after_first(&mut self, read: First<S>) -> Result<bool, ReadErrorOf<S>> {
        match read {
            None => Err(self.no_stream()),
            Some(Err(error)) => Err(self.read_failed(error.into())),
            Some(Ok(None)) => self.end().map(|()| false),
            Some(Ok(Some(state))) => {
                match core::mem::replace(&mut self.input, Input::Failed) {
                    Input::Unread(io) => {
                        self.input = Input::Frames {
                            frames: FrameStream::from_parts(FrameStreamParts { io, state }),
                            at: At::NotGiven,
                        };
                    }
                    other => self.input = other,
                }
                Ok(true)
            }
        }
    }

    /// The stream moved to its next known frame, as `advanced` says: that
    /// frame, or `None` at the end of the message.
    pub(super) fn after_advance(
        &mut self,
        advanced: Advanced<S>,
    ) -> Result<Option<Head>, ReadErrorOf<S>> {
        if matches!(self.data_use, DataUse::Skipping(_)) {
            self.data_use = DataUse::Frame
        }
        match advanced {
            None => Err(self.no_stream()),
            Some(Err(error)) => Err(self.read_failed(error.into())),
            Some(Ok(false)) => self.end().map(|()| None),
            Some(Ok(true)) => match &mut self.input {
                Input::Frames { frames, at } => {
                    *at = At::NotGiven;
                    // invariant: the read stops only at a frame of a known type.
                    Ok(Some(
                        known_head(&frames.frame_ref()).expect("a known frame"),
                    ))
                }
                _ => Err(self.no_stream()),
            },
        }
    }

    /// Checks the frame the stream is at against the message, and gives it.
    pub(super) fn give(&mut self, head: Head) -> Result<Seen<MetaOf<S>>, ReadErrorOf<S>> {
        match head {
            Head::Data { length } => {
                self.data(length)?;
                let Input::Frames { frames, .. } = &mut self.input else {
                    return Err(self.no_stream());
                };
                let frame = frames.frame_ref();
                // The stream dispatch selected DATA before giving this frame.
                let header = (*frame.header())
                    .try_into_type::<DataFrameType>()
                    .expect("the current frame is DATA");
                Ok(Seen::Data(header.cloned()))
            }
            Head::Headers => {
                let kind = self.headers_kind()?;
                self.begin_section()?;
                Ok(Seen::Headers(kind))
            }
            Head::PushPromise => Err(self.push_promise()),
        }
    }

    /// Checks and counts a DATA frame of `length` octets, which is given.
    pub(super) fn data(&mut self, length: u64) -> Result<(), ReadErrorOf<S>> {
        let content = match self.stage {
            Stage::Head => {
                return Err(self.fail_connection(Breach::FrameOrder(match R::ROLE {
                    Role::Server => FrameOrderError::RequestWithoutHeaders,
                    Role::Client => FrameOrderError::ResponseWithoutHeaders,
                })));
            }
            Stage::Trailers => {
                return Err(
                    self.fail_connection(Breach::FrameOrder(FrameOrderError::FrameAfterTrailers))
                );
            }
            Stage::Content(content) => content,
        };
        let received = self.received.saturating_add(length);
        if let Content::Message {
            announced: Some(announced),
            ..
        } = content
            && received > announced
        {
            return Err(
                self.malformed(MalformedMessageError::ContentLengthMismatch {
                    announced,
                    received,
                }),
            );
        }
        self.received = received;
        if let Input::Frames { at, .. } = &mut self.input {
            *at = At::Given;
        }
        Ok(())
    }

    /// What the HEADERS frame the stream is at holds.
    pub(super) fn headers_kind(&mut self) -> Result<HeadersKind, ReadErrorOf<S>> {
        let order = match self.stage {
            Stage::Head => {
                return Ok(match R::ROLE {
                    Role::Server => HeadersKind::Request,
                    Role::Client => HeadersKind::Response,
                });
            }
            Stage::Trailers => FrameOrderError::FrameAfterTrailers,
            Stage::Content(Content::Tunnel) => FrameOrderError::FrameInTunnel,
            Stage::Content(Content::Message {
                forbid_trailers: true,
                ..
            }) => return Err(self.malformed(MalformedMessageError::TrailersForbidden)),
            Stage::Content(content @ Content::Message { .. }) => {
                return match self.mismatch(content) {
                    Some(source) => Err(self.malformed(source)),
                    None => Ok(HeadersKind::Trailers),
                };
            }
        };
        Err(self.fail_connection(Breach::FrameOrder(order)))
    }

    /// A PUSH_PROMISE frame came: a tunnel takes no frame but DATA, and
    /// elsewhere no push is allowed.
    pub(super) fn push_promise(&mut self) -> ReadErrorOf<S> {
        self.fail_connection(match self.stage {
            Stage::Content(Content::Tunnel) => Breach::FrameOrder(FrameOrderError::FrameInTunnel),
            _ => Breach::PushNotAllowed,
        })
    }

    /// Fewer octets came than the head announced.
    const fn mismatch(&self, content: Content) -> Option<MalformedMessageError> {
        match content {
            Content::Message {
                announced: Some(announced),
                ..
            } if announced != self.received => Some(MalformedMessageError::ContentLengthMismatch {
                announced,
                received: self.received,
            }),
            _ => None,
        }
    }

    /// From here on, a read dropped leaves the component abandoned.
    fn begin_section(&mut self) -> Result<(), ReadErrorOf<S>> {
        let Input::Frames { frames, at } = &mut self.input else {
            return Err(self.no_stream());
        };
        let length = frames.payload_remaining();
        // A payload over the limit holds a section that is too large whatever
        // it holds, and is not read.
        if length > maximum_payload_length() {
            return Err(
                self.malformed(MalformedMessageError::FieldSectionPayloadTooLong { length })
            );
        }
        *at = At::InSection;
        Ok(())
    }

    /// The stream ended at a frame boundary. Nothing is sent to the peer,
    /// which has ended it.
    fn end(&mut self) -> Result<(), ReadErrorOf<S>> {
        self.cancellation.ended();
        if let Some(io) = self.take_io() {
            self.given_up.done(io);
        }
        let content = match self.stage {
            Stage::Head => return Err(ReadRequestStreamError::Incomplete),
            Stage::Content(content) => content,
            Stage::Trailers => {
                self.input = Input::Ended;
                return Ok(());
            }
        };
        if let Some(source) = self.mismatch(content) {
            return Err(ReadRequestStreamError::Malformed { source });
        }
        self.input = Input::Ended;
        Ok(())
    }
}

/// The family of [`HttpReceive`].
pub struct HttpReceiveSource<S, R>(Marker<(S, R)>);

/// An `HttpReceive` lent to one poll. What it holds is private: it is
/// passed on to the frames of this crate, and gives no access to the stream.
///
/// The underlying component stays private.
///
/// ```compile_fail,E0616
/// use hatate_connection::{HttpReceiveView, RequestStreamRole, SharedConnection};
/// fn exchange<S:SharedConnection,R:RequestStreamRole>(one:HttpReceiveView<'_,S,R>,other:HttpReceiveView<'_,S,R>) {
///     core::mem::swap(one.http,other.http);
/// }
/// ```
///
/// A holder cannot shorten the lifetime of a saved view to lend it again.
///
/// ```compile_fail,E0597
/// use hatate_connection::{HttpReceiveView, Server, SharedConnection};
/// fn lend<'v, S: SharedConnection>(_: &'v (), _: HttpReceiveView<'v, S, Server>) {}
/// fn reuse<S: SharedConnection + 'static>(view: HttpReceiveView<'static, S, Server>) {
///     let loan = ();
///     lend(&loan, view);
/// }
/// ```
pub struct HttpReceiveView<'v, S: SharedConnection, R: RequestStreamRole> {
    pub(super) http: &'v mut ReceiveState<S, R>,
    /// Keeps a view from being shortened to the borrow of another end.
    _invariant: Marker<&'v ()>,
}

impl<S: SharedConnection, R: RequestStreamRole> ReceiverFamily for HttpReceiveSource<S, R> {
    type ReceiverView<'v>
        = HttpReceiveView<'v, S, R>
    where
        Self: 'v;
}

struct Project;
impl<S: SharedConnection, R: RequestStreamRole> ViewProjection<Lent<Direct<ReceiveState<S, R>>>>
    for Project
{
    type State = [(); 0];
    type Family = HttpReceiveSource<S, R>;
    fn project<'v>(
        view: ViewLoan<'v, Direct<ReceiveState<S, R>>>,
        _: &'v mut [(); 0],
    ) -> HttpReceiveView<'v, S, R>
    where
        Lent<Direct<ReceiveState<S, R>>>: 'v,
        Self::Family: 'v,
    {
        HttpReceiveView {
            http: view
                .project(|access| access.into_pin().get_pin_mut())
                .get_mut(),
            _invariant: PhantomData,
        }
    }
}
impl<S: SharedConnection, R: RequestStreamRole> ProvideAccess for HttpReceive<S, R> {
    type AccessFamily = HttpReceiveSource<S, R>;
    type Lentness = AtHand;
    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = AtHand> {
        project_access::<_, Project>(&mut self.0, &mut [])
    }
}
impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    /// Stops the peer with the given code and cancels outstanding QPACK work.
    pub fn stop_sending(mut self, code: ErrorCode) {
        self.stop_in_place(code)
    }
    pub(super) fn stop_in_place(&mut self, code: ErrorCode) {
        let state = &mut self.0.0;
        state.abort_in_read();
        if !matches!(state.input, Input::Aborted(_)) {
            state.stop(code);
        }
    }
    #[doc(hidden)]
    pub const fn defer_stops(&mut self) {
        self.0.0.defer_stops()
    }
}
