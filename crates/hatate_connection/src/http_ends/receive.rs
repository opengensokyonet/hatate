//! The receiving component of a request stream, and the capability of an end
//! to lend it.
use core::{fmt, marker::PhantomData, pin::Pin};

use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::DataFrameType,
    poisonable::Poisonable,
    stream::{
        FrameStream, FrameStreamParts, FrameStreamState, NextFrameError, ReadFirstFrameError,
        kind::RequestStreamKind,
    },
};
use nitori_call::{
    AccessPlan, AtHand, Direct, DirectAccess, Lent, ProvideAccess, Receiver, ReceiverFamily,
    ViewLoan, ViewProjection, project_access,
};
use nitori_io::Value;
use sakuya_var_int::VarIntField;

use super::Marker;
use crate::{
    ConnectionHandle, FrameHeader, HeadersKind, LayerOf, ReadRequestStreamError, RequestStreamRole,
    SharedConnection,
    codeless::{CodelessReceiveStream, StoppedOnDrop},
    error::{FrameOrderError, StreamReadError},
    head::MalformedMessageError,
    message::{CancelOnDrop, connection_ended, maximum_payload_length},
    origins::Meta,
    protocol::{RequestAbort, streams::Wires},
    quic::{ReceiveError, StreamId},
    request_reader::{
        content::Content,
        fault::{Breach, Fault},
        input::{Head, known_head},
        stop_on_drop,
    },
    request_record::RequestRecord,
    state::{RequestFrames, RequestIo, RequestReceiveEnd},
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
pub struct HttpReceive<S: SharedConnection, R: RequestStreamRole> {
    connection: ConnectionHandle<S>,
    pub(super) id: StreamId,
    pub(super) request: RequestRecord,
    pub(super) input: Input<S>,
    pub(super) stage: Stage,
    /// The octets of the DATA frames so far, as their lengths say.
    received: u64,
    pub(super) message: R::Incoming,
    pub(super) cancellation: CancelOnDrop<S>,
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

/// Nothing of it is pinned structurally.
impl<S: SharedConnection, R: RequestStreamRole> Unpin for HttpReceive<S, R> {}

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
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
        Self {
            cancellation: CancelOnDrop::new(shared.clone(), id),
            connection: ConnectionHandle::new(shared),
            id,
            request,
            input,
            stage: Stage::Head,
            received: 0,
            message: R::Incoming::default(),
        }
    }

    pub(super) const fn connection(&self) -> &ConnectionHandle<S> {
        &self.connection
    }

    /// Gives the stream up; nothing is read after it.
    pub(super) fn take_io(&mut self) -> Option<RequestIo<S::Composition>> {
        match core::mem::replace(&mut self.input, Input::Failed) {
            Input::Unread(io) => Some(io.into_inner()),
            Input::Frames { frames, .. } => Some(frames.into_io()),
            Input::Ended | Input::Aborted(_) | Input::Failed => None,
        }
    }

    /// Stops the peer with `code`, and reads no more.
    pub(super) fn stop(&mut self, code: ErrorCode) {
        if let Some(io) = self.take_io() {
            io.stop(code);
        }
        self.cancellation.cancel_now();
    }

    /// Carries out an abort of the request that is due.
    pub(super) fn aborted(&mut self) -> Option<RequestAbort> {
        let reason = self.cancellation.pending_abort(&self.request)?;
        self.stop(reason.code());
        Some(reason)
    }

    /// The same inside a read of the stream, which finds no stream then and
    /// tells the reason with [`read_failed`](Self::read_failed).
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
        drop(self.take_io());
        self.cancellation.cancel_now();
        ReadRequestStreamError::Interrupted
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
        if let Some(io) = self.take_io() {
            io.done();
        }
        self.cancellation.fail_connection(breach.connection_error());
        breach.into_error()
    }

    /// The message is malformed: stops the peer with H3_MESSAGE_ERROR.
    pub(super) fn malformed(&mut self, source: MalformedMessageError) -> ReadErrorOf<S> {
        self.stop(ErrorCode::H3_MESSAGE_ERROR);
        ReadRequestStreamError::Malformed { source }
    }

    /// The stream failed with `source`, or because the connection ended.
    pub(super) fn stream_failed(&mut self, source: Option<StreamErrorOf<S>>) -> ReadErrorOf<S> {
        if let Some(io) = self.take_io() {
            io.done();
        }
        self.cancellation.cancel_now();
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
                Ok(Seen::Data(
                    FrameHeader {
                        r#type: Value {
                            // invariant: DATA has type zero and fits every width.
                            value: VarIntField::new(DataFrameType, frame.r#type().width())
                                .expect("DATA fits every width"),
                            metadata: *frame.type_metadata(),
                        },
                        length: Value {
                            value: frame.length(),
                            metadata: *frame.length_metadata(),
                        },
                    }
                    .cloned(),
                ))
            }
            Head::Headers => {
                let kind = self.headers_kind()?;
                self.begin_section()?;
                Ok(Seen::Headers(kind))
            }
            Head::PushPromise => Err(self.push_promise()),
            // invariant: the end of the stream is no frame to give.
            Head::End => unreachable!("the end of the stream is not given as a frame"),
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
            io.done();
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
/// Code that is generic over the end gets the view:
///
/// ```
/// use core::pin::Pin;
/// use hatate_connection::{HttpReceiveView, LendHttpReceive};
/// use nitori_call::Receiver;
///
/// fn lent<E: Receiver<Family: LendHttpReceive> + Unpin>(
///     end: &mut E,
/// ) -> HttpReceiveView<
///     '_,
///     <E::Family as LendHttpReceive>::Connection,
///     <E::Family as LendHttpReceive>::Role,
/// > {
///     <E::Family as LendHttpReceive>::http_receive(Pin::new(end).view())
/// }
/// ```
///
/// It cannot exchange the components of two ends under their frames:
///
/// ```compile_fail,E0616
/// use core::pin::Pin;
/// use hatate_connection::LendHttpReceive;
/// use nitori_call::Receiver;
///
/// fn exchange<E: Receiver<Family: LendHttpReceive> + Unpin>(one: &mut E, other: &mut E) {
///     let one = <E::Family as LendHttpReceive>::http_receive(Pin::new(one).view());
///     let other = <E::Family as LendHttpReceive>::http_receive(Pin::new(other).view());
///     core::mem::swap(one.http, other.http);
/// }
/// ```
pub struct HttpReceiveView<'v, S: SharedConnection, R: RequestStreamRole> {
    pub(super) http: &'v mut HttpReceive<S, R>,
}

impl<S: SharedConnection, R: RequestStreamRole> ReceiverFamily for HttpReceiveSource<S, R> {
    type ReceiverView<'v>
        = HttpReceiveView<'v, S, R>
    where
        Self: 'v;
}

impl<S: SharedConnection, R: RequestStreamRole> Receiver for HttpReceive<S, R> {
    type Family = HttpReceiveSource<S, R>;

    fn view<'v>(self: Pin<&'v mut Self>) -> HttpReceiveView<'v, S, R>
    where
        Self::Family: 'v,
    {
        HttpReceiveView {
            http: self.get_mut(),
        }
    }
}

/// The family of a receiving end that has an `HttpReceive`, and lends it.
pub trait LendHttpReceive: ReceiverFamily {
    /// The connection of the stream.
    type Connection: SharedConnection;
    /// The role of this endpoint.
    type Role: RequestStreamRole;

    /// The component, out of the view of the end.
    fn http_receive<'v>(
        view: Self::ReceiverView<'v>,
    ) -> HttpReceiveView<'v, Self::Connection, Self::Role>
    where
        Self: 'v;
}

impl<S: SharedConnection, R: RequestStreamRole> LendHttpReceive for HttpReceiveSource<S, R> {
    type Connection = S;
    type Role = R;

    fn http_receive<'v>(view: HttpReceiveView<'v, S, R>) -> HttpReceiveView<'v, S, R>
    where
        Self: 'v,
    {
        view
    }
}

/// A receiving end that lends its [`HttpReceive`], or a borrow of one.
pub trait HttpReceiveEnd: Receiver<Family: LendHttpReceive> + Unpin {}
impl<E: Receiver<Family: LendHttpReceive> + Unpin> HttpReceiveEnd for E {}

/// The connection of the end `E`.
pub(super) type ConnectionOf<E> = <<E as Receiver>::Family as LendHttpReceive>::Connection;
/// The role of the end `E`.
pub(super) type RoleOf<E> = <<E as Receiver>::Family as LendHttpReceive>::Role;

/// Reads the frames of the message through the end `E`.
///
/// It is an access to what the end lends, and no receiver itself, so that a
/// frame is decoded from it in one way only. An end borrowed as `&mut E` can
/// be read too.
pub struct RequestStreamReader<E> {
    end: DirectAccess<E>,
}

impl<E> RequestStreamReader<E> {
    /// Reads through `end`.
    pub const fn new(end: E) -> Self {
        Self {
            end: DirectAccess(end),
        }
    }

    /// The end.
    pub fn into_end(self) -> E {
        self.end.0
    }
}

impl<E: HttpReceiveEnd> RequestStreamReader<E> {
    pub(super) fn view(&mut self) -> HttpReceiveView<'_, ConnectionOf<E>, RoleOf<E>> {
        <E::Family as LendHttpReceive>::http_receive(Pin::new(&mut self.end.0).view())
    }

    /// Stops the peer from sending on the stream with `code`, and reads no
    /// more.
    pub fn stop_sending(&mut self, code: ErrorCode) {
        let http = self.view().http;
        if http.aborted().is_none() {
            http.stop(code);
        }
    }
}

impl<E> fmt::Debug for RequestStreamReader<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestStreamReader")
            .finish_non_exhaustive()
    }
}

struct ToHttp<E>(PhantomData<fn() -> E>);

impl<E: HttpReceiveEnd> ViewProjection<Lent<Direct<E>>> for ToHttp<E> {
    type State = [(); 0];
    type Family = HttpReceiveSource<ConnectionOf<E>, RoleOf<E>>;

    fn project<'v>(
        view: ViewLoan<'v, Direct<E>>,
        _: &'v mut [(); 0],
    ) -> HttpReceiveView<'v, ConnectionOf<E>, RoleOf<E>>
    where
        Lent<Direct<E>>: 'v,
        Self::Family: 'v,
    {
        let end = view.project(|access| access.into_pin().get_pin_mut());
        <E::Family as LendHttpReceive>::http_receive(end.view())
    }
}

impl<E: HttpReceiveEnd> ProvideAccess for RequestStreamReader<E> {
    type AccessFamily = HttpReceiveSource<ConnectionOf<E>, RoleOf<E>>;
    type Lentness = AtHand;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = AtHand> {
        project_access::<_, ToHttp<E>>(&mut self.end, &mut [])
    }
}
