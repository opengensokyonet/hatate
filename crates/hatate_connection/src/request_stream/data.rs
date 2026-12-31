//! Writing DATA frames: a whole one, or its head and then its payload.
use core::{
    future::poll_fn,
    num::NonZeroU64,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use bytes::Buf;
use hatate_wire::frame::{
    DataFrameType, Frame, FrameHeader, Http3FrameType, NewFrameError,
    codec::{EncodePayloadError, EncodeTlvError, WriteHeaderError},
};
use nitori_call::{
    AccessPlan, CallSlot, Emitter, IntoReceiverAccess, Lent, Operation, ProvideAccess, Receiver,
    ReceiverAccess, ReceiverFamily, ReceiverSlot, Start, ViewLoan, ViewProjection, project_access,
};
use nitori_codec::{
    EncodeInto, EncodeOn, Widen,
    host::EncodeOperation,
    staged::{KeepsIo, MapIo},
};
use nitori_io::{AtEnd, Combine, ExactLen, Write, WriteResult};
use sakuya_var_int::{OutOfRangeError, VarInt, VarIntField, stream::WriteVarIntError};
use snafu::Snafu;

use super::{
    Marker,
    checks::{self, Stage},
    noting::var_int_failure,
    send::{
        FrameSink, HttpSendSource, HttpSendView, SendErrorOf, SendState, Step, WriteErrorOf,
        poll_stream, with_http,
    },
};
use crate::{
    RequestStreamRole, SharedConnection, WriteRequestStreamError,
    message::{Interrupted as _, SendFailure, SendFamily, connection_ended},
    request_record::RequestRecord,
    waiting::{WaitingWrite, WriteClaim},
};

/// The head of a DATA frame of `len` octets, encoded into a
/// [`HttpSend`](super::HttpSend), which gives the
/// [`DataPayloadSink`] that its payload is written to.
#[derive(Clone, Copy, Debug)]
pub struct DataFrameHead {
    /// The length of the payload.
    pub len: u64,
}

/// A DATA frame with the payload `P`, encoded into a
/// [`HttpSend`](super::HttpSend). The payload becomes an
/// access ([`IntoReceiverAccess`]) before the order of the frames is checked,
/// and tells its length before anything is written.
///
/// A write that waits for the payload, or for its length, fails when the
/// connection ends. Once it has ended, a payload that fails, or that fails to
/// tell its length, is reported as
/// [`ConnectionEnded`](WriteRequestStreamError::ConnectionEnded), as later
/// writes are.
#[derive(Clone, Copy, Debug)]
pub struct Data<P>(pub P);

/// What the payload of a [`Data`] is written to: the stream, up to the length
/// of the frame.
pub type WholeDataSink<'s, 'a, 'b, S> =
    nitori_io::adapters::WriteLimit<&'a mut ReceiverSlot<'s, FrameSink<S>>, VarInt, &'b mut VarInt>;

/// The failure of `P` telling its length.
type LengthErrorOf<P> = <<P as ReceiverAccess>::Family as AtEnd>::RemainderError;

/// Writes the Type and the Length of a DATA frame.
struct WriteHead(VarInt);

impl<F: Write<(), Report: Combine>> Operation<F> for WriteHead {
    type Output = Result<(), WriteVarIntError<F::Error>>;
    type Yield = !;
}

impl<'s, F: Write<(), Report: Combine>> Start<'s, ReceiverSlot<'s, F>> for WriteHead {
    type Fut = impl Future<Output = Result<(), WriteVarIntError<F::Error>>>;

    fn start(self, io: ReceiverSlot<'s, F>, _: Emitter<'s, !>) -> Self::Fut {
        async move {
            // DATA has type zero, outside the HTTP/2 legacy set.
            FrameHeader::new(DataFrameType, self.0)
                .expect("DATA is an HTTP/3 frame")
                .encode_into(io)
                .await
                .map(drop)
                .map_err(|error| match error {
                    WriteHeaderError::Type { source } | WriteHeaderError::Length { source } => {
                        source
                    }
                })
        }
    }
}

/// Where a frame begins.
pub(super) struct Begun<S: SharedConnection> {
    pub(super) waiting: WaitingWrite<S>,
    /// The stage of the message.
    pub(super) stage: Stage,
}

impl<S: SharedConnection, R: RequestStreamRole> SendState<S, R> {
    /// Whether a DATA frame may begin, and where it does.
    pub(super) fn begin_data<L, E>(&mut self) -> Result<Begun<S>, WriteErrorOf<S, L, E>> {
        if self.request.writing() && (self.step != Step::Ready || self.stage == Stage::Head) {
            return Err(self.refused(WriteRequestStreamError::WriteBusy));
        }
        self.ready::<WriteErrorOf<S, L, E>>()?;
        if let Some(ended) = connection_ended(self.connection.shared()) {
            return Err(ended.into());
        }
        // The request may have been aborted since the first look.
        checks::data(self.stage).map_err(|failure| self.refused(failure))?;
        Ok(Begun {
            waiting: self.waiting(),
            stage: self.stage,
        })
    }

    /// The same for a payload of `length` octets, with the Length to write.
    pub(super) fn begin_data_of(
        &mut self,
        length: u64,
    ) -> Result<(Begun<S>, VarInt), WriteErrorOf<S>> {
        let mut begun = self.begin_data()?;
        if !begun.waiting.claim() {
            return Err(self.refused(WriteRequestStreamError::WriteBusy));
        }
        let length = VarInt::new(length).map_err(|_| {
            self.refused(WriteRequestStreamError::PayloadTooLong {
                length: length.into(),
            })
        })?;
        Ok((begun, length))
    }

    /// Writing the head of a DATA frame failed with `failure`, before or after
    /// the stream had `taken` an octet of it. The stream stays inside a frame
    /// that it took in part, or that a write of it took nothing of.
    pub(super) fn head_failed<L, E>(
        &mut self,
        failure: SendFailure<SendErrorOf<S>>,
        taken: bool,
    ) -> WriteErrorOf<S, L, E> {
        if let (SendFailure::Stream(_), false) = (&failure, taken) {
            self.step = Step::Ready;
        }
        self.failed(failure)
    }
}

impl<'x, A, S, R> EncodeOn<&'x mut A> for DataFrameHead
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpSendSource<S, R>>,
{
    type Output = DataPayloadSink<A>;
    type Error = WriteErrorOf<S>;
    type Encoded = KeepsIo<DataPayloadSink<A>>;
    type EncodingOn = impl Future<Output = Result<Self::Encoded, Self::Error>>;

    fn encode_on(self, io: &'x mut A) -> Self::EncodingOn {
        async move {
            let (Begun { mut waiting, stage }, length) =
                with_http(io, |http| http.begin_data_of(self.len)).await?;
            let mut operation = Some(WriteHead(length));
            let mut call = pin!(CallSlot::<FrameSink<S>, WriteHead>::new());
            let mut taken = false;
            let request = poll_stream(io, &mut waiting, |http, waiting, cx| {
                http.poll_frame::<_, WriteErrorOf<S>>(cx, stage, &mut taken, waiting, |view, cx| {
                    call.as_mut().poll_with(view, cx, |_| operation.take())
                })
                .map(|written| {
                    // invariant: the first poll starts the operation.
                    written?
                        .expect("the head is being written")
                        .map_err(|source| {
                            http.head_failed::<!, !>(var_int_failure(source), taken)
                        })?;
                    http.step = NonZeroU64::new(length.get())
                        .map_or(Step::Ready, |remaining| Step::InPayload { remaining });
                    Ok::<_, WriteErrorOf<S>>(http.request.clone())
                })
            })
            .await?;
            let missing = MissingPayload {
                request,
                octets: length.get(),
                claim: (length.get() != 0).then(|| waiting.take_claim()),
            };
            Ok(KeepsIo::new(|io| DataPayloadSink { io, missing }))
        }
    }
}

/// The payload of a DATA frame whose head was written, written through the
/// writer `W`.
///
/// It knows the stream of the frame, and it and the component both know how
/// many octets are missing. A write goes through only while they agree: a sink
/// whose writer was exchanged for another one writes nothing into the frames
/// of that one. Dropped with octets missing, it leaves the writer abandoned. A
/// write that fails, or that takes nothing though it is given octets, leaves
/// the writer abandoned too, and this sink writes no more.
#[derive(Debug)]
#[must_use = "complete the DATA payload before releasing the writer"]
pub struct DataPayloadSink<W> {
    io: W,
    missing: MissingPayload,
}

/// What is missing of the payload of a DATA frame.
#[derive(Debug)]
struct MissingPayload {
    /// The request of the frame, which no other stream has.
    request: RequestRecord,
    octets: u64,
    claim: Option<WriteClaim>,
}

impl<W> DataPayloadSink<W> {
    /// The octets that are missing.
    pub const fn remaining(&self) -> u64 {
        self.missing.octets
    }

    /// The writer, past the frame.
    ///
    /// # Errors
    ///
    /// Octets are missing: this sink, to write them.
    pub fn finish(self) -> Result<W, Self> {
        if self.remaining() == 0 {
            Ok(self.io)
        } else {
            Err(self)
        }
    }
}

impl<W> MapIo for DataPayloadSink<W> {
    type Io = W;
    type With<U> = DataPayloadSink<U>;

    fn map_io<U>(self, f: impl FnOnce(W) -> U) -> DataPayloadSink<U> {
        DataPayloadSink {
            io: f(self.io),
            missing: self.missing,
        }
    }
}

/// Why the payload of a DATA frame was not written.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum WriteDataPayloadError<W> {
    /// The bytes are more than the frame has room for. None was written.
    #[snafu(display("the bytes are more than the DATA frame has room for"))]
    PastEnd,
    /// The writer is not where this sink left it: it is the writer of another
    /// stream, or a write of the payload failed.
    #[snafu(display("the writer is not inside this DATA frame"))]
    NotInFrame,
    /// The writer failed.
    #[snafu(display("the DATA frame could not be written"))]
    Writer {
        /// Why.
        source: WriteRequestStreamError<W>,
    },
}

/// The family of [`DataPayloadSink`].
pub struct DataPayloadSource<S, R>(Marker<(S, R)>);

/// The view of [`DataPayloadSource`].
pub struct DataPayloadView<'v, S: SharedConnection, R: RequestStreamRole> {
    http: &'v mut SendState<S, R>,
    missing: &'v mut MissingPayload,
}

impl<S: SharedConnection, R: RequestStreamRole> ReceiverFamily for DataPayloadSource<S, R> {
    type ReceiverView<'v>
        = DataPayloadView<'v, S, R>
    where
        Self: 'v;
}

struct ToPayload;

impl<S: SharedConnection, R: RequestStreamRole> ViewProjection<Lent<HttpSendSource<S, R>>>
    for ToPayload
{
    type State = MissingPayload;
    type Family = DataPayloadSource<S, R>;

    fn project<'v>(
        view: ViewLoan<'v, HttpSendSource<S, R>>,
        missing: &'v mut MissingPayload,
    ) -> DataPayloadView<'v, S, R>
    where
        Lent<HttpSendSource<S, R>>: 'v,
        Self::Family: 'v,
    {
        fn http<'a, S: SharedConnection, R: RequestStreamRole>(
            view: Pin<&'a mut HttpSendView<'_, S, R>>,
        ) -> Pin<&'a mut SendState<S, R>> {
            Pin::new(&mut *view.get_mut().http)
        }
        DataPayloadView {
            http: view.project(|access| http(access.into_pin())).get_mut(),
            missing,
        }
    }
}

impl<S, R, A> ProvideAccess for DataPayloadSink<A>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpSendSource<S, R>>,
{
    type AccessFamily = DataPayloadSource<S, R>;
    type Lentness = A::Lentness;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, ToPayload>(&mut self.io, &mut self.missing)
    }
}

impl<S: SharedConnection, R: RequestStreamRole> Write<()> for DataPayloadSource<S, R> {
    type Error = WriteDataPayloadError<SendErrorOf<S>>;
    type Report = <SendFamily<S> as Write<()>>::Report;

    fn poll_write<'v, D: Buf + ?Sized>(
        view: Pin<&mut DataPayloadView<'v, S, R>>,
        cx: &mut Context<'_>,
        input: &mut D,
        options: &(),
    ) -> Poll<WriteResult<Self, ()>>
    where
        Self: 'v,
    {
        let DataPayloadView { http, missing } = view.get_mut();
        if !http.request.same_request(&missing.request) {
            return Poll::Ready(Err(WriteDataPayloadError::NotInFrame));
        }
        if let Some(reason) = http.aborted() {
            missing.claim = None;
            return Poll::Ready(Err(WriteDataPayloadError::Writer {
                source: WriteRequestStreamError::aborted(reason),
            }));
        }
        // Octets are missing where there is a frame to write into.
        let remaining = NonZeroU64::new(missing.octets);
        if remaining.is_some_and(|remaining| http.step != Step::InPayload { remaining }) {
            return Poll::Ready(Err(match connection_ended(http.connection.shared()) {
                Some(ended) => WriteDataPayloadError::Writer {
                    source: ended.into(),
                },
                None => WriteDataPayloadError::NotInFrame,
            }));
        }
        if input.remaining() as u64 > missing.octets {
            return Poll::Ready(Err(WriteDataPayloadError::PastEnd));
        }
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        let Some(stream) = &mut http.stream else {
            return Poll::Ready(Err(WriteDataPayloadError::NotInFrame));
        };
        // This is what stays if the stream unwinds, fails or takes nothing:
        // what it has of these octets is not known then.
        // The claim also ends if polling the stream unwinds.
        let claim = missing.claim.take();
        let before = core::mem::replace(&mut http.step, Step::InFrame);
        let written = {
            let stream = pin!(Pin::new(stream).view());
            SendFamily::<S>::poll_write(stream, cx, input, options)
        };
        let Poll::Ready(written) = written else {
            http.step = before;
            missing.claim = claim;
            return Poll::Pending;
        };
        let written = written.map_err(|source| WriteDataPayloadError::Writer {
            source: http.failed(SendFailure::Stream(source)),
        })?;
        if let Some(segment) = &written {
            missing.octets -= segment.count.get() as u64;
            if missing.octets != 0 {
                missing.claim = claim;
            }
            http.step = NonZeroU64::new(missing.octets)
                .map_or(Step::Ready, |remaining| Step::InPayload { remaining });
        }
        Poll::Ready(Ok(written))
    }
}

// Exact lengths can use a small integer (infallible), usize, u64 or u128.
// Keep the rejected count intact, including the total size of a capsule.
trait RejectedLength {
    fn rejected_length(self) -> u128;
}

impl RejectedLength for ! {
    fn rejected_length(self) -> u128 {
        self
    }
}

impl<N: Copy + Widen<u128>> RejectedLength for OutOfRangeError<N> {
    fn rejected_length(self) -> u128 {
        self.value().widen()
    }
}

impl<'x, A, S, R, P, O, E> EncodeOn<&'x mut A> for Data<P>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpSendSource<S, R>>,
    P: IntoReceiverAccess,
    P::Access: ReceiverAccess<Family: ExactLen>,
    VarIntField<VarInt>:
        TryFrom<<<P::Access as ReceiverAccess>::Family as ExactLen>::Length, Error: RejectedLength>,
    for<'s, 'a, 'b> P::Access: EncodeInto<WholeDataSink<'s, 'a, 'b, S>, Output = O, Error = E>,
{
    type Output = O;
    type Error = WriteErrorOf<S, LengthErrorOf<P::Access>, E>;
    type EncodingOn = impl Future<Output = Result<O, Self::Error>>;

    fn encode_on(self, io: &'x mut A) -> Self::EncodingOn {
        async move {
            // The payload may do something as it becomes an access, which comes
            // before the checks.
            let payload = self.0.into_receiver_access();
            let Begun { mut waiting, stage } = with_http(io, |http| http.begin_data()).await?;
            let told = {
                let mut frame = pin!(Frame::new_async(Http3FrameType::Data, payload));
                poll_fn(|cx| match frame.as_mut().poll(cx) {
                    Poll::Ready(frame) => Poll::Ready(Ok(frame)),
                    Poll::Pending => io.poll_access(cx, |access, cx| {
                        let http = &mut *access.into_pin().get_mut().http;
                        if !waiting.is_for(http.id, &http.request) {
                            return Poll::Ready(Err(WriteRequestStreamError::Interrupted));
                        }
                        http.waits(&mut waiting, cx)
                    }),
                })
                .await?
            };
            let told = told.map_err(|error| match error {
                NewFrameError::Length { source } => {
                    WriteRequestStreamError::PayloadLengthUnknown { source }
                }
                NewFrameError::TooLong { source } => WriteRequestStreamError::PayloadTooLong {
                    length: source.rejected_length(),
                },
                // invariant: DATA is a frame type of HTTP/3.
                NewFrameError::Http2Type { .. } => unreachable!("DATA is a type of HTTP/3"),
            });
            let frame = match told {
                Ok(frame) => frame,
                // An abort or the end of the connection may be why.
                Err(failure) => {
                    let mut failure = Some(failure);
                    return poll_stream(io, &mut waiting, |http, _, _| {
                        // invariant: the poll that takes it is ready.
                        let failure = failure.take().expect("the failure is told once");
                        Poll::Ready(Err(http.refused(failure)))
                    })
                    .await;
                }
            };
            if !waiting.claim() {
                return poll_stream(io, &mut waiting, |http, _, _| {
                    Poll::Ready(Err(http.refused(WriteRequestStreamError::WriteBusy)))
                })
                .await;
            }
            let mut operation = Some(EncodeOperation::new(frame));
            let mut call = pin!(CallSlot::<FrameSink<S>, _>::new());
            let mut taken = false;
            poll_stream(io, &mut waiting, |http, waiting, cx| {
                let written = ready!(http.poll_frame::<_, Self::Error>(
                    cx,
                    stage,
                    &mut taken,
                    waiting,
                    |view, cx| call.as_mut().poll_with(view, cx, |_| operation.take()),
                ))?;
                // invariant: the first poll starts the operation.
                Poll::Ready(match written.expect("the frame is being written") {
                    Ok(written) => {
                        http.step = Step::Ready;
                        Ok(written.payload)
                    }
                    Err(EncodeTlvError::Header {
                        source:
                            WriteHeaderError::Type { source } | WriteHeaderError::Length { source },
                    }) => Err(http.head_failed(var_int_failure(source), taken)),
                    Err(EncodeTlvError::Payload {
                        source: EncodePayloadError::ShortPayload { source },
                    }) => Err(http.write_failed(WriteRequestStreamError::PayloadLength { source })),
                    Err(EncodeTlvError::Payload {
                        source: EncodePayloadError::Value { source },
                    }) => Err(http.write_failed(WriteRequestStreamError::Payload { source })),
                })
            })
            .await
        }
    }
}
