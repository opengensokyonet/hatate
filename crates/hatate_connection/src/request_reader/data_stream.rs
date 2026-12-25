//! The DATA frames of a reader read as one stream: the data stream of a
//! request stream ([RFC 9297 §3.1]), which [`DataStreamReader`] lends.
//!
//! The reader is the source of the stream ([`DataFrames`]): the payload of
//! the DATA frame it is in is one segment, read to its end, and moving into
//! the next segment ([`NextDataFrame`]) is the reader's own read of the next
//! frame with its checks. A [`SegmentJoin`] joins the segments, running the
//! move in the slot that [`DataStreamReader`] holds.
//!
//! [RFC 9297 §3.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-3.1
use core::{
    future::{Future, poll_fn},
    marker::PhantomData,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use bytes::BufMut;
use hatate_wire::{
    error_code::ErrorCode,
    frame::{
        FrameType,
        payload::{PayloadError, PayloadSource},
    },
};
use nitori_call::{
    CallSlot, Emitter, Operation, Receiver, ReceiverAccess, ReceiverFamily, ReceiverSlot,
    Segmented, Start,
};
use nitori_io::{
    AtEnd, ChunkResult, Min, Read, ReadChunk, ReadResult, Skip, adapters::SegmentJoin,
};

use super::{
    BuildHeaders, DataPayload, Head, Input, MessageReader, ReaderError, ReceiveFrame,
    ReceivedLineOf, RequestStreamReader, Stage, StartOf,
    advance::{Aborts, NextError, advance_lent},
    fault::Fault,
    frame::Payload,
    input::known_head,
};
use crate::{
    Client, ConnectionDriver, ConnectionHandle, HeadersKind, LayerOf, ReadRequestStreamError,
    RequestStreamRole, SharedConnection,
    error::StreamReadError,
    protocol::{ConnectionComposition, ReadRequest, Selected, TrackRequestStreams},
    quic::{ReceiveError, StreamId},
    shared::Operate as _,
    state::RequestFrames,
};

pin_project_lite::pin_project! {
    /// The reader of a request stream that reads the DATA frames of the
    /// message as one stream, the data stream ([RFC 9297 §3.1]), as well as
    /// frame by frame.
    ///
    /// A [`RequestStreamReader`] becomes one with
    /// [`into_data_stream_reader`](RequestStreamReader::into_data_stream_reader),
    /// and does not turn back. It holds the reader and the slot in which the
    /// data stream reads the head of its next frame across polls; that read
    /// may not move while it waits, so this reader is `!Unpin`: the
    /// application pins it, with `pin!` or `Box::pin`, and uses it through
    /// `Pin<&mut Self>`. It is the content of a message without a length
    /// that the application reads as bytes, such as the tunnel of an
    /// Extended CONNECT ([RFC 9220]), or the content of any message.
    ///
    /// # The data stream and the frames
    ///
    /// [`data_stream`](Self::data_stream) lends the data stream: the payloads
    /// of the DATA frames one after the other, to the end of the content.
    /// It reads the next frame when the payload of the one it is in is read
    /// to its end, with the checks of the reader: it skips the reserved and
    /// unknown frames, counts the DATA frames against the Content-Length,
    /// and fails as [`next_frame`](Self::next_frame) would. It ends at the
    /// end of the stream, or at the HEADERS frame of the trailers, whose
    /// field section it does not read; it ends at once before the head of
    /// the message, which [`next_frame`](Self::next_frame) gives.
    ///
    /// [`next_frame`](Self::next_frame) gives the next frame that was not
    /// given to the application: a DATA frame whose head the data stream
    /// read was given to it, and what is left of it is skipped; a HEADERS
    /// frame whose head the data stream read is given, as is a frame whose
    /// head the data stream was reading when it was dropped, which
    /// `next_frame` reads to the end first. The other way, the payload of a
    /// DATA frame that `next_frame` gave and the application read in part is
    /// read on by the data stream, from where the application stopped.
    ///
    /// So a server reads the head of a request with
    /// [`next_frame`](Self::next_frame), its content with the data stream,
    /// and its trailers with [`next_frame`](Self::next_frame) again.
    ///
    /// # Errors
    ///
    /// The data stream fails with the errors of
    /// [`next_frame`](Self::next_frame) ([`ReadRequestStreamError`]), the
    /// failure of the stream in a payload included, having told the peer as
    /// `next_frame` does; the reader reads no more, and a later read fails
    /// with [`ReadRequestStreamError::Failed`]. The trailers coming before
    /// the content is as long as the Content-Length of the head make the
    /// message malformed, by either way of reading.
    ///
    /// [RFC 9220]: https://www.rfc-editor.org/rfc/rfc9220.html
    /// [RFC 9297 §3.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-3.1
    pub struct DataStreamReader<S: SharedConnection, R: RequestStreamRole> {
        reader: RequestStreamReader<S, R>,
        #[pin]
        slot: CallSlot<DataFramesSource<S>, NextDataFrame>,
    }
}

/// The data stream that a [`DataStreamReader`] lends: its DATA frames,
/// joined.
///
/// It is a receiver of `nitori_io`, which gives [`Read`],
/// [`ReadChunk`], [`Skip`] and [`AtEnd`], and is read with the extension
/// traits of `nitori_io` that take a receiver (such as
/// `ReadChunkHostExt::read_chunk_unpin`). Its errors are
/// [`ReadRequestStreamError`].
///
/// The [`DataFrames`] that `SegmentJoin::get_mut` and
/// `SegmentJoin::into_inner` give belong with the slot of their own reader
/// only. Joined with another slot, the reader fails with
/// [`ReadRequestStreamError::Interrupted`]; the frames of two readers
/// swapped may fail the connection.
pub type DataStream<'a, S> =
    SegmentJoin<DataFrames<'a, S>, Pin<&'a mut CallSlot<DataFramesSource<S>, NextDataFrame>>>;

impl<S: SharedConnection, R: RequestStreamRole> RequestStreamReader<S, R> {
    /// Lends the message as DATA segments to a protocol that keeps its
    /// own pinned next-frame operation. Use the same operation each time
    /// until it finishes. Never mix the slots of two streams.
    #[doc(hidden)]
    pub fn data_frames(&mut self) -> DataFrames<'_, S> {
        DataFrames {
            reader: &mut self.stream,
        }
    }

    /// The reader that reads the DATA frames as one stream as well, which
    /// this reader becomes for good ([`DataStreamReader`]).
    ///
    /// If a call of `next_frame`, of this reader or of that one, was dropped
    /// while it skipped what was left of a DATA frame, the data stream reads
    /// on after what was skipped, without a sign of the gap.
    ///
    /// Take any HTTP datagram receiver before this conversion. Already
    /// issued receivers keep working. This reader cannot issue new ones.
    pub fn into_data_stream_reader(self) -> DataStreamReader<S, R> {
        if ConnectionDriver::<S::Composition>::TRACKS {
            self.stream.connection.shared().operate(|driver| {
                <S::Composition as ConnectionComposition>::Protocol::reader_converted(
                    driver,
                    self.stream.id,
                );
            });
        }
        DataStreamReader {
            reader: self,
            slot: CallSlot::new(),
        }
    }
}

impl<S: SharedConnection, R: RequestStreamRole> DataStreamReader<S, R> {
    /// The identifier of the request stream ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    pub const fn id(&self) -> StreamId {
        self.reader.id()
    }

    /// The connection handle of this request stream.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        self.reader.connection_handle()
    }

    /// The data stream: the DATA frames of the message as one stream, to the
    /// end of the content (see [the type](Self)). It borrows this reader,
    /// and allocates nothing.
    ///
    /// The [`DataFrames`] in it belong with the slot of this reader only (see
    /// [`DataStream`]): joined with another slot, the reader fails with
    /// [`ReadRequestStreamError::Interrupted`], and the frames of two readers
    /// swapped may fail the connection.
    pub fn data_stream(self: Pin<&mut Self>) -> DataStream<'_, S> {
        let this = self.project();
        SegmentJoin::borrowing(
            DataFrames {
                reader: &mut this.reader.stream,
            },
            this.slot,
        )
    }

    /// The next frame of the message that was not given to the application,
    /// as [`RequestStreamReader::next_frame`] gives it (see
    /// [the type](Self)): a DATA frame whose head the data stream read was
    /// given, and what is left of it is skipped; a HEADERS frame whose head
    /// it read was not, and is given. A read of the data stream in progress,
    /// in the middle of the head of a frame, is run to its end first, and
    /// the frame it read is given: a DATA frame with all of its payload.
    ///
    /// # Errors
    ///
    /// [`ReadRequestStreamError`], as [`RequestStreamReader::next_frame`]
    /// fails; a read of the data stream in progress that fails gives its
    /// error.
    pub fn next_frame<'a, F>(
        self: Pin<&'a mut Self>,
    ) -> impl Future<Output = Result<Option<F>, ReaderError<S>>>
    where
        F: ReceiveFrame<DataPayload<'a, S>>,
        <F::Builder as BuildHeaders>::Start:
            for<'m> From<StartOf<'m, <F::Builder as BuildHeaders>::Request, S::Choices>>,
        <F::Builder as BuildHeaders>::Line: From<ReceivedLineOf<S::Choices>>,
        Selected<S::Composition>: ReadRequest<
                <F::Builder as BuildHeaders>::Storage,
                Request = <F::Builder as BuildHeaders>::Request,
            >,
    {
        self.receive_frame::<F, F::Builder>()
    }

    // The builder has its own type parameter, as in the reader.
    async fn receive_frame<'a, F, B>(self: Pin<&'a mut Self>) -> Result<Option<F>, ReaderError<S>>
    where
        B: BuildHeaders,
        F: ReceiveFrame<DataPayload<'a, S>, Builder = B>,
        B::Start: for<'m> From<StartOf<'m, B::Request, S::Choices>>,
        B::Line: From<ReceivedLineOf<S::Choices>>,
        Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
    {
        let this = self.project();
        let reader = this.reader;
        let mut slot = this.slot;
        let running = poll_fn(|cx| {
            // The read in progress leaves a DATA frame it reads to this read.
            let mut view = DataFramesView {
                reader: &mut reader.stream,
                taken_over: true,
            };
            slot.as_mut().poll_with(Pin::new(&mut view), cx, |_| None)
        })
        .await;
        if let Some(Err(error)) = running {
            return Err(error);
        }
        reader.receive_frame::<F, B>().await
    }

    /// Stops the peer from sending on the stream with `code`, as
    /// [`RequestStreamReader::stop_sending`] does. A read of the data stream
    /// in progress is dropped.
    pub fn stop_sending(self: Pin<&mut Self>, code: ErrorCode) {
        let mut this = self.project();
        this.slot.set(CallSlot::new());
        this.reader.stop_sending(code);
    }

    /// Gives the receiving end of the stream up, as
    /// [`RequestStreamReader::into_stream`] does, after dropping a read of
    /// the data stream in progress. It is `None` if that read was in the
    /// middle of a frame head. The reader has no stream after it, and its
    /// reads fail with [`ReadRequestStreamError::Failed`].
    pub fn take_stream(self: Pin<&mut Self>) -> Option<crate::protocol::request_ends::Released<S>> {
        let mut this = self.project();
        this.slot.set(CallSlot::new());
        this.reader.stream.take_stream()
    }
}

/// The DATA frames of a reader, the source that a [`DataStream`] joins: the
/// payload of the DATA frame the reader is in is one segment.
///
/// Its capabilities read in the payload of that frame, to its end; the end
/// of the content, before the trailers or at the end of the stream, and
/// what is before the content, read as an end too. It is lent by
/// [`DataStreamReader::data_stream`] only.
pub struct DataFrames<'a, S: SharedConnection> {
    reader: &'a mut MessageReader<S>,
}

impl<S: SharedConnection> core::fmt::Debug for DataFrames<'_, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DataFrames")
            .field("id", &self.reader.id)
            .finish_non_exhaustive()
    }
}

/// The receiver family of [`DataFrames`]: a [`Segmented`] source, whose
/// next segment is the payload of the next DATA frame.
pub struct DataFramesSource<S>(PhantomData<fn(S) -> S>);

/// The view of [`DataFramesSource`]: the reader, borrowed.
pub struct DataFramesView<'v, S: SharedConnection> {
    pub(super) reader: &'v mut MessageReader<S>,
    /// The read of the next frame was taken over by
    /// [`next_frame`](DataStreamReader::next_frame), which gives the DATA
    /// frame it reads.
    taken_over: bool,
}

impl<S: SharedConnection> ReceiverFamily for DataFramesSource<S> {
    type ReceiverView<'v>
        = DataFramesView<'v, S>
    where
        Self: 'v;
}

impl<S: SharedConnection> Receiver for DataFrames<'_, S> {
    type Family = DataFramesSource<S>;

    fn view<'v>(self: Pin<&'v mut Self>) -> DataFramesView<'v, S>
    where
        Self::Family: 'v,
    {
        DataFramesView {
            reader: &mut *self.get_mut().reader,
            taken_over: false,
        }
    }
}

/// The next segment is due when the payload of the frame the reader is at
/// is read to its end, in the content of the message, with nothing failed
/// or ended.
impl<S: SharedConnection> Segmented for DataFramesSource<S> {
    type NextSegment = NextDataFrame;
    type NextSegmentError = ReaderError<S>;

    fn next_segment<'v>(view: Pin<&DataFramesView<'v, S>>) -> Option<NextDataFrame>
    where
        Self: 'v,
    {
        view.get_ref()
            .reader
            .data_frame_due()
            .then_some(NextDataFrame)
    }
}

/// Moves a data stream into the payload of its next DATA frame: the reader
/// reads the next frame and checks it, as
/// [`next_frame`](RequestStreamReader::next_frame) does, and records it.
///
/// A DATA frame is the next segment, and has been given to the data stream;
/// one read while [`next_frame`](DataStreamReader::next_frame) runs this
/// read to its end is left to it to give, as is a HEADERS frame, the
/// trailers, which ends the content. The end of the stream ends it as well.
/// A failure is recorded by the reader, which reads no more.
#[derive(Debug)]
pub struct NextDataFrame;

impl<S: SharedConnection> Operation<DataFramesSource<S>> for NextDataFrame {
    type Output = Result<(), ReaderError<S>>;
    type Yield = !;
}

impl<'s, S: SharedConnection> Start<'s, ReceiverSlot<'s, DataFramesSource<S>>> for NextDataFrame {
    type Fut = impl Future<Output = Result<(), ReaderError<S>>>;

    fn start(self, mut io: ReceiverSlot<'s, DataFramesSource<S>>, _: Emitter<'s, !>) -> Self::Fut {
        async move { next_data_frame(&mut io).await }
    }
}

/// Reads the next frame for the data stream, through the views of `io`.
async fn next_data_frame<S, A>(io: &mut A) -> Result<(), ReaderError<S>>
where
    S: SharedConnection,
    A: ReceiverAccess<Family = DataFramesSource<S>>,
{
    let started = with_view(io, |view| {
        let within = view.reader.content_frames().map(|frames| frames.is_some());
        within.map(|within| within.then(|| Aborts::of(view.reader)))
    });
    let Some(aborts) = started.await? else {
        return Ok(());
    };
    let advanced = advance_lent(io, aborts)
        .await
        .map_err(ReadRequestStreamError::aborted)?;
    with_view(io, |view| {
        view.reader.after_data_frame(advanced, view.taken_over)
    })
    .await
}

/// Runs `body` on the view of `io`.
async fn with_view<S, A, R>(io: &mut A, body: impl FnOnce(&mut DataFramesView<'_, S>) -> R) -> R
where
    S: SharedConnection,
    A: ReceiverAccess<Family = DataFramesSource<S>>,
{
    let mut body = Some(body);
    poll_fn(|cx| {
        io.poll_access(cx, |access, _| {
            // invariant: the body runs once: the access that runs it is
            // ready.
            let body = body.take().expect("the body runs once");
            Poll::Ready(body(access.into_pin().get_mut()))
        })
    })
    .await
}

impl<S: SharedConnection> MessageReader<S> {
    /// Whether the data stream is to read the next frame: in the content of
    /// the message, at a frame that was given and whose payload is read to
    /// its end, or at a reserved or unknown one, where a read of the next
    /// frame was dropped while it skipped the payload.
    fn data_frame_due(&self) -> bool {
        self.stage == Stage::Content
            && matches!(
                &self.input,
                Input::Frames(frames) if frames.payload_remaining() == 0
                    || !matches!(frames.frame_type(), FrameType::Known(_))
            )
    }

    /// Check for a request abort both within a DATA payload and when
    /// reading the next header. Only frames in the content are joined.
    fn content_frames(
        &mut self,
    ) -> Result<Option<&mut RequestFrames<S::Composition>>, ReaderError<S>> {
        match self.stage {
            Stage::Content => {}
            Stage::Failed => return Err(ReadRequestStreamError::Failed),
            Stage::Head | Stage::Trailers | Stage::Ended => return Ok(None),
        }
        if let Some(reason) = self.aborted() {
            return Err(ReadRequestStreamError::aborted(reason));
        }
        if self.reading_section {
            return Err(self.interrupted());
        }
        match &mut self.input {
            Input::Frames(frames) => Ok(Some(frames)),
            Input::First(_) => Ok(None),
            Input::Unread(_) | Input::Gone => Err(ReadRequestStreamError::Failed),
        }
    }

    /// Both frame reads and data-stream reads leave the newly read head
    /// on the frame stream. Only inspect it, borrowing its metadata.
    pub(super) fn advanced_head(
        &mut self,
        advanced: Option<Result<bool, NextError<S>>>,
    ) -> Result<Head, ReaderError<S>> {
        match advanced {
            None => Err(ReadRequestStreamError::Failed),
            Some(Err(error)) => Err(self.read_failed(Fault::from(error))),
            Some(Ok(false)) => Ok(Head::End),
            Some(Ok(true)) => {
                let frames = self
                    .input
                    .frames_mut()
                    .ok_or(ReadRequestStreamError::Failed)?;
                // invariant: next_known_frame_lent returns true only after
                // skipping every reserved and unknown frame.
                Ok(known_head(&frames.frame_ref()).expect("the read stops at a known frame"))
            }
        }
    }

    /// The data stream read the next frame, with what `advanced` says: the
    /// checks of [`RequestStreamReader::step`], without reading the field section of
    /// a HEADERS frame, which is left for [`RequestStreamReader::next_frame`].
    /// A DATA frame read while `next_frame` runs the read to its end
    /// (`taken_over`) is left to it as well, neither checked nor counted
    /// here: its `step` checks and counts the frame as it gives it.
    fn after_data_frame(
        &mut self,
        advanced: Option<Result<bool, NextError<S>>>,
        taken_over: bool,
    ) -> Result<(), ReaderError<S>> {
        let head = self.advanced_head(advanced)?;
        match head {
            Head::Data { .. } if taken_over => {
                self.input.not_given();
                Ok(())
            }
            Head::Data { length } => self.data::<()>(length).map(drop),
            Head::Headers => {
                let kind = self.trailers_kind()?;
                debug_assert!(
                    matches!(kind, HeadersKind::Trailers),
                    "the data stream reads frames in the content"
                );
                self.input.not_given();
                Ok(())
            }
            Head::PushPromise => Err(self.fail_connection(super::Breach::PushNotAllowed)),
            Head::End => self.end::<()>().map(drop),
        }
    }

    /// The payload of the DATA frame the data stream is in, or `None` where
    /// it reads as an end: before the content, after it, or at a frame that
    /// is not DATA.
    fn data_payload(&mut self) -> Result<Option<Payload<'_, S>>, ReaderError<S>> {
        let Some(frames) = self.content_frames()? else {
            return Ok(None);
        };
        let frame = frames.frame_ref();
        Ok(matches!(known_head(&frame), Some(Head::Data { .. })).then(|| frame.into_payload()))
    }

    /// Runs `poll` on the payload of the DATA frame the data stream is in,
    /// or answers `end` where it reads as an end. A failure is the reader's,
    /// as one found by [`RequestStreamReader::next_frame`]. An abort wakes a
    /// read that waits.
    fn poll_data_payload<T>(
        &mut self,
        cx: &mut Context<'_>,
        end: T,
        poll: impl FnOnce(
            &mut Payload<'_, S>,
            &mut Context<'_>,
        ) -> Poll<
            Result<T, PayloadError<StreamReadError<ReceiveError<LayerOf<S::Choices>>>>>,
        >,
    ) -> Poll<Result<T, ReaderError<S>>> {
        let result = match self.data_payload() {
            Ok(Some(mut payload)) => poll(&mut payload, cx),
            Ok(None) => return Poll::Ready(Ok(end)),
            Err(error) => return Poll::Ready(Err(error)),
        };
        let Poll::Ready(result) = result else {
            return match self.cancellation.payload_waits(&self.request, cx) {
                Some(reason) => Poll::Ready(Err(self.abort(reason))),
                None => Poll::Pending,
            };
        };
        self.cancellation.payload_read();
        Poll::Ready(result.map_err(|error| self.read_failed(Fault::from(error))))
    }
}

/// The family of the payload of a DATA frame of a reader of `S`.
type PayloadFamily<S> = PayloadSource<super::data_input::Source<S>>;

/// The reader of a view.
fn reader_of<'a, S: SharedConnection>(
    view: Pin<&'a mut DataFramesView<'_, S>>,
) -> &'a mut MessageReader<S> {
    view.get_mut().reader
}

/// Reads the payload of the DATA frame, as [`DataPayload`] does.
impl<S: SharedConnection> Read for DataFramesSource<S> {
    type Error = ReaderError<S>;
    type Metadata = <PayloadFamily<S> as Read>::Metadata;

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut DataFramesView<'v, S>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        reader_of(view).poll_data_payload(cx, None, |payload, cx| {
            <PayloadFamily<S> as Read>::poll_read(pin!(Pin::new(payload).view()), cx, destination)
        })
    }
}

/// Reads chunks of the payload of the DATA frame, as [`DataPayload`] does.
impl<S: SharedConnection> ReadChunk for DataFramesSource<S> {
    type Chunk = <PayloadFamily<S> as ReadChunk>::Chunk;

    fn poll_read_chunk<'v>(
        view: Pin<&mut DataFramesView<'v, S>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        reader_of(view).poll_data_payload(cx, None, |payload, cx| {
            <PayloadFamily<S> as ReadChunk>::poll_read_chunk(
                pin!(Pin::new(payload).view()),
                cx,
                maximum,
            )
        })
    }
}

/// Skips in the payload of the DATA frame, as [`DataPayload`] does.
impl<S: SharedConnection> Skip for DataFramesSource<S> {
    type Count = <PayloadFamily<S> as Skip>::Count;

    fn poll_skip<'v, M>(
        view: Pin<&mut DataFramesView<'v, S>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<Self::Count>, ReaderError<S>>>
    where
        Self: 'v,
        M: Min<Self::Count, Output = Self::Count> + Clone,
    {
        reader_of(view).poll_data_payload(cx, None, |payload, cx| {
            <PayloadFamily<S> as Skip>::poll_skip(pin!(Pin::new(payload).view()), cx, maximum)
        })
    }
}

/// The end of the payload of the DATA frame is the end of the segment.
impl<S: SharedConnection> AtEnd for DataFramesSource<S> {
    type RemainderError = ReaderError<S>;

    fn poll_at_end<'v>(
        view: Pin<&mut DataFramesView<'v, S>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, ReaderError<S>>>
    where
        Self: 'v,
    {
        let reader = reader_of(view);
        let answer = match reader.data_payload() {
            Ok(Some(mut payload)) => ready!(<PayloadFamily<S> as AtEnd>::poll_at_end(
                pin!(Pin::new(&mut payload).view()),
                cx
            )),
            Ok(None) => return Poll::Ready(Ok(true)),
            Err(error) => return Poll::Ready(Err(error)),
        };
        // A value of the payload stopped midway refuses: the reader is
        // abandoned, as when its read of the payload is.
        Poll::Ready(answer.map_err(|_| reader.read_failed(Fault::Interrupted)))
    }
}

impl<S: SharedConnection> DataStreamReader<S, Client> {
    /// The status of the final response, once read. For extensions;
    /// not stable.
    #[doc(hidden)]
    pub const fn final_response_status(&self) -> Option<iku_semantics::status::StatusCode> {
        self.reader.final_response_status()
    }
}
