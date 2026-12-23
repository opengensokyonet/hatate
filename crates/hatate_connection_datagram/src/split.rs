//! A stream end and its datagrams can be owned by separate tasks.
use core::fmt;

use hatate_connection::{
    BuildHeaders, ConnectionHandle, ConnectionLoan, Data, DataFrameWriter, DataPayload,
    DataStreamReader, DecoderOrigins, DecoderOriginsOf, FinishRequestStreamError, LayerOf,
    ReadRequestStreamError, ReceiveFrame, ReceivedFieldLine, ReceivedStart, RequestStreamReader,
    RequestStreamRole, RequestStreamWriter, SharedConnection, WriteRequestStreamError,
    frame::{IntoHeaders, WriteFrame},
    protocol::{ReadRequest, Selected, SendRequest, StreamSide},
    quic::{Metadata, ReceiveError, SendError, StreamId},
};
use nitori_driver::nitori_hetero::list_pat;
use snafu::Snafu;

use crate::{
    DatagramConnection, DatagramReceiver, DatagramSender, NoDatagramSemanticsError,
    connection::lend_datagrams,
    ownership::{Origin, Share},
};

/// A request stream reader and its datagram receiver, or a request stream
/// writer and its datagram sender. The two fields can be moved separately.
pub struct DatagramParts<T, D> {
    /// The end that continues reading or writing frames.
    pub stream: SplitStream<T>,
    /// The receiver or sender for this direction of the stream.
    pub datagrams: D,
}

impl<T, D> DatagramParts<T, D> {
    pub(crate) fn new(end: T, origin: Origin, datagrams: D) -> Self {
        Self {
            stream: SplitStream { end, origin },
            datagrams,
        }
    }
}

/// An end of a request stream whose datagram handle was split off.
///
/// It keeps its position in the message. To take more datagram handles
/// or to hand the full end to a protocol, reunite it with its original
/// datagram handle or a clone of that handle.
pub struct SplitStream<T> {
    end: T,
    origin: Origin,
}

/// The application declared that this request has no datagram semantics.
#[derive(Snafu)]
#[snafu(display("could not split the datagrams from the request stream"))]
pub struct SplitDatagramsError<T> {
    /// The supplied reader or writer, unchanged.
    pub end: T,
    /// Why the request cannot acquire a datagram handle.
    pub source: NoDatagramSemanticsError,
}

impl<T> fmt::Debug for SplitDatagramsError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SplitDatagramsError")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// A split stream and a datagram handle from different requests.
#[derive(Snafu)]
#[snafu(display("the stream and datagram handle belong to different requests"))]
pub struct ReuniteDatagramsError<T, D> {
    /// Both supplied parts, unchanged.
    pub parts: DatagramParts<T, D>,
}

impl<T, D> fmt::Debug for ReuniteDatagramsError<T, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReuniteDatagramsError")
            .finish_non_exhaustive()
    }
}

/// Return one share to the full end. Other copies keep their original
/// identities. The receiver itself is dropped outside the connection loan.
fn attach<S: DatagramConnection>(
    connection: &ConnectionHandle<S>,
    stream: StreamId,
    side: StreamSide,
    share: &Share,
) {
    lend_datagrams(connection, |loan| {
        let attached = match loan {
            ConnectionLoan::Live(list_pat![datagrams, _, _]) => datagrams.attached(stream),
            ConnectionLoan::Ended(ended) => ended.kept.attached(stream),
        };
        if let Some(attached) = attached {
            attached.reunite(side, share);
        }
    });
}

type ReuniteResult<T, D> = Result<T, ReuniteDatagramsError<T, D>>;

type Meta<S> = Metadata<LayerOf<<S as SharedConnection>::Choices>>;
type LineOf<S> =
    <DecoderOriginsOf<<S as SharedConnection>::Choices> as DecoderOrigins<Meta<S>>>::Line;
type StartOf<'a, R, S> = ReceivedStart<R, Meta<S>, LineOf<S>, &'a Meta<S>>;
type ReadResult<S, F> = Result<
    Option<F>,
    ReadRequestStreamError<ReceiveError<LayerOf<<S as SharedConnection>::Choices>>>,
>;

impl<S: DatagramConnection, R: RequestStreamRole> SplitStream<RequestStreamReader<S, R>> {
    /// Reunites this reader with a receiver for the same request.
    /// Other receivers keep sharing the same queue.
    ///
    /// # Errors
    ///
    /// [`ReuniteDatagramsError`] returns both parts if they do not match,
    /// even for equal stream identifiers on different connections.
    #[expect(
        clippy::result_large_err,
        reason = "a mismatched pair is returned intact without allocating"
    )]
    pub fn reunite(
        self,
        datagrams: DatagramReceiver<S>,
    ) -> ReuniteResult<RequestStreamReader<S, R>, DatagramReceiver<S>> {
        if !self.origin.matches(&datagrams.share) {
            return Err(ReuniteDatagramsError {
                parts: DatagramParts {
                    stream: self,
                    datagrams,
                },
            });
        }
        attach(
            self.connection_handle(),
            self.id(),
            StreamSide::Receive,
            &datagrams.share,
        );
        Ok(self.end)
    }

    /// The identifier of this request stream.
    pub const fn id(&self) -> StreamId {
        self.end.id()
    }

    /// The connection that carries the request.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        self.end.connection_handle()
    }

    /// Reads the next frame, preserving the builder and metadata selection.
    ///
    /// # Errors
    ///
    /// [`ReadRequestStreamError`], as for [`RequestStreamReader::next_frame`].
    pub fn next_frame<'a, F>(&'a mut self) -> impl Future<Output = ReadResult<S, F>>
    where
        F: ReceiveFrame<DataPayload<'a, S>>,
        <F::Builder as BuildHeaders>::Start:
            for<'m> From<StartOf<'m, <F::Builder as BuildHeaders>::Request, S>>,
        <F::Builder as BuildHeaders>::Line: From<ReceivedFieldLine<LineOf<S>>>,
        Selected<S::Composition>: ReadRequest<
                <F::Builder as BuildHeaders>::Storage,
                Request = <F::Builder as BuildHeaders>::Request,
            >,
    {
        self.end.next_frame::<F>()
    }

    /// Requests that the peer stop sending, as for [`RequestStreamReader::stop_sending`].
    pub fn stop_sending(&mut self, code: hatate_wire::error_code::ErrorCode) {
        self.end.stop_sending(code);
    }

    /// Consumes this end to read DATA payloads as one data stream.
    pub fn into_data_stream_reader(self) -> DataStreamReader<S, R> {
        self.end.into_data_stream_reader()
    }

    /// Releases the receiving end as [`RequestStreamReader::into_stream`] does.
    pub fn into_stream(self) -> Option<hatate_connection::protocol::request_ends::Released<S>> {
        self.end.into_stream()
    }
}

impl<S: DatagramConnection, R: RequestStreamRole> SplitStream<RequestStreamWriter<S, R>> {
    /// Reunites this writer with a sender for the same request. All
    /// existing senders keep their shares.
    ///
    /// # Errors
    ///
    /// [`ReuniteDatagramsError`] returns both parts if they do not match.
    pub fn reunite(
        self,
        datagrams: DatagramSender<S>,
    ) -> ReuniteResult<RequestStreamWriter<S, R>, DatagramSender<S>> {
        if !self.origin.matches(&datagrams.share) {
            return Err(ReuniteDatagramsError {
                parts: DatagramParts {
                    stream: self,
                    datagrams,
                },
            });
        }
        attach(
            self.connection_handle(),
            self.id(),
            StreamSide::Send,
            &datagrams.share,
        );
        Ok(self.end)
    }

    /// The identifier of this request stream.
    pub const fn id(&self) -> StreamId {
        self.end.id()
    }

    /// The connection that carries the request.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        self.end.connection_handle()
    }

    /// Writes one HEADERS or DATA frame.
    ///
    /// # Errors
    ///
    /// The error of [`RequestStreamWriter::write_frame`].
    pub async fn write_frame<F: WriteFrame<S>>(&mut self, frame: F) -> Result<(), F::Error> {
        self.end.write_frame(frame).await
    }

    /// Writes a head or trailers.
    ///
    /// # Errors
    ///
    /// [`WriteRequestStreamError`], as for [`RequestStreamWriter::write_headers`].
    pub async fn write_headers<H: IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<(), WriteRequestStreamError<SendError<LayerOf<S::Choices>>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        self.end.write_headers(headers).await
    }

    /// Writes one DATA frame.
    ///
    /// # Errors
    ///
    /// The error of [`RequestStreamWriter::write_data`].
    pub async fn write_data<P>(
        &mut self,
        payload: P,
    ) -> Result<(), <Data<P> as WriteFrame<S>>::Error>
    where
        Data<P>: WriteFrame<S>,
    {
        self.end.write_frame(Data(payload)).await
    }

    /// Borrows a writer that sends each unit in a separate DATA frame.
    pub fn data_frame_writer(&mut self) -> DataFrameWriter<'_, S> {
        self.end.data_frame_writer()
    }

    /// Finishes this direction, ending datagram sends as well.
    ///
    /// # Errors
    ///
    /// [`FinishRequestStreamError`], as for [`RequestStreamWriter::finish`].
    pub fn finish(self) -> Result<(), FinishRequestStreamError<SendError<LayerOf<S::Choices>>>> {
        self.end.finish()
    }

    /// Requests a reset of this direction.
    pub fn reset(self, code: hatate_wire::error_code::ErrorCode) {
        self.end.reset(code);
    }

    /// Releases the sending end as [`RequestStreamWriter::into_send_stream`] does.
    pub fn into_send_stream(self) -> hatate_connection::protocol::request_ends::ReleasedSend<S> {
        self.end.into_send_stream()
    }
}
