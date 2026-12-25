//! The application can operate on each end of the CONNECT stream while
//! the session keeps ownership of the pair.
use core::{fmt, pin::Pin};

use hatate_connection::{
    CollectHeaders, ConnectionHandle, ContentSource, DataFramesSink, DataStreamReader, FrameOf,
    HttpReceive, HttpReceiveSource, HttpSend, HttpSendSource, NextFrame, ReadRequestStreamError,
    RequestStreamRole, RequestStreamWriter, quic::StreamId,
};
use nitori_call::{AccessPlan, AtHand, ProvideAccess, Receiver};
use nitori_codec::DecodeFrom as _;
use nitori_io::adapters::Joined;

use super::{ReceiveErrorOf, WebTransportConnection};

/// The receiving end lent by [`Session::connect_stream`](super::Session::connect_stream).
///
/// A client can read the rest of a rejection as frames
/// ([`next_frame`](Self::next_frame)) or as the bytes of its content
/// ([`data_stream`](Self::data_stream)), as from a [`DataStreamReader`]. The
/// session has already read the final response head. How far the reads came is
/// kept by the session from one loan to the next.
///
/// It is an access to the receiving component, as a
/// [`RequestStreamReader`](hatate_connection::RequestStreamReader) is, from which
/// a [`NextFrame`] is decoded. A read of bytes that was dropped inside the head
/// of the next DATA frame goes on with the next read of bytes and with
/// `next_frame`. A frame that is decoded from the access instead gives that read
/// up: it fails with [`Interrupted`](ReadRequestStreamError::Interrupted), and
/// the peer is stopped.
///
/// The session keeps the end. The handle cannot stop it, take the stream, or
/// be put in a reader that does:
///
/// ```compile_fail,E0277
/// use hatate_connection::{HttpReceiveEnd, RequestStreamReader, RequestStreamRole};
/// use hatate_connection_web_transport::{ConnectStreamReader, WebTransportConnection};
///
/// fn stop<E: HttpReceiveEnd>(_: RequestStreamReader<E>) {}
///
/// fn lent<S: WebTransportConnection, R: RequestStreamRole>(
///     reader: &mut ConnectStreamReader<'_, S, R>,
/// ) {
///     stop(RequestStreamReader::new(reader));
/// }
/// ```
///
/// The bytes of its content have no more:
///
/// ```compile_fail,E0599
/// use hatate_connection::RequestStreamRole;
/// use hatate_connection_web_transport::{ConnectStreamReader, WebTransportConnection};
///
/// fn take<S: WebTransportConnection, R: RequestStreamRole>(
///     mut reader: ConnectStreamReader<'_, S, R>,
/// ) {
///     reader.data_stream().take_stream();
/// }
/// ```
pub struct ConnectStreamReader<'a, S: WebTransportConnection, R: RequestStreamRole> {
    reader: Pin<&'a mut DataStreamReader<HttpReceive<S, R>>>,
    id: StreamId,
    connection: &'a ConnectionHandle<S>,
}

impl<'a, S: WebTransportConnection, R: RequestStreamRole> ConnectStreamReader<'a, S, R> {
    pub(super) const fn new(
        reader: Pin<&'a mut DataStreamReader<HttpReceive<S, R>>>,
        id: StreamId,
        connection: &'a ConnectionHandle<S>,
    ) -> Self {
        Self {
            reader,
            id,
            connection,
        }
    }

    /// The identifier of the CONNECT stream.
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// The connection that carries the CONNECT stream.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        self.connection
    }

    /// Reads another frame as [`DataStreamReader::next_frame`] does, once a
    /// read of the next frame that a read of bytes left is finished. The frame
    /// has this handle until the application releases it.
    ///
    /// # Errors
    ///
    /// [`ReadRequestStreamError`], as for [`DataStreamReader::next_frame`].
    pub async fn next_frame<B: CollectHeaders<S>>(
        &mut self,
    ) -> Result<Option<FrameOf<B, &mut Self>>, ReadRequestStreamError<ReceiveErrorOf<S>>> {
        self.reader.as_mut().frames().await?;
        Ok(
            match NextFrame::<FrameOf<B, &mut Self>, &mut Self>::decode_from(self).await? {
                NextFrame::Frame(frame) => Some(frame),
                NextFrame::Ended(_) => None,
            },
        )
    }

    /// Borrows the content as one stream of bytes, which ends with the message
    /// or at the trailers. When it is released,
    /// [`next_frame`](Self::next_frame) resumes as for [`DataStreamReader`].
    pub fn data_stream(
        &mut self,
    ) -> impl Receiver<Family = Joined<ContentSource<S, R>>> + Unpin + '_ {
        self.reader.as_mut()
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> fmt::Debug for ConnectStreamReader<'_, S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectStreamReader")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> ProvideAccess
    for ConnectStreamReader<'_, S, R>
{
    type AccessFamily = HttpReceiveSource<S, R>;
    type Lentness = AtHand;

    fn access_plan<'b>(
        &'b mut self,
    ) -> impl AccessPlan<'b, Family = Self::AccessFamily, Lentness = AtHand> {
        self.reader.as_mut().abandon_next_frame().access_plan()
    }
}

/// The sending end lent by [`Session::connect_stream`](super::Session::connect_stream).
///
/// A server can write the content and trailers of its rejection. It is an
/// access to the sending component, as a [`RequestStreamWriter`] is, so the
/// frames of a message are encoded into it with `nitori_codec`:
/// [`HeadersFrame`](hatate_connection::HeadersFrame),
/// [`Data`](hatate_connection::Data) and
/// [`DataFrameHead`](hatate_connection::DataFrameHead). Use
/// [`Session::finish`](super::Session::finish) or
/// [`Session::abort`](super::Session::abort) to end the CONNECT stream.
///
/// The session keeps the end. The handle cannot end the stream, or be put in a
/// writer that does:
///
/// ```compile_fail,E0277
/// use hatate_connection::{HttpSendEnd, RequestStreamRole, RequestStreamWriter};
/// use hatate_connection_web_transport::{ConnectStreamWriter, WebTransportConnection};
///
/// fn end<E: HttpSendEnd>(_: RequestStreamWriter<E>) {}
///
/// fn lent<S: WebTransportConnection, R: RequestStreamRole>(
///     writer: &mut ConnectStreamWriter<'_, S, R>,
/// ) {
///     end(RequestStreamWriter::new(writer));
/// }
/// ```
pub struct ConnectStreamWriter<'a, S: WebTransportConnection, R: RequestStreamRole> {
    writer: RequestStreamWriter<&'a mut HttpSend<S, R>>,
    id: StreamId,
    connection: &'a ConnectionHandle<S>,
}

impl<'a, S: WebTransportConnection, R: RequestStreamRole> ConnectStreamWriter<'a, S, R> {
    pub(super) const fn new(
        writer: &'a mut HttpSend<S, R>,
        id: StreamId,
        connection: &'a ConnectionHandle<S>,
    ) -> Self {
        Self {
            writer: RequestStreamWriter::new(writer),
            id,
            connection,
        }
    }

    /// The identifier of the CONNECT stream.
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// The connection that carries the CONNECT stream.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        self.connection
    }

    /// Borrows a sink that writes each unit as a separate DATA frame, as
    /// [`RequestStreamWriter::data_frame_writer`] does.
    pub fn data_frame_writer(
        &mut self,
    ) -> impl Receiver<Family = DataFramesSink<S, R>> + Unpin + '_ {
        self.writer.data_frame_writer()
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> fmt::Debug for ConnectStreamWriter<'_, S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectStreamWriter")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> ProvideAccess
    for ConnectStreamWriter<'_, S, R>
{
    type AccessFamily = HttpSendSource<S, R>;
    type Lentness = AtHand;

    fn access_plan<'b>(
        &'b mut self,
    ) -> impl AccessPlan<'b, Family = Self::AccessFamily, Lentness = AtHand> {
        self.writer.access_plan()
    }
}
