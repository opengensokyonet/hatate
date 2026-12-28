//! The application can operate on each end of the CONNECT stream while
//! the session keeps ownership of the pair.
use core::fmt;

use hatate_connection::{
    CollectHeaders, ConnectionHandle, DataFramesSink, DataStreamReader, FrameOf, HttpReceive,
    HttpReceiveSource, HttpSend, HttpSendSource, ReadRequestStreamError, RequestStreamRole,
    quic::StreamId,
};
use nitori_call::{AccessPlan, AtHand, ProvideAccess, Receiver};
use nitori_codec::staged::MaybeMapIo as _;

use super::{ReceiveErrorOf, WebTransportConnection};

/// The receiving component borrowed from a rejected session.
///
/// A DATA payload returns this handle. It cannot be converted to a mutable
/// reference to the session's HTTP component and exchanged for another one.
///
/// ```compile_fail,E0277
/// use hatate_connection::{CollectHeaders, HttpReceive, RequestStreamFrame, Server};
/// use hatate_connection_web_transport::{ConnectStreamReader, WebTransportConnection};
/// async fn exchange<S: WebTransportConnection, B: CollectHeaders<S>>(
///     reader: &mut ConnectStreamReader<'_, S, Server>, other: HttpReceive<S, Server>,
/// ) {
///     if let Ok(Some(RequestStreamFrame::Data(data))) = reader.next_frame::<B>().await {
///         let raw: &mut HttpReceive<S, Server> = data.into_reader().into();
///         let _stolen = core::mem::replace(raw, other);
///     }
/// }
/// ```
///
/// A borrowed body cannot stop the session's stream.
///
/// ```compile_fail,E0599
/// use hatate_connection::Server;
/// use hatate_connection_web_transport::{ConnectStreamReader, WebTransportConnection};
/// use hatate_wire::error_code::ErrorCode;
/// fn stop<S: WebTransportConnection>(reader: &mut ConnectStreamReader<'_, S, Server>) {
///     let body = core::pin::pin!(reader.data_stream().unwrap());
///     body.stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
/// }
/// ```
pub struct ConnectStreamReader<'a, S: WebTransportConnection, R: RequestStreamRole> {
    reader: &'a mut HttpReceive<S, R>,
    id: StreamId,
    connection: &'a ConnectionHandle<S>,
}

impl<'a, S: WebTransportConnection, R: RequestStreamRole> ConnectStreamReader<'a, S, R> {
    pub(super) const fn new(
        reader: &'a mut HttpReceive<S, R>,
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

    /// Reads the next HTTP frame, retaining the session's ownership.
    pub async fn next_frame<B: CollectHeaders<S>>(
        &mut self,
    ) -> Result<Option<FrameOf<B, &mut Self>>, ReadRequestStreamError<ReceiveErrorOf<S>>> {
        // End the component borrow before attaching the opaque loan to DATA.
        let frame = self.reader.next_frame::<B>().await?.maybe_map_io(|_| ());
        Ok(frame.maybe_map_io(|()| self))
    }
    /// Borrows the DATA stream until trailers or FIN.
    pub fn data_stream(
        &mut self,
    ) -> Result<DataStreamReader<&mut HttpReceive<S, R>>, ReadRequestStreamError<ReceiveErrorOf<S>>>
    {
        self.reader.data_stream()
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
        self.reader.access_plan()
    }
}

/// The sending component borrowed from a rejected session.
pub struct ConnectStreamWriter<'a, S: WebTransportConnection, R: RequestStreamRole> {
    writer: &'a mut HttpSend<S, R>,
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
            writer,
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
    /// [`HttpSend::data_frame_writer`] does.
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
