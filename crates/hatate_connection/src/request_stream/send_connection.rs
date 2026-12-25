//! What makes the futures of a request stream `Send` in code that is generic
//! over the connection.
use nitori_call::Receiver;
use nitori_io::{Read, ReadChunk, Write};

use crate::{
    ConnectionChoices, ConnectionComposition, DecoderOrigins, LayerOf, SharedConnection,
    StreamShareOf,
    origins::{EntryOf, LineOf, Meta, Mode},
    protocol::request_ends::{PartListRequestEnds, RequestEnds},
    quic::QuicLayer,
};

type ChoicesOf<S> = <S as SharedConnection>::Choices;

/// A connection that code generic over it can use from a task that moves
/// between threads: the connection is `Send`, and so is what the operations on
/// its request streams keep while they wait and give out, that is, the errors
/// and the write reports of the QUIC layer, its read metadata, its chunks and
/// the read segments that the decoder of field sections records.
///
/// It is implemented for every connection that meets these conditions, and
/// implies them all. Bound the connection of an end with it, and bound the end
/// itself with `Send`. What the application supplies has conditions of its own:
/// the `Output` and the `Error` of a [`BuildHeaders`](crate::BuildHeaders),
/// the headers and the payload to write. The operations hold a `Send` future
/// only with the `std` feature.
///
/// ```
/// use hatate_connection::{
///     BuildHeaders, CollectHeaders, Data, HeadersFrame, HttpReceiveEnd, HttpSendEnd,
///     LendHttpReceive, LendHttpSend, RequestStreamFrame, RequestStreamReader,
///     RequestStreamWriter, SendSharedConnection, SharedConnection, frame::IntoHeaders,
///     protocol::{Selected, SendRequest},
/// };
/// use nitori_call::Receiver;
/// use nitori_codec::EncodeInto as _;
///
/// # #[cfg(feature = "std")] {
/// type ReceiveConnection<E> = <<E as Receiver>::Family as LendHttpReceive>::Connection;
/// type SendConnection<E> = <<E as Receiver>::Family as LendHttpSend>::Connection;
///
/// /// Reads the head of a message, for a runtime that spawns `Send` futures.
/// fn read_head<E, B>(
///     mut reader: RequestStreamReader<E>,
/// ) -> impl Future<Output = Option<Result<B::Output, B::Error>>> + Send
/// where
///     E: HttpReceiveEnd<Family: LendHttpReceive<Connection: SendSharedConnection>> + Send,
///     B: CollectHeaders<ReceiveConnection<E>> + BuildHeaders<Output: Send, Error: Send>,
/// {
///     async move {
///         match reader.next_frame::<B>().await.ok()?? {
///             RequestStreamFrame::Headers(received) => Some(received.headers),
///             RequestStreamFrame::Data(_) => None,
///         }
///     }
/// }
///
/// /// Writes a message with one DATA frame, on the same terms.
/// fn write_message<E, H>(
///     mut writer: RequestStreamWriter<E>,
///     headers: H,
///     content: bytes::Bytes,
/// ) -> impl Future<Output = bool> + Send
/// where
///     E: HttpSendEnd<Family: LendHttpSend<Connection: SendSharedConnection>> + Send,
///     H: IntoHeaders + Send,
///     Selected<<SendConnection<E> as SharedConnection>::Composition>: SendRequest<H::Request>,
/// {
///     async move {
///         HeadersFrame(headers).encode_into(&mut writer).await.is_ok()
///             && Data(content).encode_into(&mut writer).await.is_ok()
///             && writer.finish().is_ok()
///     }
/// }
/// # }
/// ```
pub trait SendSharedConnection:
    SharedConnection<
        Choices: ConnectionChoices<
            Layer: QuicLayer<
                ReceiveStream: Receiver<Family: Read<Error: Send, Metadata: Send + Sync>>,
                SendStream: Receiver<Family: Write<(), Error: Send, Report: Send>>,
            >,
            DecoderOrigins: DecoderOrigins<
                Meta<ChoicesOf<Self>>,
                Capture: Mode<
                    EntryOf<ChoicesOf<Self>>,
                    LineOf<ChoicesOf<Self>>,
                    ReadList<Meta<ChoicesOf<Self>>>: Send,
                >,
            >,
        >,
        Composition: ConnectionComposition<
            Protocol: PartListRequestEnds<
                Ends: RequestEnds<
                    LayerOf<ChoicesOf<Self>>,
                    StreamShareOf<ChoicesOf<Self>>,
                    Receive: Receiver<Family: ReadChunk<Chunk: Send>>,
                >,
            >,
        >,
    > + Send
{
}

impl<S> SendSharedConnection for S where
    S: SharedConnection<
            Choices: ConnectionChoices<
                Layer: QuicLayer<
                    ReceiveStream: Receiver<Family: Read<Error: Send, Metadata: Send + Sync>>,
                    SendStream: Receiver<Family: Write<(), Error: Send, Report: Send>>,
                >,
                DecoderOrigins: DecoderOrigins<
                    Meta<ChoicesOf<S>>,
                    Capture: Mode<
                        EntryOf<ChoicesOf<S>>,
                        LineOf<ChoicesOf<S>>,
                        ReadList<Meta<ChoicesOf<S>>>: Send,
                    >,
                >,
            >,
            Composition: ConnectionComposition<
                Protocol: PartListRequestEnds<
                    Ends: RequestEnds<
                        LayerOf<ChoicesOf<S>>,
                        StreamShareOf<ChoicesOf<S>>,
                        Receive: Receiver<Family: ReadChunk<Chunk: Send>>,
                    >,
                >,
            >,
        > + Send
{
}
