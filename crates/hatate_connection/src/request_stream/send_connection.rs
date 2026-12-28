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
///     BuildHeaders, CollectHeaders, HttpReceive, RequestStreamFrame,
///     RequestStreamRole, SendSharedConnection,
/// };
/// # #[cfg(feature = "std")] {
/// fn read_head<S: SendSharedConnection, R: RequestStreamRole, B>(
///     mut reader: HttpReceive<S, R>,
/// ) -> impl Future<Output = Option<Result<B::Output, B::Error>>> + Send
/// where
///     HttpReceive<S, R>: Send,
///     B: CollectHeaders<S> + BuildHeaders<Output: Send, Error: Send>,
/// {
///     async move {
///         match reader.next_frame::<B>().await.ok()?? {
///             RequestStreamFrame::Headers(result) => Some(result),
///             RequestStreamFrame::Data(_) => None,
///         }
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
