//! The frames a [`RequestStreamReader`](crate::RequestStreamReader) gives.
use core::pin::Pin;

use hatate_wire::frame::payload::{FramePayload, PayloadLimit, PayloadSource};
use nitori_call::{Receiver, ReceiverFamily};

use crate::{
    Headers, LayerOf, SharedConnection,
    codeless::{Codeless, StoppedOnDrop},
    quic::QuicLayer,
};

/// A frame of a request stream that carries a message: HEADERS or DATA
/// ([RFC 9114 §4.1]).
///
/// `P` is what the payload of a DATA frame is: a [`DataPayload`] when a
/// reader gives it. The frames of the types that no part of the connection
/// has, and the reserved ones, are skipped by the reader ([RFC 9114 §9]).
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
#[expect(
    clippy::large_enum_variant,
    reason = "a frame is matched as soon as it is read; boxing the head would allocate for each HEADERS frame"
)]
#[derive(Debug)]
#[non_exhaustive]
pub enum RequestStreamFrame<P> {
    /// A HEADERS frame: the head of the message, an informational response
    /// before it, or its trailers. Its field section is decoded, and
    /// acknowledged to the peer's QPACK encoder if it required insertions.
    Headers(Headers),
    /// A DATA frame ([RFC 9114 §7.2.1]).
    ///
    /// [RFC 9114 §7.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1
    Data(Data<P>),
}

/// A DATA frame: its payload, which is content of the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Data<P>(pub P);

/// What a [`RequestStreamReader`](crate::RequestStreamReader) gives for a
/// frame.
pub type ReceivedRequestFrame<'a, S> = RequestStreamFrame<DataPayload<'a, S>>;

type Payload<'a, S> = FramePayload<
    &'a mut StoppedOnDrop<<LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::ReceiveStream>,
    &'a mut PayloadLimit,
>;

/// The payload of a DATA frame: the bytes of the frame that are not read yet,
/// read from the receiving end of the request stream, limited to the frame.
///
/// It is a receiver of `nitori_io`, which gives [`Read`](nitori_io::Read),
/// [`ReadChunk`](nitori_io::ReadChunk), [`Skip`](nitori_io::Skip),
/// [`AtEnd`](nitori_io::AtEnd) and [`ExactLen`](nitori_io::ExactLen) up to
/// the end of the frame, and is read with the extension traits of `nitori_io`
/// that take a receiver (such as `ReadChunkHostExt::read_chunk_unpin`). It
/// borrows the reader, so the next frame is read once it is dropped, which
/// skips what is left of the payload.
///
/// A read fails with a [`PayloadError`](hatate_wire::frame::payload::PayloadError)
/// whose failure of the stream is a
/// [`StreamReadError`](crate::error::StreamReadError), the one failure of the
/// receiving end of a request stream that
/// [`ReadRequestStreamError::Stream`](crate::ReadRequestStreamError::Stream)
/// has as well: its source is the failure of the layer
/// ([`ReceiveError`](crate::quic::ReceiveError)), with the code of the peer's
/// RESET_STREAM in it.
///
/// A stream that ends inside the payload is a frame cut short
/// ([RFC 9114 §7.1]): the error of the payload says so, and has the code of
/// the failure of the connection, H3_FRAME_ERROR
/// ([`ErrorCodeOf::error_code`](hatate_wire::error_code::ErrorCodeOf::error_code)).
/// The reader fails the connection with it when the application reads on, or
/// gives up the reader ([`RequestStreamReader`](crate::RequestStreamReader),
/// dropped or [`into_stream`](crate::RequestStreamReader::into_stream)): the
/// application need not.
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
pub struct DataPayload<'a, S: SharedConnection> {
    payload: Payload<'a, S>,
    length: u64,
}

impl<'a, S: SharedConnection> DataPayload<'a, S> {
    pub(super) const fn new(payload: Payload<'a, S>, length: u64) -> Self {
        Self { payload, length }
    }

    /// The length of the payload as the frame gave it, whatever was read.
    pub const fn frame_length(&self) -> u64 {
        self.length
    }

    /// The bytes of the payload that are not read or skipped yet.
    pub fn remaining(&self) -> u64 {
        self.payload.remaining()
    }
}

impl<S: SharedConnection> core::fmt::Debug for DataPayload<'_, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DataPayload")
            .field("frame_length", &self.length)
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}

/// A payload is read as its limited source of the receiving end.
impl<S: SharedConnection> Receiver for DataPayload<'_, S> {
    type Family = PayloadSource<
        Codeless<
            <<LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::ReceiveStream as Receiver>::Family,
        >,
    >;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        Pin::new(&mut self.get_mut().payload).view()
    }
}
