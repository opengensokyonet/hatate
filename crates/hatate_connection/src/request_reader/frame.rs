//! The frames a [`RequestStreamReader`](crate::RequestStreamReader) gives.
use core::pin::Pin;

use hatate_wire::frame::{
    DataFrameType, Frame,
    payload::{FramePayload, PayloadLimit, PayloadSource},
};
use nitori_call::{Receiver, ReceiverFamily};
use nitori_codec::staged::MapIo;
use nitori_io::Value;
use sakuya_var_int::{VarInt, VarIntField};

use iku_semantics::field::{FieldLine, FieldSection, WithIndexing};
use iku_uri::Authority;

use super::{
    Stage,
    data_input::{DataInput, DataSource},
};
use crate::{
    Headers, LayerOf, PseudoHeaders, SharedConnection, message::CancelOnDrop, quic::Metadata,
    request_record::RequestRecord,
};

/// Builds one received head or trailer section from its typed pseudo-headers
/// and its ordinary field lines. A builder can choose a different storage
/// layout from the one exposed by its output. Calls run synchronously while
/// the reader borrows the connection for QPACK decoding. They must not
/// reenter the same connection. A later protocol error discards the builder.
pub trait BuildHeaders<N: nitori_bytes::AsBuf = bytes::Bytes, V: nitori_bytes::AsBuf = bytes::Bytes>:
    Sized
{
    /// Storage selected independently for each pseudo-header.
    type Storage: crate::protocol::Storage = iku_pseudo_headers::Uniform<bytes::Bytes>;
    /// The request forms selected by the connection and this storage.
    type Request = crate::RequestPseudoHeaders;
    /// Input to [`begin`](Self::begin). The reader converts a
    /// [`ReceivedStart`](crate::ReceivedStart) with borrowed frame metadata
    /// into this type using [`From`]. By default only the pseudo-headers
    /// are kept.
    type Start = PseudoHeaders<Self::Request>;
    /// Input to [`push`](Self::push). The reader converts each
    /// [`ReceivedFieldLine`](crate::ReceivedFieldLine) using [`From`].
    /// The default keeps the HTTP field and indexing policy.
    type Line = FieldLine<N, V>;
    /// The completed head or trailers.
    type Output;
    /// A local failure to represent a valid HTTP message.
    type Error;

    /// Starts a new section, including one with no ordinary fields.
    ///
    /// # Errors
    ///
    /// Returns the local error if the builder cannot accept this form.
    fn begin(start: Self::Start) -> Result<Self, Self::Error>;

    /// Takes one ordinary field line in section order, with its policy.
    ///
    /// # Errors
    ///
    /// Returns the local error if the builder cannot store the line.
    fn push(&mut self, field: Self::Line) -> Result<(), Self::Error>;

    /// Completes the section after the last ordinary field line. A request
    /// with no explicit authority can use the checked Host value and its
    /// indexing policy. The fallback is absent for responses and trailers.
    ///
    /// # Errors
    ///
    /// Returns the local error if the builder cannot produce the head.
    fn finish(
        self,
        fallback: Option<WithIndexing<Authority<crate::protocol::AuthorityData<Self::Storage>>>>,
    ) -> Result<Self::Output, Self::Error>;
}

impl<R> BuildHeaders for Headers<FieldSection, R> {
    type Request = R;
    type Output = Self;
    type Error = !;

    fn begin(pseudo: PseudoHeaders<R>) -> Result<Self, !> {
        Ok(Self {
            pseudo,
            fields: FieldSection::new(),
        })
    }

    fn push(&mut self, field: FieldLine) -> Result<(), !> {
        self.fields.append(field);
        Ok(())
    }

    fn finish(self, _fallback: Option<WithIndexing<Authority>>) -> Result<Self, !> {
        Ok(self)
    }
}

/// What a request stream reader can deliver for a HEADERS or DATA frame.
///
/// `P` is the payload borrowing the stream for this read. A local failure
/// building a head belongs to the consumed HEADERS frame. Transport and
/// protocol failures are returned by the reader itself.
pub trait ReceiveFrame<P>: Sized {
    /// Collects the fields of a HEADERS frame.
    type Builder: BuildHeaders;

    /// Delivers the result of building the message head or trailers.
    fn headers(
        result: Result<
            <Self::Builder as BuildHeaders>::Output,
            <Self::Builder as BuildHeaders>::Error,
        >,
    ) -> Self;

    /// Delivers the payload without first reading its contents.
    fn data(payload: Data<P>) -> Self;
}

impl<P, R> ReceiveFrame<P> for RequestStreamFrame<P, R> {
    type Builder = Headers<FieldSection, R>;

    fn headers(Ok(headers): Result<Headers<FieldSection, R>, !>) -> Self {
        Self::Headers(headers)
    }

    fn data(payload: Data<P>) -> Self {
        Self::Data(payload)
    }
}

/// A frame of a request stream that carries a message: HEADERS or DATA
/// ([RFC 9114 §4.1]).
///
/// `P` is what the payload of a DATA frame is: a [`DataPayload`] when a
/// reader gives it. The frames of the types that no part of the connection
/// has, and the reserved ones, are skipped by the reader ([RFC 9114 §9]).
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
#[derive(Debug)]
#[non_exhaustive]
pub enum RequestStreamFrame<P, R = crate::RequestPseudoHeaders> {
    /// A HEADERS frame: the head of the message, an informational response
    /// before it, or its trailers. Its field section is decoded, and
    /// acknowledged to the peer's QPACK encoder if it required insertions.
    Headers(Headers<FieldSection, R>),
    /// A DATA frame ([RFC 9114 §7.2.1]).
    ///
    /// [RFC 9114 §7.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1
    Data(Data<P>),
}

/// A DATA frame carrying message content.
///
/// The reader lends a [`DataPayload`]. For writing, `Data(payload)` accepts
/// the same bytes, values and accesses as
/// [`write_data`](crate::RequestStreamWriter::write_data).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Data<P>(pub P);

/// What a [`RequestStreamReader`](crate::RequestStreamReader) gives for a
/// frame.
pub type ReceivedRequestFrame<'a, S> = RequestStreamFrame<DataPayload<'a, S>>;

/// The payload of a DATA frame, borrowing the reader.
pub(super) type Payload<'a, S> = FramePayload<
    &'a mut crate::state::RequestIo<<S as SharedConnection>::Composition>,
    &'a mut PayloadLimit,
>;

/// The two fields of a received frame header, each with its original
/// encoding width and the combined metadata of its own bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameHeader<T, M = ()> {
    /// The type of the frame.
    pub r#type: Value<VarIntField<T>, M>,
    /// The length of its payload in bytes.
    pub length: Value<VarIntField<VarInt>, M>,
}

impl<T, M: Clone> FrameHeader<T, &M> {
    /// Keep the header beyond the borrow of the frame stream.
    pub(crate) fn cloned(self) -> FrameHeader<T, M> {
        FrameHeader {
            r#type: Value {
                value: self.r#type.value,
                metadata: self.r#type.metadata.clone(),
            },
            length: Value {
                value: self.length.value,
                metadata: self.length.metadata.clone(),
            },
        }
    }
}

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
/// whose [`Host`](hatate_wire::frame::payload::PayloadError::Host) holds
/// the request's read error. [`Stream`](crate::ReadRequestStreamError::Stream)
/// carries the original [`StreamReadError`](crate::error::StreamReadError)
/// and the failure of the layer, including the peer's RESET_STREAM code.
/// When a datagram aborts this request, a read or skip that waits, or the
/// next that would reach the stream, stops the peer and reports
/// [`DatagramWithoutSemantics`](crate::ReadRequestStreamError::DatagramWithoutSemantics).
/// The end and length queries only examine the frame's local limit.
///
/// A stream that ends inside the payload is a frame cut short
/// ([RFC 9114 §7.1]): the error of the payload says so, and has the code of
/// the failure of the connection, H3_FRAME_ERROR
/// ([`ErrorCodeOf::error_code`](hatate_wire::error_code::ErrorCodeOf::error_code)).
/// The read or skip that finds it fails the connection, which the application
/// need not do, and the reader reads no more.
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
pub struct DataPayload<'a, S: SharedConnection> {
    payload: FramePayload<DataInput<'a, S>, &'a mut PayloadLimit>,
    header: FrameHeader<DataFrameType, Metadata<LayerOf<S::Choices>>>,
}

impl<'a, S: SharedConnection> DataPayload<'a, S> {
    /// The reader has classified the current frame as DATA.
    pub(super) fn new<T: Copy>(
        frame: Frame<T, Payload<'a, S>, &Metadata<LayerOf<S::Choices>>>,
        stage: &'a mut Stage,
        request: &'a RequestRecord,
        cancellation: &'a mut CancelOnDrop<S>,
    ) -> Self {
        let header = FrameHeader {
            r#type: Value {
                // DATA has type zero and fits every encoding width.
                value: VarIntField::new(DataFrameType, frame.r#type().width())
                    .expect("DATA fits every width"),
                metadata: *frame.type_metadata(),
            },
            length: Value {
                value: frame.length(),
                metadata: *frame.length_metadata(),
            },
        };
        Self {
            payload: frame.into_payload().map_io(|stream| DataInput {
                stream,
                stage,
                request,
                cancellation,
            }),
            header: header.cloned(),
        }
    }

    /// The original DATA header. Its metadata is separate from that of
    /// every segment read from the payload.
    pub const fn header(&self) -> &FrameHeader<DataFrameType, Metadata<LayerOf<S::Choices>>> {
        &self.header
    }

    /// The length of the payload as the frame gave it, whatever was read.
    pub const fn frame_length(&self) -> u64 {
        self.header.length.value.get().get()
    }

    /// The bytes of the payload that are not read or skipped yet.
    pub fn remaining(&self) -> u64 {
        self.payload.remaining()
    }
}

impl<S: SharedConnection> core::fmt::Debug for DataPayload<'_, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DataPayload")
            .field("frame_length", &self.frame_length())
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}

/// A payload is read as its limited source of the receiving end.
impl<S: SharedConnection> Receiver for DataPayload<'_, S> {
    type Family = PayloadSource<DataSource<S>>;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        Pin::new(&mut self.get_mut().payload).view()
    }
}
