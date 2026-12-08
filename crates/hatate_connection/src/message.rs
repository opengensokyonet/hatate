//! What the ends of a message on a request stream have in common: writing
//! frames to the sending end, reading a field section out of a HEADERS frame,
//! and what a head written to the peer may hold.
use alloc::vec::Vec;
use bytes::{Buf, Bytes, BytesMut};
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::Http3FrameType,
};
use iku_semantics::{
    connection::remove_connection_specific,
    field::{FieldName, FieldSection, FieldValue},
    te::has_member_other_than_trailers,
};
use nitori_call::{OnReceiver, ReceiverAccess};
use nitori_codec::{DecodeOn, prelude::*};
use nitori_io::{
    Read,
    calls::{ReadToEndError, ReadToEndExt as _, WriteAllHostExt as _},
};
use sakuya_var_int::{VarInt, VarIntField};

use crate::{
    quic::{QuicLayer, SendStream},
    state::RequestFrames,
};

/// The head of a frame of type `frame_type` whose payload is `length`
/// bytes long ([RFC 9114 §7.1]).
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
pub(crate) fn frame_head(frame_type: Http3FrameType, length: usize) -> Bytes {
    // invariant: a payload that is in memory is far shorter than 2^62.
    let length = u64::try_from(length)
        .ok()
        .and_then(|length| VarInt::new(length).ok())
        .expect("a payload in memory is shorter than 2^62");
    let mut bytes = Vec::with_capacity(9);
    bytes
        .sync_encode_unpin(VarIntField::shortest(frame_type.value()))
        .expect("a vector takes every byte");
    bytes
        .sync_encode_unpin(VarIntField::shortest(length))
        .expect("a vector takes every byte");
    Bytes::from(bytes)
}

/// The bytes of a HEADERS frame whose payload is the field section
/// `section`.
pub(crate) fn headers_frame(section: BytesMut) -> impl Buf {
    let section = section.freeze();
    frame_head(Http3FrameType::Headers, section.len()).chain(section)
}

/// Removes from the fields of a message the ones HTTP/3 does not carry, the
/// connection-specific fields ([RFC 9114 §4.2], [RFC 9110 §7.6.1]).
///
/// A request may keep `TE`, when it holds nothing but `trailers`, which
/// `keep_te_trailers` says.
///
/// [RFC 9110 §7.6.1]: https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.1
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
pub(crate) fn remove_what_http3_does_not_carry(fields: &mut FieldSection, keep_te_trailers: bool) {
    let te: Vec<FieldValue> = if keep_te_trailers && !has_member_other_than_trailers(fields) {
        fields.get_all(&FieldName::TE).cloned().collect()
    } else {
        Vec::new()
    };
    remove_connection_specific(fields);
    for value in te {
        fields.append(FieldName::TE, value);
    }
}

/// Why writing to a sending end failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendFailure {
    /// An earlier write was dropped before it completed: the end is in the
    /// middle of a frame and is abandoned.
    Abandoned,
    /// The stream cannot be written any more: the peer stopped it, or the
    /// layer ended.
    Stream,
}

/// The sending end of a request stream, until it is finished or reset: what
/// is written to it, and what becomes of it when it is dropped.
///
/// A write that is dropped before it completes may have written part of a
/// frame, so the end is abandoned: later writes fail with
/// [`SendFailure::Abandoned`]. An end dropped neither finished nor reset is
/// reset with H3_REQUEST_CANCELLED ([RFC 9114 §4.1.1]).
///
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
pub(crate) struct SendEnd<Y: QuicLayer> {
    stream: Option<Y::SendStream>,
    /// A write was begun and has not completed.
    busy: bool,
}

impl<Y: QuicLayer> SendEnd<Y> {
    pub(crate) const fn new(stream: Y::SendStream) -> Self {
        Self {
            stream: Some(stream),
            busy: false,
        }
    }

    /// Writes all of `bytes`.
    pub(crate) async fn write(&mut self, bytes: impl Buf) -> Result<(), SendFailure> {
        if self.busy {
            return Err(SendFailure::Abandoned);
        }
        let Some(stream) = self.stream.as_mut() else {
            return Err(SendFailure::Stream);
        };
        self.busy = true;
        let written = stream.write_all_unpin(bytes, ()).await;
        self.busy = false;
        written.map(|_| ()).map_err(|_| SendFailure::Stream)
    }

    /// Ends what is written: the message is complete.
    pub(crate) fn finish(mut self) -> Result<(), SendFailure> {
        if self.busy {
            return Err(SendFailure::Abandoned);
        }
        match self.stream.as_mut().map(SendStream::finish) {
            Some(Ok(())) => {
                self.stream = None;
                Ok(())
            }
            // The stream is dropped reset.
            Some(Err(_)) | None => Err(SendFailure::Stream),
        }
    }

    /// Abandons the stream with `code`.
    pub(crate) fn reset(mut self, code: ErrorCode) {
        if let Some(mut stream) = self.stream.take() {
            stream.reset(code);
        }
    }
}

impl<Y: QuicLayer> Drop for SendEnd<Y> {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.as_mut() {
            stream.reset(ErrorCode::H3_REQUEST_CANCELLED);
        }
    }
}

/// The bytes of a field section: what is left of the payload of a HEADERS
/// frame.
pub(crate) struct FieldSectionBytes(pub(crate) BytesMut);

/// Why the bytes of a field section could not be read.
#[derive(Debug)]
pub(crate) struct FieldSectionBytesError<E>(pub(crate) ReadToEndError<E>);

/// The code of the failure of the payload, which is the failure of the
/// connection when the stream ended inside the frame ([RFC 9114 §7.1]).
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for FieldSectionBytesError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        self.0.host_error().and_then(ErrorCodeOf::error_code)
    }
}

impl<S> DecodeOn<S> for FieldSectionBytes
where
    S: ReceiverAccess<Family: Read<Metadata = ()>>,
{
    type Error = FieldSectionBytesError<<S::Family as Read>::Error>;

    async fn decode_on(io: &mut S) -> Result<Self, Self::Error> {
        let mut bytes = BytesMut::new();
        io.read_to_end(&mut bytes)
            .await
            .map_err(FieldSectionBytesError)?;
        Ok(Self(bytes))
    }
}

/// What reading the field section of the HEADERS frame a stream is at gave.
pub(crate) enum SectionRead {
    /// The payload is longer than the field sections this endpoint takes
    /// ([RFC 9114 §4.2.2]): it was not read.
    ///
    /// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
    TooLarge,
    /// The field section.
    Section(Bytes),
    /// The stream failed, or ended inside the frame; the code of that
    /// failure, if it has one, which fails the connection.
    Failed(Option<ErrorCode>),
}

/// Reads the field section that is the payload of the HEADERS frame `frames`
/// is at.
pub(crate) async fn read_section<Y: QuicLayer>(frames: &mut RequestFrames<Y>) -> SectionRead {
    let mut payload = frames.frame().into_payload();
    if payload.remaining() > u64::from(crate::MAXIMUM_FIELD_SECTION_SIZE) {
        drop(payload);
        return SectionRead::TooLarge;
    }
    match payload
        .decode_to_end::<FieldSectionBytes, OnReceiver>()
        .await
    {
        Ok(FieldSectionBytes(bytes)) => SectionRead::Section(bytes.freeze()),
        Err(error) => SectionRead::Failed(error.error_code()),
    }
}

/// The largest field section this endpoint takes, as the decoders count it.
pub(crate) fn maximum_section_size() -> usize {
    usize::try_from(crate::MAXIMUM_FIELD_SECTION_SIZE).unwrap_or(usize::MAX)
}
