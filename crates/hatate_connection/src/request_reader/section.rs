//! Reading the field section of a HEADERS frame from a request stream: the
//! prefix first, so that a section that waits for the dynamic table is not
//! read any further while it waits ([RFC 9204 §2.2.1]).
//!
//! [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
use core::future::poll_fn;

use bytes::Bytes;
use hatate_qpack::section::{DecodeSectionPrefixError, SectionPrefix};
use hatate_wire::frame::{codec::DecodeToEndError, payload::PayloadError};
use nitori_call::OnReceiver;
use nitori_io::calls::{ReadArrayError, ReadToEndError};

use super::fault::{Breach, Fault};
use crate::{
    LayerOf, SharedConnection,
    error::{FieldSectionDecompressionError, StreamReadError},
    head::{DecodeHeadError, Decoded, MalformedMessageError},
    message::{FieldSectionBytes, FieldSectionBytesError, decode_section, maximum_payload_length},
    qpack_table::{DecodeFailure, DecoderTable},
    quic::{ReceiveError, StreamId},
    state::RequestFrames,
};

/// Why a field section was not read.
pub(super) enum SectionFault<H> {
    /// The stream failed or ended inside the frame, or it carries a frame
    /// that is not valid; or the section calls for the failure of the
    /// connection.
    Read(Fault<H>),
    /// The message is malformed, and its stream is stopped.
    Malformed(MalformedMessageError),
    /// The connection ended while the section waited for the table.
    Ended,
}

impl<H> From<DecodeFailure> for SectionFault<H> {
    fn from(failure: DecodeFailure) -> Self {
        match failure {
            DecodeFailure::Decompression(error) => {
                Self::Read(Fault::Breach(Breach::Decompression(error)))
            }
            DecodeFailure::TooManyBlockedStreams { maximum } => {
                Self::Read(Fault::Breach(Breach::TooManyBlockedStreams { maximum }))
            }
            DecodeFailure::Malformed(source) => Self::Malformed(source),
            DecodeFailure::TooLarge => Self::Malformed(MalformedMessageError::FieldSectionTooLarge),
        }
    }
}

/// The prefix error without the failures of the source, which are the
/// error's own: `Err` holds the failure of the source.
fn without_source<E>(error: DecodeSectionPrefixError<E>) -> Result<DecodeSectionPrefixError<!>, E> {
    fn octet<E>(error: ReadArrayError<E>) -> Result<ReadArrayError<!>, E> {
        match error {
            ReadArrayError::Incomplete { source } => Ok(ReadArrayError::Incomplete { source }),
            ReadArrayError::Receiver { source, .. } => Err(source),
        }
    }
    Ok(match error {
        DecodeSectionPrefixError::InsertCountOctet { source } => {
            DecodeSectionPrefixError::InsertCountOctet {
                source: octet(source)?,
            }
        }
        DecodeSectionPrefixError::InsertCount { source } => {
            DecodeSectionPrefixError::InsertCount { source }
        }
        DecodeSectionPrefixError::DeltaBaseOctet { source } => {
            DecodeSectionPrefixError::DeltaBaseOctet {
                source: octet(source)?,
            }
        }
        DecodeSectionPrefixError::DeltaBase { source } => {
            DecodeSectionPrefixError::DeltaBase { source }
        }
    })
}

/// How reading the rest of a payload as the bytes of a field section failed.
fn bytes_fault<H>(error: DecodeToEndError<FieldSectionBytesError<PayloadError<H>>>) -> Fault<H> {
    match error {
        DecodeToEndError::Value {
            source: FieldSectionBytesError(ReadToEndError::Receiver { source, .. }),
        } => source.into(),
        DecodeToEndError::Value {
            source: FieldSectionBytesError(ReadToEndError::DestinationFull { .. }),
        }
        | DecodeToEndError::Unread { .. } => {
            // invariant: the bytes are read into a buffer that grows without a
            // limit, until the payload ends, and take all of it.
            unreachable!("the bytes of a payload are read to its end")
        }
    }
}

/// Reads the field section that is the payload of the HEADERS frame `frames`
/// is at, and decodes it with `decode` against the dynamic table.
///
/// The prefix is read first, with `SectionPrefix`'s `DecodeOn` from the
/// payload. A section whose Required Insert Count is more than the table has
/// received is blocked: its stream is registered as such, and nothing more of
/// the payload is read until the table has the insertions ([RFC 9204
/// §2.2.1]); the connection fails when more streams are blocked than the
/// peer's encoder may leave ([RFC 9204 §2.1.2]). Then the rest of the payload
/// is read, and `decode` is called with the prefix and the rest, in one step
/// that borrows the table: the section is acknowledged when it is read
/// ([RFC 9204 §4.4.1]), and also when its message is malformed ([RFC 9204
/// §2.2.2.1]).
///
/// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §2.2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.1
/// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
pub(super) async fn read_section<S: SharedConnection, T>(
    shared: &S,
    stream: StreamId,
    frames: &mut RequestFrames<LayerOf<S::Choices>>,
    decode: impl Fn(SectionPrefix, Bytes, &DecoderTable) -> Result<Decoded<T>, DecodeHeadError>,
) -> Result<T, SectionFault<StreamReadError<ReceiveError<LayerOf<S::Choices>>>>> {
    let mut payload = frames.frame().into_payload();
    // A payload longer than the limit holds a section over the size limit
    // whatever it holds, and is not read ([RFC 9114 §4.2.2]).
    //
    // [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
    if payload.remaining() > maximum_payload_length() {
        return Err(SectionFault::Malformed(
            MalformedMessageError::FieldSectionPayloadTooLong {
                length: payload.remaining(),
            },
        ));
    }
    let prefix = match payload.decode::<SectionPrefix, OnReceiver>().await {
        Ok(prefix) => prefix,
        Err(error) => {
            return Err(match without_source(error) {
                Ok(source) => SectionFault::Read(Fault::Breach(Breach::Decompression(
                    FieldSectionDecompressionError::new(DecodeHeadError::PrefixRead { source }),
                ))),
                Err(failure) => SectionFault::Read(failure.into()),
            });
        }
    };
    let ready =
        poll_fn(|cx| shared.with(|driver| driver.poll_section_ready(cx, stream, prefix))).await;
    match ready {
        Ok(Ok(())) => {}
        Ok(Err(failure)) => return Err(failure.into()),
        Err(_) => return Err(SectionFault::Ended),
    }
    let lines = match payload
        .decode_to_end::<FieldSectionBytes, OnReceiver>()
        .await
    {
        Ok(FieldSectionBytes(lines)) => lines.freeze(),
        Err(error) => return Err(SectionFault::Read(bytes_fault(error))),
    };
    match decode_section(shared, stream, |table| decode(prefix, lines.clone(), table)).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(failure)) => Err(failure.into()),
        Err(_) => Err(SectionFault::Ended),
    }
}
