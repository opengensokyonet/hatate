//! Reading the field section of a HEADERS frame from a request stream: the
//! prefix first, so that a section that waits for the dynamic table is not
//! read any further while it waits ([RFC 9204 §2.2.1]).
//!
//! [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
use core::{future::poll_fn, task::Poll};

use hatate_qpack::section::{DecodeSectionPrefixError, PrefixError, SectionPrefix};
use hatate_wire::frame::{HeadersFrameType, codec::DecodeToEndError, payload::PayloadError};
use nitori_call::OnReceiver;
use nitori_io::{Value, calls::ReadArrayError};
use sakuya_var_int::VarIntField;

use super::{
    ReceivedLineOf, StartOf,
    fault::{Breach, Fault},
};
use crate::{
    BuildHeaders, FrameHeader, HeadersKind, LayerOf, SharedConnection,
    error::{FieldSectionDecompressionError, StreamReadError},
    head::{
        Built, DecodeHeadError, Decoded, MalformedMessageError, ReceivedSection,
        read_received_section,
    },
    message::{FieldSectionBytes, decode_section, maximum_payload_length},
    origins::{Reads, ReadsOf},
    protocol::{ReadRequest, Selected},
    qpack_table::DecodeFailure,
    quic::{ReceiveError, StreamId},
    shared::Operate as _,
    state::RequestFrames,
};

/// Why a field section was not read.
pub(crate) enum SectionFault<H> {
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
pub(crate) fn without_source<E>(
    error: DecodeSectionPrefixError<E>,
) -> Result<DecodeSectionPrefixError<!>, E> {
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
fn bytes_fault<H>(error: DecodeToEndError<PayloadError<H>>) -> Fault<H> {
    match error {
        DecodeToEndError::Value { source } => source.into(),
        DecodeToEndError::Unread { .. } => {
            // invariant: the bytes are read into a buffer that grows without a
            // limit, until the payload ends, and take all of it.
            unreachable!("the bytes of a payload are read to its end")
        }
    }
}

/// Reads the field section that is the payload of the HEADERS frame `frames`
/// is at, and decodes it against the dynamic table.
///
/// The prefix is read first, with `SectionPrefix`'s `DecodeOn` from the
/// payload. A section whose Required Insert Count is more than the table has
/// received is blocked: its stream is registered as such, and nothing more of
/// the payload is read until the table has the insertions ([RFC 9204
/// §2.2.1]), or until the peer resets the stream, which is the failure of the
/// read then. The connection fails when more streams are blocked than the
/// peer's encoder may leave ([RFC 9204 §2.1.2]). Then the rest of the payload
/// is read, and the decoder takes the prefix and the rest in one step
/// that borrows the table: the section is acknowledged when it is read
/// ([RFC 9204 §4.4.1]), and also when its message is malformed ([RFC 9204
/// §2.2.2.1]).
///
/// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §2.2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.1
/// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
pub(super) async fn read_section<S: SharedConnection, B: BuildHeaders>(
    shared: &S,
    stream: StreamId,
    frames: &mut RequestFrames<S::Composition>,
    kind: HeadersKind,
    complete: impl FnMut(&mut crate::ConnectionDriver<S::Composition>, &Built<B>),
) -> Result<Built<B>, SectionFault<StreamReadError<ReceiveError<LayerOf<S::Choices>>>>>
where
    B::Start: for<'m> From<StartOf<'m, B::Request, S::Choices>>,
    B::Line: From<ReceivedLineOf<S::Choices>>,
    Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
{
    let mut payload = frames.frame_ref().into_payload();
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
    let prefix = match payload
        .decode::<Value<SectionPrefix, _>, OnReceiver>()
        .await
    {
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
    // The payload is let go of for the wait, which reads nothing of it.
    drop(payload);
    let io = frames.io_mut();
    let mut waited = false;
    poll_fn(|cx| {
        let table =
            match shared.operate(|driver| driver.poll_section_ready(cx, stream, prefix.value)) {
                Poll::Ready(Err(_)) => return Poll::Ready(Err(SectionFault::Ended)),
                Poll::Ready(Ok(ready)) => Poll::Ready(ready.map_err(SectionFault::from)),
                Poll::Pending => Poll::Pending,
            };
        // A section that waited is not decoded once the stream is reset, even
        // if the insertions arrived as well: the request is gone.
        if (waited || table.is_pending())
            && let Poll::Ready(error) = io.poll_reset_received(cx)
        {
            return Poll::Ready(Err(SectionFault::Read(Fault::Stream(error))));
        }
        waited = true;
        table
    })
    .await?;
    let mut payload = frames.frame_ref().into_payload();
    let FieldSectionBytes { bytes, mut reads } = payload
        .decode_to_end::<FieldSectionBytes<ReadsOf<S::Choices>>, OnReceiver>()
        .await
        .map_err(|error| SectionFault::Read(bytes_fault(error)))?;
    let lines = bytes.freeze();
    let position = match payload.into_source() {
        Ok(io) => io.position().map(|end| {
            let start = end - lines.len() as u64;
            reads.absolute(start);
            start
        }),
        // invariant: decode_to_end consumed the whole frame payload.
        Err(_) => unreachable!("a complete field section ends its frame"),
    };
    let encoded_insert_count = prefix.value.encoded_insert_count().value();
    let mut prefix = Some(prefix);
    match decode_section(
        shared,
        stream,
        move |table, origins, advertised| {
            // Borrow the header only inside the synchronous conversion. No
            // reference to a mark is held over an await.
            let frame = frames.frame_ref();
            let header = FrameHeader {
                r#type: Value {
                    // invariant: HEADERS has type one and fits every width.
                    value: VarIntField::new(HeadersFrameType, frame.r#type().width())
                        .expect("HEADERS fits every encoding width"),
                    metadata: *frame.type_metadata(),
                },
                length: Value {
                    value: frame.length(),
                    metadata: *frame.length_metadata(),
                },
            };
            let input = ReceivedSection::<S::Choices> {
                header,
                stream,
                prefix: &mut prefix,
                position,
                reads: reads.marks(),
                lines: lines.clone(),
            };
            match read_received_section::<B, Selected<S::Composition>, S::Choices>(
                input, kind, advertised, table, origins,
            )? {
                // The table had the insertions. That the prefix stands for
                // more now means that the encoder made as many insertions as
                // the maximum capacity has entries since, and so evicted what
                // this section, which is not acknowledged, may refer to
                // ([RFC 9204 §2.1.1]).
                //
                // [RFC 9204 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.1
                Decoded::Blocked { .. } => Err(DecodeHeadError::Prefix {
                    source: PrefixError::ImpossibleInsertCount {
                        encoded_insert_count,
                    },
                }),
                decoded => Ok(decoded),
            }
        },
        complete,
    )
    .await
    {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(failure)) => Err(failure.into()),
        Err(_) => Err(SectionFault::Ended),
    }
}
