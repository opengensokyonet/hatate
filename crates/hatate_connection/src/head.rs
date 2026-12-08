//! The head of a message as a field section: reading the heads of requests
//! and responses and trailers from the payload of a HEADERS frame, and
//! writing them.
//!
//! This is a stand-in with the signatures of the real codec, whose bodies
//! are not written: what calls them is tested where the test does not need
//! them, and the others are ignored until the codec replaces this file.
#![allow(
    dead_code,
    reason = "a stand-in: the encoders and the decoders of responses and trailers are for the application handle"
)]
use bytes::{BufMut, Bytes};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_qpack::QpackErrorCode;
use iku_semantics::{
    field::FieldSection,
    head::{RequestHead, ResponseHead},
};
use snafu::Snafu;

/// Why the payload of a HEADERS frame is not a head or trailers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub(crate) enum DecodeHeadError {
    /// QPACK cannot decompress the field section: a connection error
    /// ([RFC 9204 §2.2.3]).
    ///
    /// [RFC 9204 §2.2.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3
    #[snafu(display("the field section cannot be decompressed"))]
    Qpack,
    /// The field section is larger than the limit ([RFC 9114 §4.2.2]).
    ///
    /// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
    #[snafu(display("the field section is larger than the limit"))]
    TooLarge,
    /// The fields are no valid message ([RFC 9114 §4.1.2]).
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    #[snafu(display("the field section is no valid message"))]
    Malformed,
}

impl DecodeHeadError {
    /// The code of the error the failure is: of the connection for a failure
    /// of QPACK, of the stream for the others.
    pub(crate) fn code(&self) -> ErrorCode {
        match self {
            Self::Qpack => QpackErrorCode::DecompressionFailed.into(),
            Self::TooLarge => ErrorCode::H3_EXCESSIVE_LOAD,
            Self::Malformed => ErrorCode::H3_MESSAGE_ERROR,
        }
    }
}

/// Reads the head of a request from the payload of a HEADERS frame, whose
/// field section may not be larger than `maximum_size`.
pub(crate) fn decode_request_head(
    payload: Bytes,
    maximum_size: usize,
) -> Result<RequestHead, DecodeHeadError> {
    let _ = (payload, maximum_size);
    todo!("the head codec")
}

/// Reads the head of a response from the payload of a HEADERS frame.
pub(crate) fn decode_response_head(
    payload: Bytes,
    maximum_size: usize,
) -> Result<ResponseHead, DecodeHeadError> {
    let _ = (payload, maximum_size);
    todo!("the head codec")
}

/// Reads trailers from the payload of a HEADERS frame.
pub(crate) fn decode_trailers(
    payload: Bytes,
    maximum_size: usize,
) -> Result<FieldSection, DecodeHeadError> {
    let _ = (payload, maximum_size);
    todo!("the head codec")
}

/// Writes the payload of the HEADERS frame of a request head.
pub(crate) fn encode_request_head(head: &RequestHead, output: &mut impl BufMut) {
    let _ = (head, output);
    todo!("the head codec")
}

/// Writes the payload of the HEADERS frame of a response head.
pub(crate) fn encode_response_head(head: &ResponseHead, output: &mut impl BufMut) {
    let _ = (head, output);
    todo!("the head codec")
}

/// Writes the payload of the HEADERS frame of trailers.
pub(crate) fn encode_trailers(fields: &FieldSection, output: &mut impl BufMut) {
    let _ = (fields, output);
    todo!("the head codec")
}
