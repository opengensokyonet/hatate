//! The head of an HTTP/3 message as the payload of a HEADERS frame: a QPACK
//! field section ([RFC 9204 §4.5]) read into the values of `iku_semantics`
//! and written back from them ([RFC 9114 §4]).
//!
//! A section is read against the dynamic table of the decoder, which the
//! caller gives. Production connections encode outgoing sections dynamically
//! through [`QpackTables`](crate::qpack_table::QpackTables); the encoding
//! helpers in this module (used by tests and `test_support`) write in the
//! static mode of `hatate_qpack`, referring to the static table only so the
//! prefix is zero and the lines are literals or static references. What is
//! read is checked against the rules of RFC 9114 §4.1.2 that a single section
//! can break; the rules that relate the message to its stream (the length of
//! the content, the order of the frames) belong to the readers of the stream.
//!
//! - [`request`]: a request head, with the rules of RFC 9114 §4.3.1, §4.4 and
//!   RFC 9220 §3.
//! - [`response`]: a response head (§4.3.2).
//! - [`trailers`]: a trailer section, which has no pseudo-header fields.
//! - [`section`]: reading and writing the field lines that the three share.
//!
//! [RFC 9114 §4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4
//! [RFC 9204 §4.5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5

mod request;
#[cfg(test)]
mod response;
mod section;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trailers;

use hatate_qpack::field_line;
use hatate_qpack::section::{DecodeSectionPrefixError, PrefixError, ReferenceError};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use hatate_wire_qpack::QpackErrorCode;
use iku_semantics::content_length::{ContentLength, ContentLengthError};
use iku_semantics::field::{FieldNameError, FieldSection, FieldValueError};
use iku_semantics::head::RequestControlError;
use iku_semantics::host::HostFieldError;
use iku_semantics::method::MethodError;
use iku_semantics::protocol::ProtocolError;
use iku_semantics::status::ParseStatusCodeError;
use iku_semantics::target::{DoubleSlashPathError, MissingAuthorityError};
use iku_uri::{AuthorityError, PathAndQueryError, SchemeError};
use snafu::{ResultExt, Snafu};

pub(crate) use request::{
    AuthorityNeed, check_extended_headers, check_request_headers, is_options_without_path,
};
#[cfg(test)]
pub(crate) use request::{ReceivedRequestHead, decode_request_head, encode_request_head};
#[cfg(test)]
pub(crate) use response::{decode_response_head, encode_response_head};
pub(crate) use section::{Built, Message, ReceivedSection, read_received_section};
#[cfg(any(test, feature = "test-support"))]
pub(crate) use section::{encode_headers, read_section_after_prefix};
#[cfg(test)]
pub(crate) use trailers::{decode_trailers, encode_trailers};

/// A field section read against the dynamic table, as the head or the
/// trailers of a message: its value if the table has the entries the section
/// requires, or the number of insertions that it waits for.
///
/// A section whose message is malformed was read all the same: QPACK has
/// decompressed it, and the decoder acknowledges it as it does any other
/// ([RFC 9204 §2.2.2.1]).
///
/// [RFC 9204 §2.2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.1
#[derive(Debug)]
pub(crate) enum Decoded<T> {
    /// The section was read.
    Ready {
        /// What the section is.
        value: T,
        /// The Required Insert Count of the section ([RFC 9204 §4.5.1.1]),
        /// which is not 0 when the section refers to the dynamic table: then
        /// the decoder acknowledges it ([RFC 9204 §4.4.1]).
        ///
        /// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
        /// [RFC 9204 §4.5.1.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.1.1
        required_insert_count: u64,
    },
    /// The section was read, and the message it makes is not valid HTTP
    /// (RFC 9114 §4.1.2).
    Malformed {
        /// The rule it breaks.
        source: MalformedMessageError,
        /// The Required Insert Count of the section, as for
        /// [`Ready`](Self::Ready).
        required_insert_count: u64,
    },
    /// The table has fewer insertions than the section requires
    /// ([RFC 9204 §2.1.2]): it is read again when it has them.
    ///
    /// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
    Blocked {
        /// The insertions the section requires.
        required_insert_count: u64,
    },
}

#[cfg(test)]
impl<T> Decoded<T> {
    /// What the section is, made into something else by `make`, which can
    /// fail: the message is then malformed, and the section was read all the
    /// same.
    pub(crate) fn try_map<U>(
        self,
        make: impl FnOnce(T) -> Result<U, MalformedMessageError>,
    ) -> Decoded<U> {
        match self {
            Self::Ready {
                value,
                required_insert_count,
            } => match make(value) {
                Ok(value) => Decoded::Ready {
                    value,
                    required_insert_count,
                },
                Err(source) => Decoded::Malformed {
                    source,
                    required_insert_count,
                },
            },
            Self::Malformed {
                source,
                required_insert_count,
            } => Decoded::Malformed {
                source,
                required_insert_count,
            },
            Self::Blocked {
                required_insert_count,
            } => Decoded::Blocked {
                required_insert_count,
            },
        }
    }
}

/// A field section that could not be read as the head or the trailers of a
/// message.
///
/// A section that QPACK cannot read ([`PrefixRead`](Self::PrefixRead),
/// [`Prefix`](Self::Prefix), [`FieldLine`](Self::FieldLine), [`InvalidReference`](Self::InvalidReference))
/// is an error of the connection, QPACK_DECOMPRESSION_FAILED (RFC 9204
/// §2.2.3, §4.5.1, §4.5.2). A section over the size that the reader allows is
/// not: the reader of the stream decides what it calls for, because it
/// differs between a request and a response (RFC 9114 §4.2.2). A section that
/// QPACK reads and whose message is malformed is not a failure of this kind
/// ([`Decoded::Malformed`]): it is read, and acknowledged.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(self)))]
pub(crate) enum DecodeHeadError {
    /// The prefix of the section cannot be read: the section ends inside it,
    /// or one of its integers is not valid (RFC 9204 §4.5.1).
    #[snafu(display("the field section prefix cannot be read"))]
    PrefixRead {
        /// The failure of reading the prefix from the bytes of the section.
        source: DecodeSectionPrefixError<!>,
    },
    /// The prefix of the section is not valid for the dynamic table
    /// (RFC 9204 §4.5.1).
    #[snafu(display("the field section prefix is not valid"))]
    Prefix {
        /// The failure of the prefix.
        source: PrefixError,
    },
    /// A field line is not valid: it is incomplete, or its index or its
    /// literal cannot be read (RFC 9204 §4.5, §3.1, §4.1.2).
    #[snafu(display("a field line is not valid"))]
    FieldLine {
        /// The failure of the line.
        source: field_line::ReadError,
    },
    /// A field line refers to an entry of the dynamic table that the section
    /// may not use: one that is evicted, not yet received, or not below the
    /// Required Insert Count, or an index that counts below zero (RFC 9204
    /// §2.2.3, §3.2.5, §4.5.2).
    #[snafu(display("a field line refers to a dynamic table entry it may not use"))]
    InvalidReference {
        /// The rule that the reference breaks.
        source: ReferenceError,
    },
    /// The section is larger than the reader allows, counting 32 octets for
    /// each field line (RFC 9114 §4.2.2).
    #[snafu(display("the field section is larger than allowed"))]
    TooLarge,
}

/// The code of the failure: QPACK_DECOMPRESSION_FAILED for a section that QPACK
/// cannot read, and none for a section that is too large, which the reader of
/// the stream answers.
impl ErrorCodeOf<ErrorCode> for DecodeHeadError {
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::PrefixRead { .. }
            | Self::Prefix { .. }
            | Self::FieldLine { .. }
            | Self::InvalidReference { .. } => Some(QpackErrorCode::DecompressionFailed.into()),
            Self::TooLarge => None,
        }
    }
}

/// Checks that the Content-Length fields of a head have a valid length
/// (RFC 9110 §8.6): the rule of a request and of a response that is read, and
/// of those that are written. The trailers do not have it checked.
pub(crate) fn check_content_length(
    fields: &FieldSection<impl iku_semantics::field::Field>,
) -> Result<(), MalformedMessageError> {
    ContentLength::from_fields(fields).context(InvalidContentLengthSnafu)?;
    Ok(())
}

/// A message that breaks a rule of HTTP/3 ([RFC 9114 §4.1.2]): one variant
/// for each rule, found in its field section or in the lengths of its DATA
/// frames. A section number is one of RFC 9114 unless another RFC is named.
/// The error of a stream that reads such a message has told the peer
/// H3_MESSAGE_ERROR.
///
/// A `line` is the position of a field line in the section, counting from 0
/// and counting the pseudo-header fields.
///
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(self)))]
#[non_exhaustive]
pub enum MalformedMessageError {
    /// A non-tunnel 204 or 304 response included trailers.
    #[snafu(display("trailers forbidden for this response"))]
    TrailersForbidden,
    /// A field name has an uppercase letter (§4.2).
    #[snafu(display("the name of field line {line} has an uppercase letter"))]
    UppercaseFieldName {
        /// The line.
        line: usize,
    },
    /// A field name is not a token (§4.1.2, RFC 9110 §5.1).
    #[snafu(display("the name of field line {line} is not valid"))]
    InvalidFieldName {
        /// The line.
        line: usize,
        /// What is wrong with the name.
        source: FieldNameError,
    },
    /// A field value holds a character that it cannot, or starts or ends with
    /// whitespace (§4.1.2, RFC 9110 §5.5).
    #[snafu(display("the value of field line {line} is not valid"))]
    InvalidFieldValue {
        /// The line.
        line: usize,
        /// What is wrong with the value.
        source: FieldValueError,
    },
    /// A field is one of the connection-specific fields of HTTP/1.1, which
    /// HTTP/3 does not have (§4.2); a TE field with only the value `trailers`
    /// in a request is not one.
    #[snafu(display("field line {line} is a connection-specific field"))]
    ConnectionSpecificField {
        /// The line.
        line: usize,
    },
    /// A request has a TE field with a value other than `trailers` (§4.2).
    #[snafu(display("a TE field has a value other than trailers"))]
    TeOtherThanTrailers,
    /// The Content-Length fields have no valid length (RFC 9110 §8.6).
    #[snafu(display("the content length is not valid"))]
    InvalidContentLength {
        /// What is wrong with it.
        source: ContentLengthError,
    },
    /// A pseudo-header field comes after a regular field (§4.3).
    #[snafu(display("pseudo-header field line {line} comes after a regular field"))]
    PseudoHeaderAfterField {
        /// The line.
        line: usize,
    },
    /// A trailer section has a pseudo-header field (§4.3).
    #[snafu(display("trailer field line {line} is a pseudo-header field"))]
    PseudoHeaderInTrailers {
        /// The line.
        line: usize,
    },
    /// A pseudo-header field is not one that HTTP/3 defines (§4.3).
    #[snafu(display("pseudo-header field line {line} is not defined"))]
    UnknownPseudoHeader {
        /// The line.
        line: usize,
    },
    /// A request has `:status` (§4.3).
    #[snafu(display("request has the response pseudo-header field of line {line}"))]
    ResponsePseudoHeaderInRequest {
        /// The line.
        line: usize,
    },
    /// A response has a pseudo-header field of a request (§4.3).
    #[snafu(display("response has the request pseudo-header field of line {line}"))]
    RequestPseudoHeaderInResponse {
        /// The line.
        line: usize,
    },
    /// A pseudo-header field appears twice (§4.3.1, §4.3.2).
    #[snafu(display("pseudo-header field line {line} repeats an earlier one"))]
    DuplicatePseudoHeader {
        /// The line.
        line: usize,
    },
    /// A request has no `:method` (§4.3.1).
    #[snafu(display("the request has no :method"))]
    MissingMethod,
    /// `:method` is not a method (§4.3.1, RFC 9110 §9.1).
    #[snafu(display(":method is not valid"))]
    InvalidMethod {
        /// What is wrong with it.
        source: MethodError,
    },
    /// A request that is not a plain CONNECT has no `:scheme` (§4.3.1,
    /// RFC 9220 §3, RFC 8441 §4).
    ///
    /// The same rule also applies to an extended CONNECT request.
    #[snafu(display("the request has no :scheme"))]
    MissingScheme,
    /// `:scheme` is not a scheme (§4.3.1, RFC 3986 §3.1).
    #[snafu(display(":scheme is not valid"))]
    InvalidScheme {
        /// What is wrong with it.
        source: SchemeError,
    },
    /// A request that is not a plain CONNECT has no `:path` (§4.3.1, RFC 9220
    /// §3, RFC 8441 §4).
    ///
    /// One variant for both rules, as for
    /// [`MissingScheme`](Self::MissingScheme).
    #[snafu(display("the request has no :path"))]
    MissingPath,
    /// `:path` is empty (§4.3.1). An `http` or `https` request needs a path,
    /// and an OPTIONS request of any scheme has `*` when its URI has none. A
    /// request of another scheme may leave `:path` empty.
    #[snafu(display(":path is empty"))]
    EmptyPath,
    /// `:path` starts with `//`, and the request has neither `:authority` nor
    /// a Host field with an authority (RFC 3986 §3.3).
    #[snafu(display(":path starts with two slashes, and the request has no authority"))]
    DoubleSlashPath {
        /// The rule of the target.
        source: DoubleSlashPathError,
    },
    /// `:path` is neither `*` nor an absolute path with a query (§4.3.1).
    #[snafu(display(":path is not valid"))]
    InvalidPath {
        /// What is wrong with it.
        source: PathAndQueryError,
    },
    /// `:authority` is not an authority, or has userinfo (§4.3.1).
    #[snafu(display(":authority is not valid"))]
    InvalidAuthority {
        /// What is wrong with it.
        source: AuthorityError,
    },
    /// The Host field is repeated or is not an authority (§4.3.1, RFC 9110
    /// §7.2).
    #[snafu(display("the Host field is not valid"))]
    InvalidHost {
        /// What is wrong with it.
        source: HostFieldError,
    },
    /// `:authority` and the Host field differ (§4.3.1).
    #[snafu(display(":authority and the Host field differ"))]
    AuthorityHostMismatch,
    /// An extended request must use CONNECT (RFC 8441 §4).
    #[snafu(display("a request with :protocol must use CONNECT"))]
    ProtocolWithoutConnect,
    /// `:protocol` is not a protocol (RFC 8441 §4, RFC 9220 §3).
    #[snafu(display(":protocol is not valid"))]
    InvalidProtocol {
        /// What is wrong with it.
        source: ProtocolError,
    },
    /// A CONNECT request without `:protocol` has no `:authority` (§4.4).
    #[snafu(display("the CONNECT request has no :authority"))]
    ConnectWithoutAuthority,
    /// A CONNECT request without `:protocol` has `:scheme` (§4.4).
    #[snafu(display("the CONNECT request has :scheme"))]
    ConnectWithScheme,
    /// A CONNECT request without `:protocol` has `:path` (§4.4).
    #[snafu(display("the CONNECT request has :path"))]
    ConnectWithPath,
    /// The scheme requires an authority, and the request has neither
    /// `:authority` nor a Host field with one (§4.3.1).
    #[snafu(display("the request has no authority, and its scheme needs one"))]
    SchemeWithoutAuthority {
        /// The rule of the target.
        source: MissingAuthorityError,
    },
    /// The scheme requires no authority, the request has none, and yet there
    /// is a Host field, which is empty (§4.3.1). A `:path` that starts with
    /// `//` is reported first, as [`DoubleSlashPath`](Self::DoubleSlashPath).
    #[snafu(display("the Host field is empty, and the request has no authority"))]
    EmptyHost,
    /// The method, the target and the protocol of a request do not agree
    /// (§4.4, RFC 9110 §7.1, RFC 8441 §4).
    #[snafu(display("the method, target and protocol of the request do not agree"))]
    InconsistentRequest {
        /// The rule that they break.
        source: RequestControlError,
    },
    /// A response has no `:status` (§4.3.2).
    #[snafu(display("the response has no :status"))]
    MissingStatus,
    /// `:status` is not a three-digit status code (§4.3.2).
    #[snafu(display(":status is not valid"))]
    InvalidStatus {
        /// What is wrong with it.
        source: ParseStatusCodeError,
    },
    /// A response has the status 101, which HTTP/3 does not have
    /// (RFC 9114 §4.5).
    #[snafu(display("HTTP/3 has no 101 response"))]
    SwitchingProtocols,
    /// A request has `:protocol`, and this endpoint did not send
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441 §3, §4, RFC 9220 §3).
    #[snafu(display("the request has :protocol, and extended CONNECT is not enabled"))]
    ProtocolNotEnabled,
    /// The field section is larger than this endpoint takes, counting 32
    /// octets for each field line (RFC 9114 §4.2.2, §10.5.1).
    #[snafu(display("the field section is larger than allowed"))]
    FieldSectionTooLarge,
    /// The payload of a HEADERS frame is longer than this endpoint reads: more
    /// than 4 times the limit of a field section, 16384 octets as
    /// SETTINGS_MAX_FIELD_SECTION_SIZE tells the peer, which a section within
    /// the limit does not need however it is compressed (RFC 9114 §4.2.2,
    /// §10.5.1). The payload is not read.
    #[snafu(display("the payload of the HEADERS frame is {length} octets, which is too long"))]
    FieldSectionPayloadTooLong {
        /// The length of the payload, as the frame gave it.
        length: u64,
    },
    /// The DATA frames carry another number of octets than the Content-Length
    /// field of the message says (RFC 9114 §4.1.2), or any in a response that
    /// is defined to have no content (RFC 9110 §6.4.1). `received` counts, when
    /// the frames carry more than announced, the whole of the frame that went
    /// over.
    #[snafu(display("the content has {received} octets, and not {announced}"))]
    ContentLengthMismatch {
        /// The length the field gives, or 0 in a response that is defined to
        /// have no content, whatever its field says.
        announced: u64,
        /// The octets the DATA frames carry.
        received: u64,
    },
}
