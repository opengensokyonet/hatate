//! The head of a message as a request stream's wrapper gives and takes it:
//! the pseudo-header fields, typed by where they stand, and the other fields
//! ([RFC 9114 §4.3]).
//!
//! A [`Headers`] is what one HEADERS frame holds: the head of a request, an
//! informational or the final response, or the trailers of a message. What
//! [`HttpReceive`](crate::HttpReceive) gives has been checked
//! against the rules of [RFC 9114 §4.2], [RFC 9114 §4.3] and [RFC 9114
//! §4.1.2] that a single field section can break, so converting it into the
//! head of `iku_semantics` only moves its parts. A `Headers` that is made by
//! hand can break them, and the conversions into the heads report the rules
//! that the types of `iku_semantics` check.
//!
//! [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
//! [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
//! [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
use alloc::vec::Vec;

use bytes::Bytes;
#[cfg(any(test, feature = "test-util"))]
use bytes::BytesMut;
use iku_pseudo_headers::IntoRequestControlError;
use iku_semantics::{
    field::{FieldIndexing, FieldLine, FieldLineWithoutIndexing, FieldSection, WithIndexing},
    head::{
        HeadTypes, HttpRequestControl, IndexedHeadTypes, IndexedHttpRequestControl,
        RequestControlError,
    },
    host::{HostField, HostFieldError},
    status::StatusCode,
    target::{DoubleSlashPathError, EmptyPathError, MissingAuthorityError},
};
use iku_uri::Authority;
use nitori_driver::id::Numbered;
use snafu::Snafu;

/// HTTP's three request forms, with the policies needed for forwarding.
#[derive(Numbered)]
pub struct Http;
/// The corresponding semantic heads after removing indexing policies.
pub struct PlainHttp;

impl HeadTypes for Http {
    type RequestControl = IndexedHttpRequestControl;
    type ResponseControl = WithIndexing<StatusCode>;
    type FieldLine = FieldLine;
}
impl HeadTypes for PlainHttp {
    type RequestControl = HttpRequestControl;
    type ResponseControl = StatusCode;
    type FieldLine = FieldLineWithoutIndexing;
}
impl IndexedHeadTypes for Http {
    type Plain = PlainHttp;
}

/// An indexed request head for the HTTP part.
pub type RequestHead = iku_semantics::head::RequestHead<Http>;
/// An indexed response head for the HTTP part.
pub type ResponseHead = iku_semantics::head::ResponseHead<Http>;

use crate::protocol::fields_for_http3;

/// The content of one HEADERS frame: its pseudo-header fields, and the fields
/// after them ([RFC 9114 §4.1], [RFC 9114 §4.3]).
///
/// A reader provides an ordered [`FieldSection`]. When writing, `F` can also
/// be a one-pass source of ordinary field lines.
///
/// The names of the fields are lowercase ([RFC 9114 §4.2]), and a field that
/// is connection-specific is not among them, except `te` with the only value
/// `trailers` in a request.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
#[derive(Debug, PartialEq, Eq)]
pub struct Headers<F = FieldSection, R = RequestPseudoHeaders> {
    /// The pseudo-header fields, by the kind of message the frame is the
    /// head or the trailers of.
    pub pseudo: PseudoHeaders<R>,
    /// The fields after the pseudo-header fields.
    pub fields: F,
}

/// The pseudo-header fields of a HEADERS frame, which the frame has by the
/// kind of message it belongs to ([RFC 9114 §4.3]).
///
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PseudoHeaders<R = RequestPseudoHeaders> {
    /// The head of a request ([RFC 9114 §4.3.1]).
    ///
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    Request(R),
    /// The head of a response, an informational one or the final one
    /// ([RFC 9114 §4.3.2]).
    ///
    /// [RFC 9114 §4.3.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.2
    Response(ResponsePseudoHeaders),
    /// Trailers, which have no pseudo-header field ([RFC 9114 §4.1],
    /// [RFC 9114 §4.3]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
    Trailers,
}

/// The HTTP request pseudo-headers with their individual indexing policies.
pub type RequestPseudoHeaders = iku_pseudo_headers::RequestPseudoHeaders;

/// A response carries just the status and its indexing policy.
pub type ResponsePseudoHeaders = WithIndexing<StatusCode>;

pub(crate) fn copy_request(request: &RequestPseudoHeaders) -> RequestPseudoHeaders {
    use iku_pseudo_headers::RequestPseudoHeaders::*;
    match request {
        Standard {
            method,
            scheme,
            authority,
            path,
        } => Standard {
            method: method.clone(),
            scheme: scheme.clone(),
            authority: authority.clone(),
            path: path.clone(),
        },
        Asterisk {
            method_indexing,
            scheme,
            authority,
            path_indexing,
        } => Asterisk {
            method_indexing: *method_indexing,
            scheme: scheme.clone(),
            authority: authority.clone(),
            path_indexing: *path_indexing,
        },
        Connect {
            method_indexing,
            authority,
        } => Connect {
            method_indexing: *method_indexing,
            authority: authority.clone(),
        },
    }
}

impl Clone for PseudoHeaders {
    fn clone(&self) -> Self {
        match self {
            Self::Request(r) => Self::Request(copy_request(r)),
            Self::Response(r) => Self::Response(*r),
            Self::Trailers => Self::Trailers,
        }
    }
}
impl<F: Clone, R> Clone for Headers<F, R>
where
    PseudoHeaders<R>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            pseudo: self.pseudo.clone(),
            fields: self.fields.clone(),
        }
    }
}

/// What a HEADERS frame is the head or the trailers of, by its pseudo-header
/// fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeadersKind {
    /// The head of a request.
    Request,
    /// The head of a response.
    Response,
    /// The trailers of a message.
    Trailers,
}

impl<R> PseudoHeaders<R> {
    /// What the frame these are the pseudo-header fields of is.
    pub const fn kind(&self) -> HeadersKind {
        match self {
            Self::Request(_) => HeadersKind::Request,
            Self::Response(_) => HeadersKind::Response,
            Self::Trailers => HeadersKind::Trailers,
        }
    }

    /// Borrows the request data and copies the response status and indexing policy.
    pub(crate) fn as_ref(&self) -> PseudoHeaders<&R> {
        match self {
            Self::Request(request) => PseudoHeaders::Request(request),
            Self::Response(response) => PseudoHeaders::Response(*response),
            Self::Trailers => PseudoHeaders::Trailers,
        }
    }

    /// Takes the request pseudo-headers.
    ///
    /// # Errors
    ///
    /// Returns [`WrongPseudoHeadersError`] for a response or trailers.
    pub fn into_request(self) -> Result<R, WrongPseudoHeadersError> {
        match self {
            Self::Request(request) => Ok(request),
            other => Err(WrongPseudoHeadersError {
                expected: HeadersKind::Request,
                found: other.kind(),
            }),
        }
    }

    /// Takes the response status and its indexing policy.
    ///
    /// # Errors
    ///
    /// Returns [`WrongPseudoHeadersError`] for a request or trailers.
    pub fn into_response(self) -> Result<ResponsePseudoHeaders, WrongPseudoHeadersError> {
        match self {
            Self::Response(response) => Ok(response),
            other => Err(WrongPseudoHeadersError {
                expected: HeadersKind::Response,
                found: other.kind(),
            }),
        }
    }
}

/// The pseudo-headers have a different kind from the one required.
///
/// The two kinds always differ. Use [`Self::expected()`] and [`Self::found()`]
/// to inspect them.
///
/// ```compile_fail,E0616
/// use hatate_connection::WrongPseudoHeadersError;
/// fn change_expected(mut error: WrongPseudoHeadersError) {
///     error.expected = error.found();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use hatate_connection::WrongPseudoHeadersError;
/// fn change_found(mut error: WrongPseudoHeadersError) {
///     error.found = error.expected();
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the headers are those of {found:?}, not of {expected:?}"))]
pub struct WrongPseudoHeadersError {
    expected: HeadersKind,
    found: HeadersKind,
}

impl WrongPseudoHeadersError {
    /// Returns the mismatch, or `None` if the kinds agree.
    #[must_use]
    pub const fn new(expected: HeadersKind, found: HeadersKind) -> Option<Self> {
        if expected as usize == found as usize {
            None
        } else {
            Some(Self { expected, found })
        }
    }

    /// The kind required by the operation.
    #[must_use]
    pub const fn expected(&self) -> HeadersKind {
        self.expected
    }

    /// The kind of the supplied pseudo-headers.
    #[must_use]
    pub const fn found(&self) -> HeadersKind {
        self.found
    }
}

/// Headers cannot be made into the head of a request.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum RequestHeadFromHeadersError {
    /// The headers are not those of a request.
    #[snafu(transparent)]
    WrongPseudoHeaders {
        /// What they are.
        source: WrongPseudoHeadersError,
    },
    /// The headers have no `:authority`, and the Host field is repeated or is
    /// not an authority ([RFC 9114 §4.3.1], [RFC 9110 §7.2]).
    ///
    /// [RFC 9110 §7.2]: https://www.rfc-editor.org/rfc/rfc9110.html#section-7.2
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    #[snafu(display("the Host field is not valid"))]
    InvalidHost {
        /// What is wrong with it.
        source: HostFieldError,
    },
    /// `:path` is empty, and the scheme is `http` or `https`
    /// ([RFC 9114 §4.3.1]).
    ///
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    #[snafu(display("the request has an empty path, and its scheme needs one"))]
    EmptyPath {
        /// The rule of the target.
        source: EmptyPathError,
    },
    /// `:path` starts with `//`, and the headers have neither `:authority`
    /// nor a Host field with an authority ([RFC 3986 §3.3]).
    ///
    /// [RFC 3986 §3.3]: https://www.rfc-editor.org/rfc/rfc3986.html#section-3.3
    #[snafu(display("the path starts with two slashes, and the request has no authority"))]
    DoubleSlashPath {
        /// The rule of the target.
        source: DoubleSlashPathError,
    },
    /// The scheme requires an authority, and the headers have neither
    /// `:authority` nor a Host field with one ([RFC 9114 §4.3.1]).
    ///
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    #[snafu(display("the request has no authority, and its scheme needs one"))]
    SchemeWithoutAuthority {
        /// The rule of the target.
        source: MissingAuthorityError,
    },
    /// The method, the target and the protocol of the request do not agree
    /// ([RFC 9110 §7.1], [RFC 8441 §4]).
    ///
    /// [RFC 8441 §4]: https://www.rfc-editor.org/rfc/rfc8441.html#section-4
    /// [RFC 9110 §7.1]: https://www.rfc-editor.org/rfc/rfc9110.html#section-7.1
    #[snafu(display("the method, target and protocol of the request do not agree"))]
    InconsistentRequest {
        /// The rule that they break.
        source: RequestControlError,
    },
}

pub(crate) fn authority_of(request: &RequestPseudoHeaders) -> Option<&WithIndexing<Authority>> {
    match request {
        RequestPseudoHeaders::Standard { authority, .. }
        | RequestPseudoHeaders::Asterisk { authority, .. } => authority.as_ref(),
        RequestPseudoHeaders::Connect { authority, .. } => Some(authority),
    }
}

pub(crate) fn fallback<D: nitori_bytes::AsBuf>(
    host: Option<WithIndexing<HostField<D>>>,
) -> Option<WithIndexing<Authority<D>>> {
    match host? {
        WithIndexing {
            value: HostField::Authority(value),
            indexing,
        } => Some(WithIndexing { value, indexing }),
        WithIndexing {
            value: HostField::Empty,
            ..
        } => None,
    }
}

impl TryFrom<Headers> for RequestHead {
    type Error = RequestHeadFromHeadersError;

    /// The head of a request from the headers of one: its pseudo-header
    /// fields become the method, the target and the protocol, and its fields
    /// stay as they are. The rules of §4.2 and §4.3 are not checked again;
    /// what the types of `iku_semantics` check is.
    ///
    /// # Errors
    ///
    /// [`RequestHeadFromHeadersError`].
    fn try_from(headers: Headers) -> Result<Self, Self::Error> {
        let Headers { pseudo, fields } = headers;
        let request = pseudo.into_request()?;
        let host = if authority_of(&request).is_none() {
            fallback(
                HostField::from_indexed_fields(&fields)
                    .map_err(|source| RequestHeadFromHeadersError::InvalidHost { source })?,
            )
        } else {
            None
        };
        let control = request.into_control(host).map_err(|error| match error {
            IntoRequestControlError::EmptyPath { source } => {
                RequestHeadFromHeadersError::EmptyPath { source }
            }
            IntoRequestControlError::DoubleSlashPath { source } => {
                RequestHeadFromHeadersError::DoubleSlashPath { source }
            }
            IntoRequestControlError::MissingAuthority { source } => {
                RequestHeadFromHeadersError::SchemeWithoutAuthority { source }
            }
            IntoRequestControlError::InvalidRequestControl { source } => {
                RequestHeadFromHeadersError::InconsistentRequest { source }
            }
        })?;
        Ok(Self { control, fields })
    }
}

impl TryFrom<Headers> for ResponseHead {
    type Error = WrongPseudoHeadersError;

    /// The head of a response from the headers of one: `:status` and the
    /// fields.
    ///
    /// # Errors
    ///
    /// [`WrongPseudoHeadersError`] for headers that are not those of a
    /// response.
    fn try_from(headers: Headers) -> Result<Self, Self::Error> {
        Ok(Self {
            control: headers.pseudo.into_response()?,
            fields: headers.fields,
        })
    }
}

impl From<&RequestHead> for Headers {
    /// The headers that write the head of a request: the method, the target
    /// and the protocol become its pseudo-header fields, and the fields are
    /// the head's without what HTTP/3 does not carry: the connection-specific
    /// fields, except `TE` when it holds nothing but `trailers`, and the Host
    /// field when the request has an authority, which `:authority` gives, or
    /// when the field is empty ([RFC 9114 §4.2], [RFC 9114 §4.3.1]).
    ///
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    fn from(head: &RequestHead) -> Self {
        let request = RequestPseudoHeaders::from(&head.control);
        let fields = fields_for_http3(&head.fields, true, authority_of(&request).is_some());
        Self {
            pseudo: PseudoHeaders::Request(request),
            fields,
        }
    }
}

impl From<&ResponseHead> for Headers {
    /// The headers that write the head of a response: its status becomes
    /// `:status`, and the fields are the head's without the
    /// connection-specific fields ([RFC 9114 §4.2]).
    ///
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    fn from(head: &ResponseHead) -> Self {
        Self {
            pseudo: PseudoHeaders::Response(head.control),
            fields: fields_for_http3(&head.fields, false, false),
        }
    }
}

/// One output field with its own compression policy.
pub(crate) struct FlattenedField<N = Bytes, V = Bytes> {
    pub(crate) name: N,
    pub(crate) value: V,
    pub(crate) indexing: FieldIndexing,
}

/// Encode each pseudo-header using the same canonical bytes for lookup,
/// insertion and literal output. Ordinary fields keep their relative order.
pub(crate) fn flatten_pseudo(
    pseudo: PseudoHeaders<impl Into<crate::protocol::WireRequest>>,
) -> Vec<FlattenedField> {
    let mut out = Vec::with_capacity(4);
    let mut push = |name: &'static [u8], value: Bytes, indexing| {
        out.push(FlattenedField {
            name: Bytes::from_static(name),
            value,
            indexing,
        });
    };
    match pseudo {
        PseudoHeaders::Request(request) => {
            let (scheme, authority, path) = match request.into() {
                crate::protocol::WireRequest::ExtendedConnect {
                    method_indexing,
                    protocol,
                    scheme,
                    authority,
                    path,
                } => {
                    push(b":method", Bytes::from_static(b"CONNECT"), method_indexing);
                    push(b":protocol", protocol.value.into_bytes(), protocol.indexing);
                    (
                        Some(scheme),
                        authority,
                        Some((path.value.into_bytes(), path.indexing)),
                    )
                }
                crate::protocol::WireRequest::Http(request) => match request {
                    RequestPseudoHeaders::Standard {
                        method,
                        scheme,
                        authority,
                        path,
                    } => {
                        push(
                            b":method",
                            crate::protocol::retain(&method.value),
                            method.indexing,
                        );
                        (
                            Some(scheme),
                            authority,
                            Some((path.value.into_bytes(), path.indexing)),
                        )
                    }
                    RequestPseudoHeaders::Asterisk {
                        method_indexing,
                        scheme,
                        authority,
                        path_indexing,
                    } => {
                        push(b":method", Bytes::from_static(b"OPTIONS"), method_indexing);
                        (
                            Some(scheme),
                            authority,
                            Some((Bytes::from_static(b"*"), path_indexing)),
                        )
                    }
                    RequestPseudoHeaders::Connect {
                        method_indexing,
                        authority,
                    } => {
                        push(b":method", Bytes::from_static(b"CONNECT"), method_indexing);
                        (None, Some(authority), None)
                    }
                },
            };
            if let Some(scheme) = scheme {
                push(b":scheme", scheme.value.to_bytes(), scheme.indexing);
            }
            if let Some(a) = authority {
                push(b":authority", a.value.to_bytes(), a.indexing);
            }
            if let Some((value, indexing)) = path {
                push(b":path", value, indexing);
            }
        }
        PseudoHeaders::Response(status) => push(
            b":status",
            Bytes::copy_from_slice(&status.value.to_ascii_digits()),
            status.indexing,
        ),
        PseudoHeaders::Trailers => {}
    }
    out
}

#[cfg(any(test, feature = "test-util"))]
pub(crate) fn flatten_headers(headers: Headers) -> Vec<FlattenedField> {
    let mut out = flatten_pseudo(headers.pseudo);
    out.extend(headers.fields.into_iter().map(|line| FlattenedField {
        name: line.name.into_bytes(),
        value: line.value.into_bytes(),
        indexing: line.indexing,
    }));
    out
}

/// Writes the headers as the payload of a HEADERS frame: the pseudo-header
/// fields, then the fields as they are.
#[cfg(any(test, feature = "test-util"))]
pub(crate) fn encode_headers(headers: &Headers, output: &mut BytesMut) {
    crate::head::encode_headers(headers, output);
}

#[cfg(test)]
use crate::head::ReceivedRequestHead;

#[cfg(test)]
/// The headers of a request head that was read: the checks of its rules are
/// those that made the head. The authority is the `:authority` the request
/// had: none for a request that had only a Host field ([RFC 9114 §4.3.1]).
///
/// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
pub(crate) fn request_headers(received: ReceivedRequestHead) -> Headers {
    let ReceivedRequestHead {
        head,
        with_authority,
    } = received;
    let mut request = RequestPseudoHeaders::from(&head.control);
    if !with_authority {
        match &mut request {
            RequestPseudoHeaders::Standard { authority, .. }
            | RequestPseudoHeaders::Asterisk { authority, .. } => *authority = None,
            RequestPseudoHeaders::Connect { .. } => {}
        }
    }
    Headers {
        pseudo: PseudoHeaders::Request(request),
        fields: head.fields,
    }
}

/// The headers of a response head that was read.
#[cfg(test)]
pub(crate) fn response_headers(head: ResponseHead) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(head.control),
        fields: head.fields,
    }
}

/// The headers of a trailer section that was read.
#[cfg(test)]
pub(crate) const fn trailer_headers(fields: FieldSection) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Trailers,
        fields,
    }
}

#[cfg(test)]
mod tests;
