//! The head of a message as a request stream's wrapper gives and takes it:
//! the pseudo-header fields, typed by where they stand, and the other fields
//! ([RFC 9114 §4.3]).
//!
//! A [`Headers`] is what one HEADERS frame holds: the head of a request, an
//! informational or the final response, or the trailers of a message. What
//! [`RequestStreamReader`](crate::RequestStreamReader) gives has been checked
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
#[cfg(any(test, feature = "test-support"))]
use bytes::BytesMut;
use iku_semantics::{
    field::{FieldIndexing, FieldSection},
    head::{RequestHead, RequestHeadError, ResponseHead},
    host::{HostField, HostFieldError},
    method::Method,
    protocol::Protocol,
    status::StatusCode,
    target::{AsteriskTarget, MissingAuthorityError, RequestTarget, TargetUri},
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use snafu::Snafu;

use crate::{
    head::ReceivedRequestHead,
    message::{remove_host_for_authority, remove_what_http3_does_not_carry},
};

/// The content of one HEADERS frame: its pseudo-header fields, and the fields
/// after them ([RFC 9114 §4.1], [RFC 9114 §4.3]).
///
/// The names of the fields are lowercase ([RFC 9114 §4.2]), and a field that
/// is connection-specific is not among them, except `te` with the only value
/// `trailers` in a request.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Headers {
    /// The pseudo-header fields, by the kind of message the frame is the
    /// head or the trailers of.
    pub pseudo: PseudoHeaders,
    /// The fields after the pseudo-header fields.
    pub fields: FieldSection,
}

/// The pseudo-header fields of a HEADERS frame, which the frame has by the
/// kind of message it belongs to ([RFC 9114 §4.3]).
///
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PseudoHeaders {
    /// The head of a request ([RFC 9114 §4.3.1]).
    ///
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    Request(RequestPseudoHeaders),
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

/// The pseudo-header fields of the head of a request ([RFC 9114 §4.3.1]),
/// by the form of the request.
///
/// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestPseudoHeaders {
    /// A request for a resource: `:method`, `:scheme`, `:authority` and
    /// `:path` ([RFC 9114 §4.3.1]). The method is not CONNECT, and not
    /// OPTIONS with the path `*`.
    ///
    /// Without `:authority` the fields have a Host field, which gives the
    /// authority ([RFC 9114 §4.3.1]).
    ///
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    Standard {
        /// `:method`.
        method: Method,
        /// `:scheme`.
        scheme: Scheme,
        /// `:authority`.
        authority: Option<Authority>,
        /// `:path`, which holds the query.
        path: PathAndQuery,
    },
    /// An OPTIONS request for the server as a whole, whose `:path` is `*`
    /// ([RFC 9114 §4.3.1]); `PathAndQuery` cannot hold `*`, so this form has
    /// no path. `:method` is OPTIONS.
    ///
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    Asterisk {
        /// `:scheme`.
        scheme: Scheme,
        /// `:authority`.
        authority: Option<Authority>,
    },
    /// A CONNECT request, which has only `:method` (CONNECT) and
    /// `:authority`, the host and the port of the tunnel ([RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    Connect {
        /// `:authority`, which has a port.
        authority: Authority,
    },
    /// A CONNECT request with `:protocol`: an extended CONNECT, whose
    /// `:method` is CONNECT ([RFC 9220 §3], [RFC 8441 §4]).
    ///
    /// [RFC 8441 §4]: https://www.rfc-editor.org/rfc/rfc8441.html#section-4
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    ExtendedConnect {
        /// `:protocol`.
        protocol: Protocol,
        /// `:scheme`.
        scheme: Scheme,
        /// `:authority`.
        authority: Option<Authority>,
        /// `:path`, which holds the query.
        path: PathAndQuery,
    },
}

/// The pseudo-header fields of the head of a response ([RFC 9114 §4.3.2]).
///
/// [RFC 9114 §4.3.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.2
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponsePseudoHeaders {
    /// `:status`.
    pub status: StatusCode,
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

impl PseudoHeaders {
    /// What the frame these are the pseudo-header fields of is.
    pub const fn kind(&self) -> HeadersKind {
        match self {
            Self::Request(_) => HeadersKind::Request,
            Self::Response(_) => HeadersKind::Response,
            Self::Trailers => HeadersKind::Trailers,
        }
    }
}

/// Headers of one kind cannot be the head of another: a response head from
/// headers of a request, say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the headers are those of {found:?}, not of {expected:?}"))]
pub struct WrongPseudoHeadersError {
    /// What the conversion makes the head of.
    pub expected: HeadersKind,
    /// What the headers are.
    pub found: HeadersKind,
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
        source: RequestHeadError,
    },
}

/// The authority of a request that has `:authority`, or else the one its Host
/// field gives.
fn authority_of(
    authority: Option<Authority>,
    fields: &FieldSection,
) -> Result<Option<Authority>, RequestHeadFromHeadersError> {
    if authority.is_some() {
        return Ok(authority);
    }
    let host = HostField::from_fields(fields)
        .map_err(|source| RequestHeadFromHeadersError::InvalidHost { source })?;
    Ok(host.and_then(|host| host.authority().cloned()))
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
        let PseudoHeaders::Request(request) = pseudo else {
            return Err(WrongPseudoHeadersError {
                expected: HeadersKind::Request,
                found: pseudo.kind(),
            }
            .into());
        };
        let (method, target, protocol) = match request {
            RequestPseudoHeaders::Standard {
                method,
                scheme,
                authority,
                path,
            } => {
                let authority = authority_of(authority, &fields)?;
                let target = TargetUri::new(scheme, authority, path).map_err(|source| {
                    RequestHeadFromHeadersError::SchemeWithoutAuthority { source }
                })?;
                (method, RequestTarget::Uri(target), None)
            }
            RequestPseudoHeaders::Asterisk { scheme, authority } => {
                let authority = authority_of(authority, &fields)?;
                let target = AsteriskTarget::new(scheme, authority).map_err(|source| {
                    RequestHeadFromHeadersError::SchemeWithoutAuthority { source }
                })?;
                (Method::OPTIONS, RequestTarget::Asterisk(target), None)
            }
            RequestPseudoHeaders::Connect { authority } => {
                (Method::CONNECT, RequestTarget::Authority(authority), None)
            }
            RequestPseudoHeaders::ExtendedConnect {
                protocol,
                scheme,
                authority,
                path,
            } => {
                let authority = authority_of(authority, &fields)?;
                let target = TargetUri::new(scheme, authority, path).map_err(|source| {
                    RequestHeadFromHeadersError::SchemeWithoutAuthority { source }
                })?;
                (Method::CONNECT, RequestTarget::Uri(target), Some(protocol))
            }
        };
        RequestHead::new(method, target, protocol, fields)
            .map_err(|source| RequestHeadFromHeadersError::InconsistentRequest { source })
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
        match headers.pseudo {
            PseudoHeaders::Response(ResponsePseudoHeaders { status }) => {
                Ok(Self::new(status, headers.fields))
            }
            other => Err(WrongPseudoHeadersError {
                expected: HeadersKind::Response,
                found: other.kind(),
            }),
        }
    }
}

impl From<&RequestHead> for Headers {
    /// The headers that write the head of a request: the method, the target
    /// and the protocol become its pseudo-header fields, and the fields are
    /// the head's without what HTTP/3 does not carry: the connection-specific
    /// fields, except `TE` when it holds nothing but `trailers`, and the Host
    /// field when the request has an authority, which `:authority` gives
    /// ([RFC 9114 §4.2], [RFC 9114 §4.3.1]).
    ///
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    fn from(head: &RequestHead) -> Self {
        let mut head = head.clone();
        remove_what_http3_does_not_carry(head.fields_mut(), true);
        remove_host_for_authority(&mut head);
        request_headers(ReceivedRequestHead {
            head,
            with_authority: true,
        })
    }
}

impl From<&ResponseHead> for Headers {
    /// The headers that write the head of a response: its status becomes
    /// `:status`, and the fields are the head's without the
    /// connection-specific fields ([RFC 9114 §4.2]).
    ///
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    fn from(head: &ResponseHead) -> Self {
        let mut head = head.clone();
        remove_what_http3_does_not_carry(head.fields_mut(), false);
        response_headers(head)
    }
}

/// A field entry flattened from [`Headers`]: pseudo-header fields first (with
/// [`FieldIndexing::Allow`]), followed by the regular fields with their
/// configured indexing policy.
pub(crate) struct FlattenedField {
    pub(crate) name: Bytes,
    pub(crate) value: Bytes,
    pub(crate) indexing: FieldIndexing,
}

/// Flattens `headers` into ordered field entries matching the wire order of
/// [`encode_request_headers`](crate::head::encode_request_headers),
/// [`encode_response_headers`](crate::head::encode_response_headers), and
/// [`encode_trailers`](crate::head::encode_trailers): pseudo-headers first (with
/// [`FieldIndexing::Allow`]), then `headers.fields`.
pub(crate) fn flatten_headers(headers: &Headers) -> Vec<FlattenedField> {
    let mut out = Vec::with_capacity(5 + headers.fields.len());
    let mut push_pseudo = |name: &'static [u8], value: Bytes| {
        out.push(FlattenedField {
            name: Bytes::from_static(name),
            value,
            indexing: FieldIndexing::Allow,
        });
    };
    match &headers.pseudo {
        PseudoHeaders::Request(pseudo) => {
            let (method, protocol, scheme, authority, path) = match pseudo {
                RequestPseudoHeaders::Standard {
                    method,
                    scheme,
                    authority,
                    path,
                } => (
                    Bytes::copy_from_slice(method.as_bytes()),
                    None,
                    Some(scheme),
                    authority.as_ref(),
                    Some(Bytes::copy_from_slice(path.as_bytes())),
                ),
                RequestPseudoHeaders::Asterisk { scheme, authority } => (
                    Bytes::from_static(b"OPTIONS"),
                    None,
                    Some(scheme),
                    authority.as_ref(),
                    Some(Bytes::from_static(b"*")),
                ),
                RequestPseudoHeaders::Connect { authority } => (
                    Bytes::from_static(b"CONNECT"),
                    None,
                    None,
                    Some(authority),
                    None,
                ),
                RequestPseudoHeaders::ExtendedConnect {
                    protocol,
                    scheme,
                    authority,
                    path,
                } => (
                    Bytes::from_static(b"CONNECT"),
                    Some(Bytes::copy_from_slice(protocol.as_bytes())),
                    Some(scheme),
                    authority.as_ref(),
                    Some(Bytes::copy_from_slice(path.as_bytes())),
                ),
            };
            push_pseudo(b":method", method);
            if let Some(protocol) = protocol {
                push_pseudo(b":protocol", protocol);
            }
            if let Some(scheme) = scheme {
                push_pseudo(b":scheme", Bytes::copy_from_slice(scheme.as_bytes()));
            }
            if let Some(authority) = authority {
                push_pseudo(b":authority", authority.to_bytes());
            }
            if let Some(path) = path {
                push_pseudo(b":path", path);
            }
        }
        PseudoHeaders::Response(ResponsePseudoHeaders { status }) => {
            push_pseudo(
                b":status",
                Bytes::copy_from_slice(&status.to_ascii_digits()),
            );
        }
        PseudoHeaders::Trailers => {}
    }
    for line in headers.fields.iter() {
        out.push(FlattenedField {
            name: line.name.clone().into_bytes(),
            value: line.value.clone().into_bytes(),
            indexing: line.indexing,
        });
    }
    out
}

/// Writes the headers as the payload of a HEADERS frame: the pseudo-header
/// fields, then the fields as they are.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn encode_headers(headers: &Headers, output: &mut BytesMut) {
    match &headers.pseudo {
        PseudoHeaders::Request(pseudo) => {
            crate::head::encode_request_headers(pseudo, &headers.fields, output);
        }
        PseudoHeaders::Response(ResponsePseudoHeaders { status }) => {
            crate::head::encode_response_headers(*status, &headers.fields, output);
        }
        PseudoHeaders::Trailers => crate::head::encode_trailers(&headers.fields, output),
    }
}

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
    let (method, target, protocol, fields) = head.into_parts();
    let request = match (target, protocol) {
        (RequestTarget::Authority(authority), _) => RequestPseudoHeaders::Connect { authority },
        (RequestTarget::Asterisk(target), _) => {
            let (scheme, authority) = target.into_parts();
            RequestPseudoHeaders::Asterisk {
                scheme,
                authority: authority.filter(|_| with_authority),
            }
        }
        (RequestTarget::Uri(target), Some(protocol)) => {
            let (scheme, authority, path) = target.into_parts();
            RequestPseudoHeaders::ExtendedConnect {
                protocol,
                scheme,
                authority: authority.filter(|_| with_authority),
                path,
            }
        }
        (RequestTarget::Uri(target), None) => {
            let (scheme, authority, path) = target.into_parts();
            RequestPseudoHeaders::Standard {
                method,
                scheme,
                authority: authority.filter(|_| with_authority),
                path,
            }
        }
    };
    Headers {
        pseudo: PseudoHeaders::Request(request),
        fields,
    }
}

/// The headers of a response head that was read.
pub(crate) fn response_headers(head: ResponseHead) -> Headers {
    let (status, fields) = head.into_parts();
    Headers {
        pseudo: PseudoHeaders::Response(ResponsePseudoHeaders { status }),
        fields,
    }
}

/// The headers of a trailer section that was read.
pub(crate) const fn trailer_headers(fields: FieldSection) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Trailers,
        fields,
    }
}

#[cfg(test)]
mod tests;
