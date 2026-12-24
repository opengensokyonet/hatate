//! Convert between HTTP/3 headers and semantic heads with extended CONNECT.

use crate::Part;
use hatate_connection::{
    HeadersKind, PseudoHeaders, RequestHeadFromHeadersError,
    RequestPseudoHeaders as HttpRequestPseudoHeaders, WrongPseudoHeadersError,
    protocol::fields_for_http3,
};
use iku_pseudo_headers_extended_connect::ExtendedConnect as ExtendedConnectPseudoHeaders;
use iku_semantics::{
    field::{FieldLine, FieldLineWithoutIndexing, FieldSection, WithIndexing},
    head::{
        Asterisk, Connect, HeadTypes, IndexedAsterisk, IndexedConnect, IndexedHeadTypes,
        IndexedStandard, RequestControl, Standard,
    },
    host::HostField,
    status::StatusCode,
    target::TargetUriError,
};
use iku_semantics_extended_connect::{ExtendedConnect, IndexedExtendedConnect};
use nitori_driver::nitori_hetero::sum::{Sum, Sum2, Sum3, Sum4};

/// Request pseudo-headers for HTTP and extended CONNECT.
pub type RequestPseudoHeaders<S = iku_pseudo_headers::Uniform<bytes::Bytes>> = Sum![
    iku_pseudo_headers::RequestPseudoHeaders<S>,
    ExtendedConnectPseudoHeaders<S>
];

/// The pseudo-headers and ordinary fields of a HEADERS frame.
pub type Headers = hatate_connection::Headers<FieldSection, RequestPseudoHeaders>;

/// The HEADERS and DATA frames of a request stream with extended CONNECT.
pub type RequestStreamFrame<P> = hatate_connection::RequestStreamFrame<P, RequestPseudoHeaders>;

/// The semantic request head, including indexing policies.
pub type RequestHead = iku_semantics::head::RequestHead<Part>;

/// The semantic response head, including indexing policies.
pub type ResponseHead = iku_semantics::head::ResponseHead<Part>;

/// The same HTTP request forms and response status without indexing policies.
pub struct PlainHttp;

impl HeadTypes for Part {
    type RequestControl = Sum![
        IndexedStandard,
        IndexedConnect,
        IndexedAsterisk,
        IndexedExtendedConnect
    ];
    type ResponseControl = WithIndexing<StatusCode>;
    type FieldLine = FieldLine;
}

impl HeadTypes for PlainHttp {
    type RequestControl = Sum![Standard, Connect, Asterisk, ExtendedConnect];
    type ResponseControl = StatusCode;
    type FieldLine = FieldLineWithoutIndexing;
}

impl IndexedHeadTypes for Part {
    type Plain = PlainHttp;
}

/// Converts received headers into a semantic request head.
///
/// The ordinary fields stay in their original order. When the request has
/// no `:authority`, its target can take the authority and indexing policy
/// from `Host`.
///
/// # Errors
///
/// Returns [`RequestHeadFromHeadersError`] if the headers are of another
/// kind, the fallback `Host` is invalid, or the request control data is
/// inconsistent.
pub fn into_request(headers: Headers) -> Result<RequestHead, RequestHeadFromHeadersError> {
    let Headers { pseudo, fields } = headers;
    let PseudoHeaders::Request(request) = pseudo else {
        return Err(WrongPseudoHeadersError {
            expected: HeadersKind::Request,
            found: pseudo.kind(),
        }
        .into());
    };
    match request {
        Sum2::V0(request) => {
            let head = hatate_connection::RequestHead::try_from(hatate_connection::Headers {
                pseudo: PseudoHeaders::Request(request),
                fields,
            })?;
            let control = match head.control {
                Sum3::V0(standard) => Sum4::V0(standard),
                Sum3::V1(connect) => Sum4::V1(connect),
                Sum3::V2(asterisk) => Sum4::V2(asterisk),
                Sum3::Next(rest) => match rest {},
            };
            Ok(RequestHead {
                control,
                fields: head.fields,
            })
        }
        Sum2::V1(request) => {
            let host = if request.authority.is_none() {
                let host = HostField::from_indexed_fields(&fields)
                    .map_err(|source| RequestHeadFromHeadersError::InvalidHost { source })?;
                match host {
                    Some(WithIndexing {
                        value: HostField::Authority(value),
                        indexing,
                    }) => Some(WithIndexing { value, indexing }),
                    _ => None,
                }
            } else {
                None
            };
            let control = request.into_control(host).map_err(|error| match error {
                TargetUriError::MissingAuthority { source } => {
                    RequestHeadFromHeadersError::SchemeWithoutAuthority { source }
                }
                TargetUriError::EmptyPath { source } => {
                    RequestHeadFromHeadersError::EmptyPath { source }
                }
                TargetUriError::DoubleSlashPath { source } => {
                    RequestHeadFromHeadersError::DoubleSlashPath { source }
                }
            })?;
            Ok(RequestHead {
                control: Sum4::V3(control),
                fields,
            })
        }
        Sum2::Next(rest) => match rest {},
    }
}

/// Generates HTTP/3 headers from a semantic request head.
///
/// Uses the target's authority and its indexing policy. If the target has
/// an authority, or if the `Host` line is empty, that line is omitted from
/// the generated fields. Connection-specific fields are filtered for HTTP/3.
pub fn headers_from_request(head: &RequestHead) -> Headers {
    let (request, has_authority): (RequestPseudoHeaders, bool) = match &head.control {
        Sum4::V0(standard) => (
            Sum2::V0(HttpRequestPseudoHeaders::from(standard)),
            standard.target().authority.is_some(),
        ),
        Sum4::V1(connect) => (Sum2::V0(HttpRequestPseudoHeaders::from(connect)), true),
        Sum4::V2(asterisk) => (
            Sum2::V0(HttpRequestPseudoHeaders::from(asterisk)),
            asterisk.target().authority.is_some(),
        ),
        Sum4::V3(extended) => (
            Sum2::V1(ExtendedConnectPseudoHeaders::from(extended)),
            extended.target().authority.is_some(),
        ),
        Sum4::Next(rest) => match *rest {},
    };
    Headers {
        pseudo: PseudoHeaders::Request(request),
        fields: fields_for_http3(&head.fields, true, has_authority),
    }
}

/// Converts received headers into a semantic response head.
///
/// # Errors
///
/// Returns [`WrongPseudoHeadersError`] if the headers are of another kind.
pub fn into_response(headers: Headers) -> Result<ResponseHead, WrongPseudoHeadersError> {
    let Headers { pseudo, fields } = headers;
    match pseudo {
        PseudoHeaders::Response(control) => Ok(ResponseHead { control, fields }),
        other => Err(WrongPseudoHeadersError {
            expected: HeadersKind::Response,
            found: other.kind(),
        }),
    }
}

/// Generates HTTP/3 headers from a semantic response head.
///
/// Retains the status's indexing policy and filters connection-specific
/// fields for HTTP/3.
pub fn headers_from_response(head: &ResponseHead) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(head.control),
        fields: fields_for_http3(&head.fields, false, false),
    }
}
