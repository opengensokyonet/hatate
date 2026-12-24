//! Request pseudo-headers and the authority supplied by the Host field.
use super::{InvalidHostSnafu, MalformedMessageError, check_content_length};
use crate::{
    RequestPseudoHeaders,
    headers::{authority_of, copy_request, fallback},
};
use bytes::Buf as _;
use iku_pseudo_headers::{IntoRequestControlError, RequestPseudoHeadersError};
use iku_semantics::{
    field::{FieldSection, WithIndexing},
    host::HostField,
    method::Method,
    target::{DoubleSlashPathError, MissingAuthorityError},
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_bytes::AsBuf;
use snafu::ResultExt;

impl From<RequestPseudoHeadersError> for MalformedMessageError {
    fn from(error: RequestPseudoHeadersError) -> Self {
        use RequestPseudoHeadersError as E;
        match error {
            E::MissingMethod => Self::MissingMethod,
            E::MissingScheme => Self::MissingScheme,
            E::MissingPath => Self::MissingPath,
            E::EmptyPath { .. } => Self::EmptyPath,
            E::ConnectWithPath => Self::ConnectWithPath,
            E::ConnectWithScheme => Self::ConnectWithScheme,
            E::ConnectWithoutAuthority => Self::ConnectWithoutAuthority,
            E::InconsistentRequest { source } => Self::InconsistentRequest { source },
        }
    }
}
impl From<IntoRequestControlError> for MalformedMessageError {
    fn from(error: IntoRequestControlError) -> Self {
        match error {
            IntoRequestControlError::EmptyPath { .. } => Self::EmptyPath,
            IntoRequestControlError::DoubleSlashPath { source } => Self::DoubleSlashPath { source },
            IntoRequestControlError::MissingAuthority { source } => {
                Self::SchemeWithoutAuthority { source }
            }
            IntoRequestControlError::InvalidRequestControl { source } => {
                Self::InconsistentRequest { source }
            }
        }
    }
}

/// What in a request needs an authority, from `:authority` or a Host field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthorityNeed {
    /// Nothing does, or the form of the request already has one.
    None,
    /// `http` and `https` have a mandatory authority (RFC 9114 §4.3.1).
    Scheme,
    /// The path starts with `//`, which would be taken for the start of an
    /// authority (RFC 3986 §3.3).
    Path,
}

impl AuthorityNeed {
    pub(crate) fn of_scheme(scheme: &Scheme<impl AsBuf>) -> Self {
        if scheme.is_http_or_https() {
            Self::Scheme
        } else {
            Self::None
        }
    }

    pub(crate) fn of_target(scheme: &Scheme<impl AsBuf>, path: &PathAndQuery<impl AsBuf>) -> Self {
        match Self::of_scheme(scheme) {
            Self::None if starts_with_two_slashes(path) => Self::Path,
            need => need,
        }
    }
}

fn starts_with_two_slashes(path: &PathAndQuery<impl AsBuf>) -> bool {
    let mut bytes = path.as_buf();
    bytes.remaining() >= 2 && bytes.get_u8() == b'/' && bytes.get_u8() == b'/'
}

/// Compare both sources when present. Only a missing pseudo-header can
/// inherit a Host line's value and policy. Without an authority in either,
/// neither the scheme nor the path may need one, and there must be no Host
/// line at all (RFC 9114 §4.3.1, RFC 3986 §3.3).
pub(super) fn check_host<D: AsBuf>(
    explicit: Option<&Authority<D>>,
    host: Option<WithIndexing<HostField<D>>>,
    need: AuthorityNeed,
) -> Result<Option<WithIndexing<Authority<D>>>, MalformedMessageError> {
    if let Some(a) = explicit {
        if let Some(h) = host
            && h.value.authority() != Some(a)
        {
            return Err(MalformedMessageError::AuthorityHostMismatch);
        }
        return Ok(None);
    }
    let has_host = host.is_some();
    if let Some(authority) = fallback(host) {
        return Ok(Some(authority));
    }
    match need {
        AuthorityNeed::Scheme => Err(MalformedMessageError::SchemeWithoutAuthority {
            source: MissingAuthorityError,
        }),
        AuthorityNeed::Path => Err(MalformedMessageError::DoubleSlashPath {
            source: DoubleSlashPathError,
        }),
        AuthorityNeed::None if has_host => Err(MalformedMessageError::EmptyHost),
        AuthorityNeed::None => Ok(None),
    }
}

/// Whether this is an OPTIONS request with an empty `:path`. HTTP/3 asks for
/// `*` instead, whatever the scheme (RFC 9114 §4.3.1).
pub(crate) fn is_options_without_path<S>(
    request: &iku_pseudo_headers::RequestPseudoHeaders<S>,
) -> bool
where
    S: iku_pseudo_headers::StorageFor<iku_pseudo_headers::MethodField>
        + iku_pseudo_headers::StorageFor<iku_pseudo_headers::SchemeField>
        + iku_pseudo_headers::StorageFor<iku_pseudo_headers::AuthorityField>
        + iku_pseudo_headers::StorageFor<iku_pseudo_headers::PathField>,
{
    matches!(
        request,
        iku_pseudo_headers::RequestPseudoHeaders::Standard { method, path, .. }
            if method.value == Method::OPTIONS && path.value.is_empty()
    )
}

/// Validate hand-built HTTP/3 headers before the encoder can change its table.
pub(crate) fn check_request_headers(
    pseudo: &RequestPseudoHeaders,
    fields: &FieldSection<impl iku_semantics::field::IndexedFieldLine>,
) -> Result<(), MalformedMessageError> {
    check_content_length(fields)?;
    // As the reader does, before it asks for an authority.
    let needs_path = matches!(
        pseudo,
        RequestPseudoHeaders::Standard { scheme, path, .. }
            if scheme.value.is_http_or_https() && path.value.is_empty()
    );
    if needs_path || is_options_without_path(pseudo) {
        return Err(MalformedMessageError::EmptyPath);
    }
    let host = HostField::from_indexed_fields(fields).context(InvalidHostSnafu)?;
    let need = match pseudo {
        RequestPseudoHeaders::Standard { scheme, path, .. } => {
            AuthorityNeed::of_target(&scheme.value, &path.value)
        }
        RequestPseudoHeaders::Asterisk { scheme, .. } => AuthorityNeed::of_scheme(&scheme.value),
        RequestPseudoHeaders::Connect { .. } => AuthorityNeed::None,
    };
    let fallback = check_host(authority_of(pseudo).map(|a| &a.value), host, need)?;
    copy_request(pseudo).into_control(fallback)?;
    Ok(())
}

pub(crate) fn check_extended_headers(
    pseudo: &crate::protocol::WireRequest,
    fields: &FieldSection<impl iku_semantics::field::IndexedFieldLine>,
) -> Result<(), MalformedMessageError> {
    let crate::protocol::WireRequest::ExtendedConnect {
        scheme,
        authority,
        path,
        ..
    } = pseudo
    else {
        unreachable!("called only for extended requests")
    };
    check_content_length(fields)?;
    if scheme.value.is_http_or_https() && path.value.is_empty() {
        return Err(MalformedMessageError::EmptyPath);
    }
    let host = HostField::from_indexed_fields(fields).context(InvalidHostSnafu)?;
    check_host(
        authority.as_ref().map(|a| &a.value),
        host,
        AuthorityNeed::of_target(&scheme.value, &path.value),
    )?;
    Ok(())
}
#[cfg(test)]
use crate::{Headers, RequestHead};
#[cfg(test)]
use bytes::{Bytes, BytesMut};

/// The request read by the static test helpers, before forwarding.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReceivedRequestHead {
    pub(crate) head: RequestHead,
    pub(crate) with_authority: bool,
}

#[cfg(test)]
pub(crate) fn decode_request_head(
    mut payload: Bytes,
    maximum_size: usize,
    table: &impl hatate_qpack::section::DynamicTable<Bytes = Bytes>,
) -> Result<super::Decoded<ReceivedRequestHead>, super::DecodeHeadError> {
    let prefix = super::section::read_prefix(&mut payload)?;
    Ok(super::read_section_after_prefix::<Headers, crate::Http>(
        prefix,
        payload,
        maximum_size,
        crate::HeadersKind::Request,
        false,
        table,
    )?
    .try_map(|received| {
        let Ok(headers) = received.result;
        let crate::PseudoHeaders::Request(request) = headers.pseudo else {
            unreachable!("the section was read as a request")
        };
        let with_authority = authority_of(&request).is_some();
        let host = HostField::from_indexed_fields(&headers.fields).context(InvalidHostSnafu)?;
        let control = request.into_control(fallback(host))?;
        Ok(ReceivedRequestHead {
            head: RequestHead {
                control,
                fields: headers.fields,
            },
            with_authority,
        })
    }))
}

#[cfg(test)]
pub(crate) fn encode_request_head(head: &RequestHead, output: &mut BytesMut) {
    let headers = crate::headers::request_headers(ReceivedRequestHead {
        head: head.clone(),
        with_authority: true,
    });
    crate::headers::encode_headers(&headers, output);
}

#[cfg(test)]
mod tests;
