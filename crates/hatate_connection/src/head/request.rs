//! Request pseudo-headers and the authority supplied by the Host field.
use super::{InvalidHostSnafu, MalformedMessageError, check_content_length};
use crate::{
    RequestPseudoHeaders,
    headers::{authority_of, copy_request, fallback},
};
use iku_pseudo_headers::{IntoRequestControlError, RequestPseudoHeadersError};
use iku_semantics::{
    field::{FieldSection, WithIndexing},
    host::HostField,
    method::Method,
    target::MissingAuthorityError,
};
use iku_uri::Authority;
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

/// Compare both sources when present. Only a missing pseudo-header can
/// inherit a Host line's value and policy. Without an authority in either,
/// the scheme must not need one, and there must be no Host line at all
/// (RFC 9114 §4.3.1).
pub(super) fn check_host<D: nitori_bytes::AsBuf>(
    explicit: Option<&Authority<D>>,
    host: Option<WithIndexing<HostField<D>>>,
    needs_authority: bool,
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
    match fallback(host) {
        Some(authority) => Ok(Some(authority)),
        None if needs_authority => Err(MalformedMessageError::SchemeWithoutAuthority {
            source: MissingAuthorityError,
        }),
        None if has_host => Err(MalformedMessageError::EmptyHost),
        None => Ok(None),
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
    if is_options_without_path(pseudo) {
        return Err(MalformedMessageError::EmptyPath);
    }
    let host = HostField::from_indexed_fields(fields).context(InvalidHostSnafu)?;
    let needs_authority = match pseudo {
        RequestPseudoHeaders::Standard { scheme, .. }
        | RequestPseudoHeaders::Asterisk { scheme, .. } => scheme.value.is_http_or_https(),
        RequestPseudoHeaders::Connect { .. } => true,
    };
    let fallback = check_host(
        authority_of(pseudo).map(|a| &a.value),
        host,
        needs_authority,
    )?;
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
        scheme.value.is_http_or_https(),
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
