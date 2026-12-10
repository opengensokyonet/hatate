//! The head of a request: RFC 9114 §4.3.1, the CONNECT method of §4.4, and
//! the extended CONNECT of RFC 9220 §3 (RFC 8441 §4).

#[cfg(any(test, feature = "test-support"))]
use super::section::Lines;
use super::section::{MessageKind, PseudoFields, Section, read_section_after_prefix};
use super::{
    AuthorityHostMismatchSnafu, ConnectWithPathSnafu, ConnectWithSchemeSnafu,
    ConnectWithoutAuthoritySnafu, DecodeHeadError, Decoded, EmptyPathSnafu,
    InconsistentRequestSnafu, InvalidAuthoritySnafu, InvalidHostSnafu, InvalidMethodSnafu,
    InvalidPathSnafu, InvalidProtocolSnafu, InvalidSchemeSnafu, MalformedMessageError,
    MissingMethodSnafu, MissingPathSnafu, MissingSchemeSnafu, SchemeWithoutAuthoritySnafu,
    TeOtherThanTrailersSnafu, check_content_length,
};
use crate::headers::RequestPseudoHeaders;
use bytes::Bytes;
#[cfg(any(test, feature = "test-support"))]
use bytes::BytesMut;
use hatate_qpack::section::{DynamicTable, SectionPrefix};
use iku_semantics::field::FieldSection;
use iku_semantics::head::RequestHead;
use iku_semantics::host::HostField;
use iku_semantics::method::Method;
use iku_semantics::protocol::Protocol;
use iku_semantics::target::{AsteriskTarget, RequestTarget, TargetUri};
use iku_semantics::te;
use iku_uri::{Authority, PathAndQuery, Scheme};
use snafu::{OptionExt, ResultExt};

/// Reads the head of a request from the payload of a HEADERS frame, against
/// the dynamic table `table`.
///
/// `maximum_size` limits the section as RFC 9114 §4.2.2 counts it, and the
/// length of each literal in it.
///
/// A request with `:protocol` is read as an extended CONNECT whether or not
/// this endpoint has sent SETTINGS_ENABLE_CONNECT_PROTOCOL; a server that has
/// not sent it must refuse such a request itself (RFC 8441 §3).
///
/// The Cookie fields stay as the lines that the peer sent, which RFC 9114
/// §4.2.1 allows it to split.
#[cfg(test)]
pub(crate) fn decode_request_head(
    mut payload: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<ReceivedRequestHead>, DecodeHeadError> {
    let prefix = super::section::read_prefix(&mut payload)?;
    decode_request_head_after_prefix(prefix, payload, maximum_size, table)
}

/// As [`decode_request_head`], for a section whose `prefix` was read
/// already: `lines` is what follows it in the payload.
pub(crate) fn decode_request_head_after_prefix(
    prefix: SectionPrefix,
    lines: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<ReceivedRequestHead>, DecodeHeadError> {
    Ok(
        read_section_after_prefix(prefix, lines, maximum_size, MessageKind::Request, table)?
            .try_map(|Section { pseudo, fields }| request_head(pseudo, fields)),
    )
}

/// The head of a request that was read, and whether it had `:authority`.
///
/// The head has the authority of its target, which the Host field gives when
/// there is no `:authority` ([RFC 9114 §4.3.1]); `with_authority` says which
/// of the two it was.
///
/// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReceivedRequestHead {
    /// The head.
    pub(crate) head: RequestHead,
    /// Whether the section had `:authority`.
    pub(crate) with_authority: bool,
}

fn request_head(
    pseudo: PseudoFields,
    fields: FieldSection,
) -> Result<ReceivedRequestHead, MalformedMessageError> {
    if te::has_member_other_than_trailers(&fields) {
        return TeOtherThanTrailersSnafu.fail();
    }
    check_content_length(&fields)?;
    let method = pseudo.method.context(MissingMethodSnafu)?;
    let method = Method::new(method).context(InvalidMethodSnafu)?;
    let protocol = pseudo
        .protocol
        .map(|protocol| Protocol::new(protocol).context(InvalidProtocolSnafu))
        .transpose()?;
    let authority = pseudo
        .authority
        .as_deref()
        .map(|authority| Authority::new(authority).context(InvalidAuthoritySnafu))
        .transpose()?;
    let with_authority = authority.is_some();
    let target = if method == Method::CONNECT && protocol.is_none() {
        // A CONNECT that is not extended has only the host and port of the
        // tunnel (§4.4).
        if pseudo.scheme.is_some() {
            return ConnectWithSchemeSnafu.fail();
        }
        if pseudo.path.is_some() {
            return ConnectWithPathSnafu.fail();
        }
        check_host(&fields, authority.as_ref())?;
        RequestTarget::Authority(authority.context(ConnectWithoutAuthoritySnafu)?)
    } else {
        let scheme = pseudo.scheme.context(MissingSchemeSnafu)?;
        let scheme = Scheme::new(scheme).context(InvalidSchemeSnafu)?;
        let path = pseudo.path.context(MissingPathSnafu)?;
        let authority = effective_authority(&fields, authority)?;
        if path.is_empty() {
            return EmptyPathSnafu.fail();
        }
        if path.as_ref() == b"*" {
            // An OPTIONS request for the server, not for a resource (§4.3.1).
            RequestTarget::Asterisk(asterisk_target(scheme, authority)?)
        } else {
            let path = PathAndQuery::new(path).context(InvalidPathSnafu)?;
            RequestTarget::Uri(uri_target(scheme, authority, path)?)
        }
    };
    let head = request_head_of(method, target, protocol, fields)?;
    Ok(ReceivedRequestHead {
        head,
        with_authority,
    })
}

/// The authority of a request that has `authority` as `:authority`, if it has
/// one, or else the one the Host field gives (§4.3.1), after checking the
/// Host field against `:authority` with [`check_host`].
fn effective_authority(
    fields: &FieldSection,
    authority: Option<Authority>,
) -> Result<Option<Authority>, MalformedMessageError> {
    Ok(check_host(fields, authority.as_ref())?.or(authority))
}

/// The target of a request of the URI form: `http` and `https` have an
/// authority, from `:authority` or the Host field (§4.3.1).
fn uri_target(
    scheme: Scheme,
    authority: Option<Authority>,
    path: PathAndQuery,
) -> Result<TargetUri, MalformedMessageError> {
    TargetUri::new(scheme, authority, path).context(SchemeWithoutAuthoritySnafu)
}

/// The target of an `OPTIONS *` request, with the rule of [`uri_target`].
fn asterisk_target(
    scheme: Scheme,
    authority: Option<Authority>,
) -> Result<AsteriskTarget, MalformedMessageError> {
    AsteriskTarget::new(scheme, authority).context(SchemeWithoutAuthoritySnafu)
}

/// The head that the method, the target, the protocol and the fields make:
/// the method, the target and the protocol agree, and the authority of a
/// CONNECT has a port (§4.4, RFC 9110 §7.1, §9.3.6).
fn request_head_of(
    method: Method,
    target: RequestTarget,
    protocol: Option<Protocol>,
    fields: FieldSection,
) -> Result<RequestHead, MalformedMessageError> {
    RequestHead::new(method, target, protocol, fields).context(InconsistentRequestSnafu)
}

/// Checks the pseudo-header fields and the fields of a request that is
/// written against the rules that the reader of a request applies to what
/// it reads: the Content-Length fields have a valid length, the Host field
/// is valid and has the value of `:authority` if there is one, an `http` or
/// `https` request has an authority, and the authority of a CONNECT has a
/// port.
///
/// The functions that the reader calls for each rule are those called here;
/// the rest of what the reader checks (the syntax of the pseudo-header fields,
/// their order, the connection-specific fields) the types of `pseudo` or the
/// checks of the writer already hold.
pub(crate) fn check_request_headers(
    pseudo: &RequestPseudoHeaders,
    fields: &FieldSection,
) -> Result<(), MalformedMessageError> {
    check_content_length(fields)?;
    let (method, target, protocol) = match pseudo {
        RequestPseudoHeaders::Standard {
            method,
            scheme,
            authority,
            path,
        } => {
            let authority = effective_authority(fields, authority.clone())?;
            let target = uri_target(scheme.clone(), authority, path.clone())?;
            (method.clone(), RequestTarget::Uri(target), None)
        }
        RequestPseudoHeaders::Asterisk { scheme, authority } => {
            let authority = effective_authority(fields, authority.clone())?;
            let target = asterisk_target(scheme.clone(), authority)?;
            (Method::OPTIONS, RequestTarget::Asterisk(target), None)
        }
        RequestPseudoHeaders::Connect { authority } => {
            check_host(fields, Some(authority))?;
            (
                Method::CONNECT,
                RequestTarget::Authority(authority.clone()),
                None,
            )
        }
        RequestPseudoHeaders::ExtendedConnect {
            protocol,
            scheme,
            authority,
            path,
        } => {
            let authority = effective_authority(fields, authority.clone())?;
            let target = uri_target(scheme.clone(), authority, path.clone())?;
            (
                Method::CONNECT,
                RequestTarget::Uri(target),
                Some(protocol.clone()),
            )
        }
    };
    // The fields are not part of the rules of the head.
    request_head_of(method, target, protocol, FieldSection::new())?;
    Ok(())
}

/// Checks the Host field against `:authority` (§4.3.1): if both are there they
/// have the same value. The authority that the Host field gives is returned
/// for a request that has no `:authority`.
fn check_host(
    fields: &FieldSection,
    authority: Option<&Authority>,
) -> Result<Option<Authority>, MalformedMessageError> {
    let host = HostField::from_fields(fields).context(InvalidHostSnafu)?;
    match (host, authority) {
        (None, _) => Ok(None),
        (Some(host), None) => Ok(host.authority().cloned()),
        (Some(host), Some(authority)) => {
            if host.authority() == Some(authority) {
                Ok(None)
            } else {
                AuthorityHostMismatchSnafu.fail()
            }
        }
    }
}

/// Writes the head of a request as the payload of a HEADERS frame.
///
/// The pseudo-header fields come first: `:method`, then `:protocol` for an
/// extended CONNECT, then `:scheme`, `:authority` and `:path`, or only
/// `:authority` for the other CONNECT requests (§4.4). The other fields are
/// written as they are, which are the fields that the head has: it is the
/// task of the sender to remove the connection-specific fields first
/// (§4.2, `iku_semantics::connection::remove_connection_specific`).
#[cfg(test)]
pub(crate) fn encode_request_head(head: &RequestHead, output: &mut BytesMut) {
    let (scheme, authority, path) = match head.target() {
        RequestTarget::Authority(authority) => (None, Some(authority), None),
        RequestTarget::Uri(uri) => (
            Some(uri.scheme()),
            uri.authority(),
            Some(uri.path_and_query().as_bytes()),
        ),
        RequestTarget::Asterisk(asterisk) => (
            Some(asterisk.scheme()),
            asterisk.authority(),
            Some(&b"*"[..]),
        ),
    };
    let authority = authority.map(Authority::to_bytes);
    write_request(
        &RequestLines {
            method: head.method().as_bytes(),
            protocol: head.protocol().map(Protocol::as_bytes),
            scheme: scheme.map(Scheme::as_bytes),
            authority: authority.as_deref(),
            path,
        },
        head.fields(),
        output,
    );
}

/// Writes the head a request's pseudo-header fields and fields make as the
/// payload of a HEADERS frame, in the order of [`encode_request_head`].
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn encode_request_headers(
    pseudo: &RequestPseudoHeaders,
    fields: &FieldSection,
    output: &mut BytesMut,
) {
    let (method, protocol, scheme, authority, path) = match pseudo {
        RequestPseudoHeaders::Standard {
            method,
            scheme,
            authority,
            path,
        } => (
            method.as_bytes(),
            None,
            Some(scheme),
            authority.as_ref(),
            Some(path.as_bytes()),
        ),
        RequestPseudoHeaders::Asterisk { scheme, authority } => (
            &b"OPTIONS"[..],
            None,
            Some(scheme),
            authority.as_ref(),
            Some(&b"*"[..]),
        ),
        RequestPseudoHeaders::Connect { authority } => {
            (&b"CONNECT"[..], None, None, Some(authority), None)
        }
        RequestPseudoHeaders::ExtendedConnect {
            protocol,
            scheme,
            authority,
            path,
        } => (
            &b"CONNECT"[..],
            Some(protocol.as_bytes()),
            Some(scheme),
            authority.as_ref(),
            Some(path.as_bytes()),
        ),
    };
    let authority = authority.map(Authority::to_bytes);
    write_request(
        &RequestLines {
            method,
            protocol,
            scheme: scheme.map(Scheme::as_bytes),
            authority: authority.as_deref(),
            path,
        },
        fields,
        output,
    );
}

/// The pseudo-header fields of a request head that is written.
#[cfg(any(test, feature = "test-support"))]
struct RequestLines<'a> {
    method: &'a [u8],
    protocol: Option<&'a [u8]>,
    scheme: Option<&'a [u8]>,
    authority: Option<&'a [u8]>,
    path: Option<&'a [u8]>,
}

#[cfg(any(test, feature = "test-support"))]
fn write_request(pseudo: &RequestLines<'_>, fields: &FieldSection, output: &mut BytesMut) {
    let mut lines = Lines::new();
    lines.pseudo(b":method", pseudo.method);
    if let Some(protocol) = pseudo.protocol {
        lines.pseudo(b":protocol", protocol);
    }
    if let Some(scheme) = pseudo.scheme {
        lines.pseudo(b":scheme", scheme);
    }
    if let Some(authority) = pseudo.authority {
        lines.pseudo(b":authority", authority);
    }
    if let Some(path) = pseudo.path {
        lines.pseudo(b":path", path);
    }
    lines.fields(fields);
    lines.write(output);
}

#[cfg(test)]
mod tests;
