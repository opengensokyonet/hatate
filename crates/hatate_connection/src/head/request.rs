//! The head of a request: RFC 9114 §4.3.1, the CONNECT method of §4.4, and
//! the extended CONNECT of RFC 9220 §3 (RFC 8441 §4).

use super::section::{
    Lines, MessageKind, PseudoFields, Section, read_prefix, read_section_after_prefix,
};
use super::{
    AuthorityHostMismatchSnafu, ConnectWithPathSnafu, ConnectWithSchemeSnafu,
    ConnectWithoutAuthoritySnafu, DecodeHeadError, Decoded, EmptyPathSnafu,
    InconsistentRequestSnafu, InvalidAuthoritySnafu, InvalidContentLengthSnafu, InvalidHostSnafu,
    InvalidMethodSnafu, InvalidPathSnafu, InvalidProtocolSnafu, InvalidSchemeSnafu, MalformedError,
    MissingMethodSnafu, MissingPathSnafu, MissingSchemeSnafu, SchemeWithoutAuthoritySnafu,
    TeOtherThanTrailersSnafu,
};
use bytes::{Bytes, BytesMut};
use hatate_qpack::section::{DynamicTable, SectionPrefix};
use iku_semantics::content_length::ContentLength;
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
pub(crate) fn decode_request_head(
    mut payload: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<RequestHead>, DecodeHeadError> {
    let prefix = read_prefix(&mut payload)?;
    decode_request_head_after_prefix(prefix, payload, maximum_size, table)
}

/// As [`decode_request_head`], for a section whose `prefix` was read
/// already: `lines` is what follows it in the payload.
pub(crate) fn decode_request_head_after_prefix(
    prefix: SectionPrefix,
    lines: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<RequestHead>, DecodeHeadError> {
    Ok(
        read_section_after_prefix(prefix, lines, maximum_size, MessageKind::Request, table)?
            .try_map(|Section { pseudo, fields }| request_head(pseudo, fields)),
    )
}

fn request_head(pseudo: PseudoFields, fields: FieldSection) -> Result<RequestHead, MalformedError> {
    if te::has_member_other_than_trailers(&fields) {
        return TeOtherThanTrailersSnafu.fail();
    }
    ContentLength::from_fields(&fields).context(InvalidContentLengthSnafu)?;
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
        let authority = check_host(&fields, authority.as_ref())?.or(authority);
        if path.is_empty() {
            return EmptyPathSnafu.fail();
        }
        if path.as_ref() == b"*" {
            // An OPTIONS request for the server, not for a resource (§4.3.1).
            RequestTarget::Asterisk(
                AsteriskTarget::new(scheme, authority).context(SchemeWithoutAuthoritySnafu)?,
            )
        } else {
            let path = PathAndQuery::new(path).context(InvalidPathSnafu)?;
            RequestTarget::Uri(
                TargetUri::new(scheme, authority, path).context(SchemeWithoutAuthoritySnafu)?,
            )
        }
    };
    RequestHead::new(method, target, protocol, fields).context(InconsistentRequestSnafu)
}

/// Checks the Host field against `:authority` (§4.3.1): if both are there they
/// have the same value. The authority that the Host field gives is returned
/// for a request that has no `:authority`.
fn check_host(
    fields: &FieldSection,
    authority: Option<&Authority>,
) -> Result<Option<Authority>, MalformedError> {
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
    let mut lines = Lines::new();
    lines.pseudo(b":method", head.method().as_bytes());
    if let Some(protocol) = head.protocol() {
        lines.pseudo(b":protocol", protocol.as_bytes());
    }
    if let Some(scheme) = scheme {
        lines.pseudo(b":scheme", scheme.as_bytes());
    }
    if let Some(authority) = &authority {
        lines.pseudo(b":authority", authority);
    }
    if let Some(path) = path {
        lines.pseudo(b":path", path);
    }
    lines.fields(head.fields());
    lines.write(output);
}

#[cfg(test)]
mod tests;
