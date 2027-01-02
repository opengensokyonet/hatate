//! The rules a writer holds what it writes to: the order of the frames of the
//! message of its end of the stream, and what the headers of a frame may
//! hold ([RFC 9114 §4.1], [RFC 9114 §4.2], [RFC 9114 §4.3]). The rules of a
//! head that a reader of a request stream also holds what it reads to are
//! those of `head`, called here.
//!
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
//! [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
//! [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
use iku_semantics::{
    connection::is_connection_specific,
    field::{Field, FieldLine, FieldName, FieldSection},
    method::Method,
    status::StatusClass,
    te::has_member_other_than_trailers,
};
use nitori_bytes::AsBuf;

use hatate_wire::Role;

use super::{ConnectionSpecificFieldName, WriteRequestStreamError};
use crate::{
    Headers, HeadersKind, RequestPseudoHeaders, ResponsePseudoHeaders, WrongPseudoHeadersError,
    head::{check_content_length, check_request_headers},
    protocol::WireRequest,
    request_record::{
        ContentField, ExtendedConnectFacts, ExtendedConnectMarks, MethodClass, RequestFacts,
        RequestRecord,
    },
};

/// Where the writer is in the frames of the message it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    /// Before the head of the message: the HEADERS frame of a request, or the
    /// informational responses and the final one.
    Head,
    /// After the head: DATA frames, and then the trailers.
    Content,
    /// After a successful response that a server wrote before it knew the
    /// request: that of a tunnel if the request turns out to be a CONNECT
    /// request, and of content otherwise.
    ContentOrTunnel {
        forbid_trailers: bool,
    },
    NoTrailers,
    /// After the head of a CONNECT request, or the successful response to
    /// one: only DATA frames ([RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    Tunnel,
    /// After the trailers: nothing.
    Trailers,
}

/// Whether a DATA frame may be written at `stage`.
pub(super) fn data<W, L, E>(stage: Stage) -> Result<(), WriteRequestStreamError<W, L, E>> {
    match stage {
        Stage::Head => Err(WriteRequestStreamError::DataBeforeHead),
        Stage::Trailers => Err(WriteRequestStreamError::FrameAfterTrailers),
        Stage::Content | Stage::ContentOrTunnel { .. } | Stage::NoTrailers | Stage::Tunnel => {
            Ok(())
        }
    }
}

/// Whether `stage` is that of a tunnel, now that `request` may be known.
pub(super) fn in_tunnel(stage: Stage, request: &RequestRecord) -> bool {
    match stage {
        Stage::Tunnel => true,
        Stage::ContentOrTunnel { .. } => request.method().is_some_and(MethodClass::starts_tunnel),
        Stage::Head | Stage::Content | Stage::NoTrailers | Stage::Trailers => false,
    }
}

/// Whether an endpoint in `role` may write a HEADERS frame of `headers` at
/// `stage`, and the stage after it. Only a response depends on the method of
/// the `request`.
pub(super) fn headers<N: AsBuf, V: AsBuf, W, L, E>(
    stage: Stage,
    headers: &Headers<FieldSection<FieldLine<N, V>>, WireRequest>,
    role: Role,
    request: &RequestRecord,
) -> Result<Stage, WriteRequestStreamError<W, L, E>> {
    match stage {
        Stage::Trailers => Err(WriteRequestStreamError::FrameAfterTrailers),
        Stage::Tunnel => Err(WriteRequestStreamError::HeadersInTunnel),
        Stage::ContentOrTunnel { .. } if in_tunnel(stage, request) => {
            Err(WriteRequestStreamError::HeadersInTunnel)
        }
        Stage::NoTrailers | Stage::Content | Stage::ContentOrTunnel { .. } => {
            if let Some(source) =
                WrongPseudoHeadersError::new(HeadersKind::Trailers, headers.pseudo.kind())
            {
                return Err(WriteRequestStreamError::MisplacedPseudoHeaders { source });
            }
            fields(&headers.fields, false)?;
            Ok(Stage::Trailers)
        }
        Stage::Head => {
            let pseudo = headers.pseudo.as_ref();
            let misplaced = |source| WriteRequestStreamError::MisplacedPseudoHeaders { source };
            match role {
                Role::Client => request_head(pseudo.into_request().map_err(misplaced)?, headers),
                Role::Server => response_head(
                    pseudo.into_response().map_err(misplaced)?,
                    headers,
                    request.method(),
                ),
            }
        }
    }
}

/// The head of a request, which a client writes.
fn request_head<N: AsBuf, V: AsBuf, W, L, E>(
    pseudo: &WireRequest,
    headers: &Headers<FieldSection<FieldLine<N, V>>, WireRequest>,
) -> Result<Stage, WriteRequestStreamError<W, L, E>> {
    fields(&headers.fields, true)?;
    let WireRequest::Http(pseudo) = pseudo else {
        crate::head::check_extended_headers(pseudo, &headers.fields)
            .map_err(|source| WriteRequestStreamError::Malformed { source })?;
        return Ok(Stage::Tunnel);
    };
    let stage = match pseudo {
        RequestPseudoHeaders::Standard { method, .. } if method.value == Method::CONNECT => {
            return Err(WriteRequestStreamError::ConnectInStandardRequest);
        }
        RequestPseudoHeaders::Connect { .. } => Stage::Tunnel,
        RequestPseudoHeaders::Standard { .. } | RequestPseudoHeaders::Asterisk { .. } => {
            Stage::Content
        }
    };
    check_request_headers(pseudo, &headers.fields)
        .map_err(|source| WriteRequestStreamError::Malformed { source })?;
    Ok(stage)
}

/// The head of a response, which a server writes.
fn response_head<N: AsBuf, V: AsBuf, W, L, E>(
    response: ResponsePseudoHeaders,
    headers: &Headers<FieldSection<FieldLine<N, V>>, WireRequest>,
    request: Option<MethodClass>,
) -> Result<Stage, WriteRequestStreamError<W, L, E>> {
    fields(&headers.fields, false)?;
    let status = response.value;
    if status.get() == 101 {
        return Err(WriteRequestStreamError::SwitchingProtocols);
    }
    check_content_length(&headers.fields)
        .map_err(|source| WriteRequestStreamError::Malformed { source })?;
    Ok(match status.class() {
        StatusClass::Informational => Stage::Head,
        StatusClass::Successful => match request {
            Some(method) if method.starts_tunnel() => Stage::Tunnel,
            Some(_) if super::expected_content::forbids_trailers(status) => Stage::NoTrailers,
            Some(_) => Stage::Content,
            None => Stage::ContentOrTunnel {
                forbid_trailers: super::expected_content::forbids_trailers(status),
            },
        },
        _ if super::expected_content::forbids_trailers(status) => Stage::NoTrailers,
        _ => Stage::Content,
    })
}

/// What the request head of the pseudo-header fields `pseudo` and the fields
/// `fields` says that the rest of the request depends on.
pub(super) fn request_facts<L: Field>(
    pseudo: &WireRequest,
    fields: &FieldSection<L>,
) -> RequestFacts {
    let pseudo = match pseudo {
        WireRequest::Http(pseudo) => pseudo,
        WireRequest::ExtendedConnect {
            protocol,
            scheme,
            authority,
            ..
        } => {
            return RequestFacts::ExtendedConnect(ExtendedConnectFacts {
                protocol: protocol.value.clone(),
                marks: ExtendedConnectMarks {
                    https: scheme.value == iku_uri::Scheme::HTTPS,
                    authority: authority.is_some(),
                    content: ContentField::in_section(fields),
                },
            });
        }
    };
    RequestFacts::Plain(match pseudo {
        RequestPseudoHeaders::Standard { method, .. } => MethodClass::of(&method.value),
        RequestPseudoHeaders::Connect { .. } => MethodClass::Connect,
        RequestPseudoHeaders::Asterisk { .. } => MethodClass::Other,
    })
}

/// Whether `fields` hold no field that HTTP/3 does not carry: no
/// connection-specific field, except `te` in a request when it holds nothing
/// but `trailers` ([RFC 9114 §4.2]).
///
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
fn fields<F: Field, W, L, E>(
    fields: &FieldSection<F>,
    request: bool,
) -> Result<(), WriteRequestStreamError<W, L, E>> {
    for line in fields.iter() {
        let name = line.name();
        let allowed = request && *name == FieldName::TE && !has_member_other_than_trailers(fields);
        if is_connection_specific(name) && !allowed {
            // The original FieldName already validates these same bytes.
            let name = FieldName::from_buf(name.as_buf()).expect("a field name is valid");
            return Err(WriteRequestStreamError::ConnectionSpecificField {
                name: ConnectionSpecificFieldName::new(name),
            });
        }
    }
    Ok(())
}

pub(super) fn before_headers<W, L, E>(
    stage: Stage,
    request: &RequestRecord,
) -> Result<(), WriteRequestStreamError<W, L, E>> {
    match stage {
        Stage::ContentOrTunnel { .. } if request.method().is_none() => {
            Err(WriteRequestStreamError::RequestMethodUnknown)
        }
        _ if in_tunnel(stage, request) => Err(WriteRequestStreamError::HeadersInTunnel),
        Stage::NoTrailers
        | Stage::ContentOrTunnel {
            forbid_trailers: true,
        } => Err(WriteRequestStreamError::TrailersForbidden),
        _ => Ok(()),
    }
}
