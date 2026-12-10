//! The rules a writer holds what it writes to: the order of the frames of the
//! message of its end of the stream, and what the headers of a frame may
//! hold ([RFC 9114 §4.1], [RFC 9114 §4.2], [RFC 9114 §4.3]). The rules of a
//! head that a reader of a request stream also holds what it reads to are
//! those of `head`, called here.
//!
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
//! [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
//! [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
use hatate_wire::Role;
use iku_semantics::{
    connection::is_connection_specific,
    field::{FieldName, FieldSection},
    method::Method,
    status::StatusClass,
    te::has_member_other_than_trailers,
};

use super::error::{ConnectionSpecificFieldName, WriteRequestStreamError};
use crate::{
    Headers, HeadersKind, PseudoHeaders, RequestPseudoHeaders, ResponsePseudoHeaders,
    WrongPseudoHeadersError,
    head::{check_content_length, check_request_headers},
    method_slot::MethodClass,
};

/// Where the writer is in the frames of the message it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    /// Before the head of the message: the HEADERS frame of a request, or the
    /// informational responses and the final one.
    Head,
    /// After the head: DATA frames, and then the trailers.
    Content,
    /// After the head of a CONNECT request, or the successful response to
    /// one: only DATA frames ([RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    Tunnel,
    /// After the trailers: nothing.
    Trailers,
}

/// What a writer holds what it writes to.
#[derive(Clone, Copy, Debug)]
pub(super) struct Checks {
    role: Role,
    /// Whether the peer enabled the extended CONNECT with
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL, so that a request may have
    /// `:protocol`.
    extended_connect: bool,
}

impl Checks {
    pub(super) const fn new(role: Role) -> Self {
        Self {
            role,
            extended_connect: false,
        }
    }

    #[cfg(test)]
    pub(super) const fn enable_extended_connect(&mut self) {
        self.extended_connect = true;
    }

    /// Whether a DATA frame may be written at `stage`.
    pub(super) fn data<W, L, E>(
        self,
        stage: Stage,
    ) -> Result<(), WriteRequestStreamError<W, L, E>> {
        match stage {
            Stage::Head => Err(WriteRequestStreamError::DataBeforeHead),
            Stage::Trailers => Err(WriteRequestStreamError::FrameAfterTrailers),
            Stage::Content | Stage::Tunnel => Ok(()),
        }
    }

    /// Whether a HEADERS frame of `headers` may be written at `stage`, and
    /// the stage after it. `request` is the class of the method of the
    /// request a server answers, if it is known.
    pub(super) fn headers<W, L, E>(
        self,
        stage: Stage,
        headers: &Headers,
        request: Option<MethodClass>,
    ) -> Result<Stage, WriteRequestStreamError<W, L, E>> {
        match stage {
            Stage::Trailers => Err(WriteRequestStreamError::FrameAfterTrailers),
            Stage::Tunnel => Err(WriteRequestStreamError::HeadersInTunnel),
            Stage::Content => {
                expect_kind(headers, HeadersKind::Trailers)?;
                fields(&headers.fields, false)?;
                Ok(Stage::Trailers)
            }
            Stage::Head => match (self.role, &headers.pseudo) {
                (Role::Client, PseudoHeaders::Request(pseudo)) => self.request(pseudo, headers),
                (Role::Server, PseudoHeaders::Response(response)) => {
                    Self::response(*response, headers, request)
                }
                (Role::Client, _) => Err(misplaced(headers, HeadersKind::Request)),
                (Role::Server, _) => Err(misplaced(headers, HeadersKind::Response)),
            },
        }
    }

    /// The head of a request, which a client writes.
    fn request<W, L, E>(
        self,
        pseudo: &RequestPseudoHeaders,
        headers: &Headers,
    ) -> Result<Stage, WriteRequestStreamError<W, L, E>> {
        fields(&headers.fields, true)?;
        let stage = match pseudo {
            RequestPseudoHeaders::Standard { method, .. } if *method == Method::CONNECT => {
                return Err(WriteRequestStreamError::ConnectInStandardRequest);
            }
            RequestPseudoHeaders::ExtendedConnect { .. } if !self.extended_connect => {
                return Err(WriteRequestStreamError::ExtendedConnectNotEnabled);
            }
            RequestPseudoHeaders::Connect { .. } | RequestPseudoHeaders::ExtendedConnect { .. } => {
                Stage::Tunnel
            }
            RequestPseudoHeaders::Standard { .. } | RequestPseudoHeaders::Asterisk { .. } => {
                Stage::Content
            }
        };
        check_request_headers(pseudo, &headers.fields)
            .map_err(|source| WriteRequestStreamError::Malformed { source })?;
        Ok(stage)
    }

    /// The head of a response, which a server writes.
    fn response<W, L, E>(
        response: ResponsePseudoHeaders,
        headers: &Headers,
        request: Option<MethodClass>,
    ) -> Result<Stage, WriteRequestStreamError<W, L, E>> {
        fields(&headers.fields, false)?;
        let status = response.status;
        if status.get() == 101 {
            return Err(WriteRequestStreamError::SwitchingProtocols);
        }
        check_content_length(&headers.fields)
            .map_err(|source| WriteRequestStreamError::Malformed { source })?;
        Ok(match status.class() {
            StatusClass::Informational => Stage::Head,
            StatusClass::Successful if request == Some(MethodClass::Connect) => Stage::Tunnel,
            _ => Stage::Content,
        })
    }
}

/// The class of the method of the request that `pseudo` are the pseudo-header
/// fields of.
pub(super) fn method_class(pseudo: &RequestPseudoHeaders) -> MethodClass {
    match pseudo {
        RequestPseudoHeaders::Standard { method, .. } => MethodClass::of(method),
        RequestPseudoHeaders::Connect { .. } | RequestPseudoHeaders::ExtendedConnect { .. } => {
            MethodClass::Connect
        }
        RequestPseudoHeaders::Asterisk { .. } => MethodClass::Other,
    }
}

fn misplaced<W, L, E>(
    headers: &Headers,
    expected: HeadersKind,
) -> WriteRequestStreamError<W, L, E> {
    WriteRequestStreamError::MisplacedPseudoHeaders {
        source: WrongPseudoHeadersError {
            expected,
            found: headers.pseudo.kind(),
        },
    }
}

fn expect_kind<W, L, E>(
    headers: &Headers,
    expected: HeadersKind,
) -> Result<(), WriteRequestStreamError<W, L, E>> {
    if headers.pseudo.kind() == expected {
        Ok(())
    } else {
        Err(misplaced(headers, expected))
    }
}

/// Whether `fields` hold no field that HTTP/3 does not carry: no
/// connection-specific field, except `te` in a request when it holds nothing
/// but `trailers` ([RFC 9114 §4.2]).
///
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
fn fields<W, L, E>(
    fields: &FieldSection,
    request: bool,
) -> Result<(), WriteRequestStreamError<W, L, E>> {
    for line in fields.iter() {
        let name = &line.name;
        let allowed = request && *name == FieldName::TE && !has_member_other_than_trailers(fields);
        if is_connection_specific(name) && !allowed {
            return Err(WriteRequestStreamError::ConnectionSpecificField {
                name: ConnectionSpecificFieldName::new(name.clone()),
            });
        }
    }
    Ok(())
}
