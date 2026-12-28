//! What the content of a message is, as its head says.
use crate::request_record::MethodClass;
use iku_semantics::{
    content_length::ContentLength,
    status::{StatusClass, StatusCode},
};

/// What the content of a message that is read is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Content {
    /// The content of a message: DATA frames, with the trailers after them.
    /// The octets of the DATA frames are counted against `announced`
    /// ([RFC 9114 §4.1.2]).
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    Message {
        /// The length the head announces, if it does, or 0 if the message is
        /// defined to have no content.
        announced: Option<u64>,
        forbid_trailers: bool,
    },
    /// The tunnel of a CONNECT request, once the method has completed: only
    /// DATA frames are permitted, and any other known frame fails the
    /// connection ([RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    Tunnel,
}

/// What the content of the request is: the tunnel of a CONNECT, which is not
/// a message with a length ([RFC 9114 §4.4]), else a message, with the length
/// its head announces.
///
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
pub(super) fn request_content(method: MethodClass, length: Option<ContentLength>) -> Content {
    if method.starts_tunnel() {
        Content::Tunnel
    } else {
        Content::Message {
            forbid_trailers: false,
            announced: length.map(ContentLength::get),
        }
    }
}

/// What the content of the response is: the tunnel of a CONNECT if it was
/// accepted, else a message, with the length its head announces, or without
/// any octets if the response is defined to have no content ([RFC 9110
/// §6.4.1], [RFC 9114 §4.1.2], [RFC 9114 §4.4]).
///
/// [RFC 9110 §6.4.1]: https://www.rfc-editor.org/rfc/rfc9110.html#section-6.4.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
pub(super) fn response_content(
    method: MethodClass,
    status: StatusCode,
    length: Option<ContentLength>,
) -> Content {
    if method.starts_tunnel() && status.class() == StatusClass::Successful {
        return Content::Tunnel;
    }
    if method == MethodClass::Head || forbids_trailers(status) {
        // Its Content-Length is that of another response.
        return Content::Message {
            announced: Some(0),
            forbid_trailers: forbids_trailers(status),
        };
    }
    Content::Message {
        forbid_trailers: false,
        announced: length.map(ContentLength::get),
    }
}
pub(super) fn forbids_trailers(status: StatusCode) -> bool {
    matches!(status.get(), 204 | 304)
}
