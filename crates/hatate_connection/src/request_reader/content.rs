//! What the content of a message is, as its head says.
use iku_semantics::{
    content_length::ContentLength,
    head::{RequestHead, ResponseHead},
    method::Method,
    status::StatusClass,
};

/// What the content of the stream a [`RequestStreamReader`] reads is.
///
/// [`RequestStreamReader`]: crate::RequestStreamReader
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Content {
    /// The content of a message: DATA frames, with the trailers after them.
    /// The octets of the DATA frames are counted against `announced`, the
    /// length the head announces, if there is one and the message is defined
    /// to have content ([RFC 9114 §4.1.2]).
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    Message {
        /// The length the head announces, if the octets are to be counted.
        announced: Option<u64>,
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
pub(super) fn request_content(head: &RequestHead) -> Content {
    if *head.method() == Method::CONNECT {
        Content::Tunnel
    } else {
        Content::Message {
            announced: ContentLength::from_fields(head.fields())
                .ok()
                .flatten()
                .map(ContentLength::get),
        }
    }
}

/// What the content of the response is: the tunnel of a CONNECT if it was
/// accepted, else a message, with the length its head announces, unless the
/// response is defined to have no content ([RFC 9114 §4.1.2], [RFC 9114
/// §4.4]).
///
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
pub(super) fn response_content(method: &Method, head: &ResponseHead) -> Content {
    let status = head.status();
    if *method == Method::CONNECT && status.class() == StatusClass::Successful {
        return Content::Tunnel;
    }
    let without_content = *method == Method::HEAD || status.get() == 204 || status.get() == 304;
    if without_content {
        return Content::Message { announced: None };
    }
    Content::Message {
        announced: ContentLength::from_fields(head.fields())
            .ok()
            .flatten()
            .map(ContentLength::get),
    }
}
