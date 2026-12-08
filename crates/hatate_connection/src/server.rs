//! The server side of a request: the request a client sent, and the response
//! to send ([RFC 9114 §4.1]).
//!
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
use bytes::BytesMut;
use hatate_wire::error_code::ErrorCode;
use iku_semantics::{
    content_length::ContentLength,
    head::{RequestHead, ResponseHead},
    method::Method,
    status::{StatusClass, StatusCode},
};
use snafu::Snafu;

use crate::{
    SharedConnection,
    body::{BodyReader, BodyWriter},
    error::ConnectionEnd,
    head,
    message::{SendEnd, SendFailure, headers_frame, remove_what_http3_does_not_carry},
    quic::StreamId,
    state::ReceivedRequestParts,
};

/// A request a client sent: what [`ConnectionHandle::accept_request`] gives.
///
/// [`ConnectionHandle::accept_request`]: crate::ConnectionHandle::accept_request
pub struct ReceivedRequest<S: SharedConnection> {
    /// The identifier of the request stream ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    pub id: StreamId,
    /// The head of the request: its method, target and fields.
    pub head: RequestHead,
    /// The content of the request, with its trailers. Dropped before it
    /// ended, it tells the client with H3_NO_ERROR that the rest is not
    /// needed ([RFC 9114 §4.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    pub body: BodyReader<S>,
    /// What answers the request.
    pub response: ResponseSender<S>,
}

impl<S: SharedConnection> ReceivedRequest<S> {
    /// The request of a stream whose head was read.
    pub(crate) fn new(shared: S, parts: ReceivedRequestParts<S::Layer>) -> Self {
        let ReceivedRequestParts {
            id,
            head,
            frames,
            send,
        } = parts;
        // The content of a CONNECT is a tunnel, not a message with a length
        // (RFC 9114 §4.4).
        let announced = if *head.method() == Method::CONNECT {
            None
        } else {
            ContentLength::from_fields(head.fields())
                .ok()
                .flatten()
                .map(ContentLength::get)
        };
        Self {
            id,
            head,
            body: BodyReader::new(shared.clone(), frames, announced),
            response: ResponseSender {
                shared,
                send: SendEnd::new(send),
            },
        }
    }
}

/// Why a response could not be sent.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum SendResponseError {
    /// The connection ended.
    #[snafu(display("the connection ended"))]
    ConnectionEnded {
        /// How it ended.
        end: ConnectionEnd,
    },
    /// The response stream cannot be written any more: the peer stopped it
    /// ([RFC 9000 §3.5]), or the transport failed it, and the connection has
    /// not ended.
    ///
    /// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
    #[snafu(display("the stream cannot be written any more"))]
    Stream,
    /// An earlier write was dropped before it completed, and the sender is
    /// abandoned: it may have written part of a frame.
    #[snafu(display("an earlier write was dropped before it completed"))]
    Abandoned,
    /// An informational response has a status that is not 1xx
    /// ([RFC 9114 §4.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("the status {status} of an informational response is not 1xx"))]
    NotInformational {
        /// The status.
        status: StatusCode,
    },
    /// An informational response has the status 101, which HTTP/3 does not
    /// have ([RFC 9114 §4.5]).
    ///
    /// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
    #[snafu(display("HTTP/3 has no 101 response"))]
    SwitchingProtocols,
    /// The final response has a 1xx status.
    #[snafu(display("the status {status} of the final response is informational"))]
    Informational {
        /// The status.
        status: StatusCode,
    },
}

/// What answers a request: informational responses, if any, and then the
/// final response with its content ([RFC 9114 §4.1]).
///
/// # Dropping
///
/// Dropped before the final response was sent, the sender resets the stream
/// with H3_REQUEST_CANCELLED: the request was not answered ([RFC 9114
/// §4.1.1]).
///
/// # Cancellation
///
/// A [`send_interim`](Self::send_interim) or [`send`](Self::send) dropped
/// before it completed may have written part of a frame: the sender is
/// abandoned, and its later writes fail with
/// [`SendResponseError::Abandoned`].
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
pub struct ResponseSender<S: SharedConnection> {
    shared: S,
    send: SendEnd<S::Layer>,
}

impl<S: SharedConnection> ResponseSender<S> {
    fn failed(&self, failure: SendFailure) -> SendResponseError {
        match failure {
            SendFailure::Abandoned => SendResponseError::Abandoned,
            SendFailure::Stream => match self.shared.with(|driver| driver.end().cloned()) {
                Some(end) => SendResponseError::ConnectionEnded { end },
                None => SendResponseError::Stream,
            },
        }
    }

    /// Writes the head of a response as a HEADERS frame.
    async fn write_head(&mut self, mut head: ResponseHead) -> Result<(), SendResponseError> {
        remove_what_http3_does_not_carry(head.fields_mut(), false);
        let mut section = BytesMut::new();
        head::encode_response_head(&head, &mut section);
        self.send
            .write(headers_frame(section))
            .await
            .map_err(|failure| self.failed(failure))
    }

    /// Sends an informational response, a 1xx other than 101 ([RFC 9114
    /// §4.1], [RFC 9114 §4.5]), before the final one.
    ///
    /// The connection-specific fields of the head are not written ([RFC 9114
    /// §4.2]).
    ///
    /// # Errors
    ///
    /// [`SendResponseError`]: the status is not 1xx, or is 101; or the
    /// stream cannot be written.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    /// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
    pub async fn send_interim(&mut self, head: ResponseHead) -> Result<(), SendResponseError> {
        let status = head.status();
        if status.class() != StatusClass::Informational {
            return Err(SendResponseError::NotInformational { status });
        }
        if status.get() == 101 {
            return Err(SendResponseError::SwitchingProtocols);
        }
        self.write_head(head).await
    }

    /// Sends the final response, with a status from 200 to 599 ([RFC 9114
    /// §4.1]), and gives the writer of its content.
    ///
    /// The connection-specific fields of the head are not written ([RFC 9114
    /// §4.2]). The head is not checked against the size the client allows
    /// with SETTINGS_MAX_FIELD_SECTION_SIZE, which an endpoint SHOULD NOT
    /// exceed ([RFC 9114 §4.2.2]).
    ///
    /// # Errors
    ///
    /// [`SendResponseError`]: the status is 1xx, or the stream cannot be
    /// written.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    /// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
    pub async fn send(mut self, head: ResponseHead) -> Result<BodyWriter<S>, SendResponseError> {
        let status = head.status();
        if status.class() == StatusClass::Informational {
            return Err(SendResponseError::Informational { status });
        }
        self.write_head(head).await?;
        let Self { shared, send } = self;
        Ok(BodyWriter::new(shared, send))
    }

    /// Turns the request away, as one that was not processed at all, so that
    /// the client may send it again elsewhere: the response stream is reset
    /// with H3_REQUEST_REJECTED ([RFC 9114 §4.1.1]).
    ///
    /// The request body is not told: it stops the client with H3_NO_ERROR
    /// when it is dropped.
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    pub fn reject(self) {
        self.send.reset(ErrorCode::H3_REQUEST_REJECTED);
    }
}
