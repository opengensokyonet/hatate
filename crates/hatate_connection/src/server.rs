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
};
use snafu::Snafu;

use crate::{
    FinalResponseHead, InterimResponseHead, SharedConnection,
    body::{BodyReader, BodyWriter, Content},
    codeless::Answered,
    error::{AbandonedError, ConnectionEndedError, StreamWriteError},
    head,
    message::{CancelOnDrop, SendEnd, headers_frame, remove_what_http3_does_not_carry},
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
    /// ended, it tells the client that the rest is not needed with
    /// H3_NO_ERROR if the final response was sent whole ([RFC 9114 §4.1]),
    /// and that the request is abandoned with H3_REQUEST_CANCELLED if it was
    /// not ([RFC 9114 §4.1.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    pub body: BodyReader<S>,
    /// What answers the request.
    pub response: ResponseSender<S>,
}

/// What the content of the request is: the tunnel of a CONNECT, which is not
/// a message with a length ([RFC 9114 §4.4]), else a message, with the length
/// its head announces.
///
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
pub(crate) fn request_content(head: &RequestHead) -> Content {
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

impl<S: SharedConnection> ReceivedRequest<S> {
    /// The request of a stream whose head was read.
    pub(crate) fn new(shared: S, parts: ReceivedRequestParts<S::Layer>) -> Self {
        let ReceivedRequestParts {
            id,
            head,
            frames,
            send,
            answered,
        } = parts;
        let content = request_content(&head);
        Self {
            id,
            head,
            body: BodyReader::new(
                shared.clone(),
                frames,
                content,
                CancelOnDrop::new(shared.clone(), id),
            ),
            response: ResponseSender {
                shared,
                send: SendEnd::new(send),
                answered,
            },
        }
    }

    /// Turns the request away, as one that was not processed at all, so that
    /// the client may send it again elsewhere: the stream is stopped and
    /// reset with H3_REQUEST_REJECTED in both directions ([RFC 9114
    /// §4.1.1]).
    ///
    /// Only a request that was not processed may be rejected: a server MUST
    /// NOT use H3_REQUEST_REJECTED for one that was partially or fully
    /// processed. That a request was read from, answered with an
    /// informational response, or acted on in any way, is the caller's to
    /// know, for the request does not. Abandon such a request by dropping
    /// the [`ResponseSender`], which resets the stream with
    /// H3_REQUEST_CANCELLED, as the RFC asks.
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    pub fn reject(self) {
        self.body.reject();
        self.response.send.reset(ErrorCode::H3_REQUEST_REJECTED);
    }
}

/// Why a response could not be sent.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
pub enum SendResponseError {
    /// The connection ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// The response stream cannot be written any more, and the connection
    /// has not ended.
    #[snafu(transparent)]
    Stream {
        /// What failed.
        source: StreamWriteError,
    },
    /// An earlier write was dropped before it completed, and the sender is
    /// abandoned: it may have written part of a frame.
    #[snafu(transparent)]
    Abandoned {
        /// What happened.
        source: AbandonedError,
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
/// # Rejecting
///
/// A request that was not processed at all is turned away with
/// [`ReceivedRequest::reject`], which takes the request whole.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
pub struct ResponseSender<S: SharedConnection> {
    shared: S,
    send: SendEnd<S::Layer>,
    /// Marked when the final response was sent whole.
    answered: Answered,
}

impl<S: SharedConnection> ResponseSender<S> {
    /// Writes the head of a response as a HEADERS frame.
    async fn write_head(&mut self, mut head: ResponseHead) -> Result<(), SendResponseError> {
        remove_what_http3_does_not_carry(head.fields_mut(), false);
        let mut section = BytesMut::new();
        head::encode_response_head(&head, &mut section);
        self.send
            .write(headers_frame(section))
            .await
            .map_err(|failure| failure.into_error(&self.shared))
    }

    /// Sends an informational response ([RFC 9114 §4.1], [RFC 9114 §4.5])
    /// before the final one.
    ///
    /// The connection-specific fields of the head are not written ([RFC 9114
    /// §4.2]).
    ///
    /// # Errors
    ///
    /// [`SendResponseError`]: the stream cannot be written.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    /// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
    pub async fn send_interim(
        &mut self,
        head: InterimResponseHead,
    ) -> Result<(), SendResponseError> {
        self.write_head(head.into_head()).await
    }

    /// Sends the final response ([RFC 9114 §4.1]), and gives the writer of
    /// its content.
    ///
    /// The connection-specific fields of the head are not written ([RFC 9114
    /// §4.2]). The head is not checked against the size the client allows
    /// with SETTINGS_MAX_FIELD_SECTION_SIZE, which an endpoint SHOULD NOT
    /// exceed ([RFC 9114 §4.2.2]).
    ///
    /// The final response is sent whole once the writer is
    /// [finished](BodyWriter::finish): the request body, if it is dropped
    /// from then on, tells the client with H3_NO_ERROR that the rest of the
    /// request is not needed.
    ///
    /// # Errors
    ///
    /// [`SendResponseError`]: the stream cannot be written.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    /// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
    pub async fn send(
        mut self,
        head: FinalResponseHead,
    ) -> Result<BodyWriter<S>, SendResponseError> {
        self.write_head(head.into_head()).await?;
        let Self {
            shared,
            send,
            answered,
        } = self;
        Ok(BodyWriter::new(shared, send, Some(answered)))
    }
}
