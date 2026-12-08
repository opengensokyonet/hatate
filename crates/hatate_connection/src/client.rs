//! The client side of a request: the request it sent, and the response it
//! waits for ([RFC 9114 §4.1]).
//!
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf as _},
    stream::{FrameStream, kind::RequestStreamKind},
};
use iku_semantics::{
    content_length::ContentLength, head::ResponseHead, method::Method, status::StatusClass,
};
use nitori_call::OnReceiver;
use snafu::Snafu;

use crate::{
    SharedConnection,
    body::{BodyReader, BodyWriter, Content, Next, next_frame},
    codeless::StoppedOnDrop,
    error::{ConnectionEndedError, ConnectionError, MalformedMessageError, StreamReadError},
    head,
    message::{
        CancelOnDrop, SectionRead, decode_section, maximum_section_size, stream_read_failure,
    },
    peer::Parts,
    qpack_table::DecodeFailure,
    quic::{QuicLayer, StreamId},
    state::RequestFrames,
};

/// A request a client sent: what [`ConnectionHandle::send_request`] gives.
///
/// [`ConnectionHandle::send_request`]: crate::ConnectionHandle::send_request
pub struct SentRequest<S: SharedConnection> {
    /// The identifier of the request stream ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    pub id: StreamId,
    /// Writes the content of the request, and ends it. Dropped before it
    /// ended, it resets the stream with H3_REQUEST_CANCELLED ([RFC 9114
    /// §4.1.1]).
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    pub body: BodyWriter<S>,
    /// Waits for the response.
    pub response: ResponseReceiver<S>,
}

/// Why a response could not be received.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReceiveResponseError {
    /// The connection ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// The peer broke a rule of HTTP/3 that ends the connection, and the
    /// connection fails with it ([RFC 9114 §8]).
    ///
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    #[snafu(display("the peer broke a rule that ends the connection"))]
    Connection {
        /// The failure of the connection.
        source: ConnectionError,
    },
    /// The receiving end of the stream failed, and the connection has not
    /// ended.
    #[snafu(transparent)]
    Stream {
        /// What failed.
        source: StreamReadError,
    },
    /// The stream ended before the final response ([RFC 9114 §4.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("the stream ended before the final response"))]
    Incomplete,
    /// The head of the response is not valid ([RFC 9114 §4.1.2]): the
    /// stream is stopped with H3_MESSAGE_ERROR, since a client does not
    /// accept a malformed response.
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    #[snafu(display("the response is malformed"))]
    MalformedResponse {
        /// The rule it breaks.
        source: MalformedMessageError,
    },
    /// The head of the response is larger than the field sections this
    /// endpoint takes ([RFC 9114 §4.2.2]), which makes it malformed ([RFC
    /// 9114 §10.5.1]): the stream is stopped with H3_MESSAGE_ERROR.
    ///
    /// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
    /// [RFC 9114 §10.5.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-10.5.1
    #[snafu(display("the response head is larger than allowed"))]
    HeadTooLarge,
    /// The server sent a 101 response, which HTTP/3 does not have
    /// ([RFC 9114 §4.5]): the stream is stopped with H3_MESSAGE_ERROR.
    ///
    /// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
    #[snafu(display("the server sent a 101 response, which HTTP/3 does not have"))]
    SwitchingProtocols,
}

/// The response to a request that was sent, to be received: its head, which
/// follows any informational responses ([RFC 9114 §4.1]).
///
/// # Dropping
///
/// Dropped before [`receive`](Self::receive) completed, the receiver stops
/// the server from sending the response with H3_REQUEST_CANCELLED ([RFC 9114
/// §4.1.1]), and tells the server's QPACK encoder that the stream is no
/// longer read ([RFC 9204 §4.4.2]).
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
pub struct ResponseReceiver<S: SharedConnection> {
    pub(crate) shared: S,
    pub(crate) receive: StoppedOnDrop<<S::Layer as QuicLayer>::ReceiveStream>,
    /// The method of the request, which says whether the response has
    /// content.
    pub(crate) method: Method,
    /// Tells the encoder of the server, when dropped, that the stream is no
    /// longer read.
    pub(crate) cancellation: CancelOnDrop<S>,
}

/// A response: its head, and its content with the trailers.
pub struct ReceivedResponse<S: SharedConnection> {
    /// The head of the final response: its status and fields.
    pub head: ResponseHead,
    /// The content of the response, with its trailers. Dropped before it
    /// ended, it stops the server from sending the rest with
    /// H3_REQUEST_CANCELLED ([RFC 9114 §4.1.1]).
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    pub body: BodyReader<S>,
}

impl<S: SharedConnection> ResponseReceiver<S> {
    /// Waits for the final response, skipping the informational responses
    /// (1xx) before it ([RFC 9114 §4.1]), and gives it with the reader of
    /// its content.
    ///
    /// A PUSH_PROMISE frame fails the connection with H3_ID_ERROR, since
    /// this endpoint allows no push ([RFC 9114 §4.6], [RFC 9114 §7.2.5]); a
    /// DATA frame before the final response fails it with H3_FRAME_UNEXPECTED
    /// ([RFC 9114 §4.1]). A head that refers to entries of the QPACK dynamic
    /// table that the server's encoder has not yet sent waits for them
    /// ([RFC 9204 §2.2.1]); the connection fails if more streams wait than
    /// this endpoint allows ([RFC 9204 §2.1.2]).
    ///
    /// # Errors
    ///
    /// [`ReceiveResponseError`].
    ///
    /// # Cancellation
    ///
    /// Dropping the future drops the receiver: the server is stopped, as
    /// above.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
    /// [RFC 9114 §7.2.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
    /// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
    /// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
    pub async fn receive(self) -> Result<ReceivedResponse<S>, ReceiveResponseError> {
        let Self {
            shared,
            receive,
            method,
            mut cancellation,
        } = self;
        type Frames<Y> = FrameStream<
            Parts,
            RequestStreamKind,
            StoppedOnDrop<<Y as QuicLayer>::ReceiveStream>,
            (),
        >;
        let first = Frames::<S::Layer>::read::<OnReceiver, _>(receive, Role::Client).await;
        let mut frames = match first {
            Ok(Some(frames)) => frames,
            Ok(None) => {
                // The stream ended: there is nothing more to cancel.
                cancellation.disarm();
                return Err(ReceiveResponseError::Incomplete);
            }
            Err(error) => return Err(read_failed(&shared, None, error.error_code())),
        };
        // The first frame may be one of a type this endpoint does not know,
        // which is skipped.
        let mut current = true;
        loop {
            let next = next_frame::<S::Layer>(&mut frames, current).await;
            current = false;
            match next {
                Next::Headers(read) => {
                    let (head, read_frames) =
                        response_head(&shared, cancellation.stream(), frames, read).await?;
                    frames = read_frames;
                    if head.status().class() == StatusClass::Informational {
                        if head.status().get() == 101 {
                            stop::<S::Layer>(frames, ErrorCode::H3_MESSAGE_ERROR);
                            return Err(ReceiveResponseError::SwitchingProtocols);
                        }
                        continue;
                    }
                    let content = response_content(&method, &head);
                    let body = BodyReader::new(shared, frames, content, cancellation);
                    return Ok(ReceivedResponse { head, body });
                }
                Next::Data { .. } => {
                    return Err(fail(
                        &shared,
                        Some(frames),
                        ConnectionError::ResponseWithoutHeaders,
                    ));
                }
                Next::PushPromise => {
                    return Err(fail(&shared, Some(frames), ConnectionError::PushNotAllowed));
                }
                Next::End => {
                    cancellation.disarm();
                    return Err(ReceiveResponseError::Incomplete);
                }
                Next::Failed(code) => return Err(read_failed(&shared, Some(frames), code)),
            }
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
fn response_content(method: &Method, head: &ResponseHead) -> Content {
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

/// Stops the server from sending with `code`.
fn stop<Y: QuicLayer>(frames: RequestFrames<Y>, code: ErrorCode) {
    frames.into_io().stop(code);
}

/// The peer broke a rule that ends the connection: fails it.
fn fail<S: SharedConnection>(
    shared: &S,
    frames: Option<RequestFrames<S::Layer>>,
    error: ConnectionError,
) -> ReceiveResponseError {
    if let Some(frames) = frames {
        // The connection closes, and with it the stream.
        frames.into_io().done();
    }
    shared.with(|driver| driver.fail(error.clone()));
    ReceiveResponseError::Connection { source: error }
}

/// Reading failed, with the code of the failure if it has one.
fn read_failed<S: SharedConnection>(
    shared: &S,
    frames: Option<RequestFrames<S::Layer>>,
    code: Option<ErrorCode>,
) -> ReceiveResponseError {
    match code {
        Some(code) => fail(shared, frames, ConnectionError::RequestStream { code }),
        None => {
            if let Some(frames) = frames {
                frames.into_io().done();
            }
            stream_read_failure(shared)
        }
    }
}

/// The head of a response from the section the stream `stream` gave, read
/// against the dynamic table, which it waits for if it must. The stream is
/// given up if the head is not one the client takes.
async fn response_head<S: SharedConnection>(
    shared: &S,
    stream: StreamId,
    frames: RequestFrames<S::Layer>,
    read: SectionRead,
) -> Result<(ResponseHead, RequestFrames<S::Layer>), ReceiveResponseError> {
    let bytes = match read {
        SectionRead::Section(bytes) => bytes,
        SectionRead::TooLarge => {
            stop::<S::Layer>(frames, ErrorCode::H3_MESSAGE_ERROR);
            return Err(ReceiveResponseError::HeadTooLarge);
        }
        SectionRead::Failed(code) => return Err(read_failed(shared, Some(frames), code)),
    };
    let decoded = decode_section(shared, stream, |table| {
        head::decode_response_head(bytes.clone(), maximum_section_size(), table)
    })
    .await;
    match decoded {
        Ok(Ok(head)) => Ok((head, frames)),
        Ok(Err(failure)) => Err(match failure.connection_error() {
            Some(error) => fail(shared, Some(frames), error),
            None => {
                stop::<S::Layer>(frames, ErrorCode::H3_MESSAGE_ERROR);
                match failure {
                    DecodeFailure::Head(head::DecodeHeadError::Malformed { source }) => {
                        ReceiveResponseError::MalformedResponse {
                            source: MalformedMessageError::new(source),
                        }
                    }
                    _ => ReceiveResponseError::HeadTooLarge,
                }
            }
        }),
        // The connection ended while the head waited for the table: the
        // stream failed because of that.
        Err(_) => Err(read_failed(shared, Some(frames), None)),
    }
}
