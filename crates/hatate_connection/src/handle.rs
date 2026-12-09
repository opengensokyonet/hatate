//! The application's handle on a connection ([`ConnectionHandle`]): what a
//! server accepts, what a client sends, and what either observes and asks of
//! the connection.
use bytes::BytesMut;
use core::future::poll_fn;

use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use hatate_wire_qpack::{QpackBlockedStreams, QpackMaxTableCapacity};
use iku_semantics::head::RequestHead;
use snafu::Snafu;

use crate::{
    SharedConnection,
    body::{BodyWriteError, BodyWriter},
    client::{ResponseReceiver, SentRequest},
    codeless::{CodelessReceiveStream, StopOnDrop, StoppedOnDrop},
    composition::OpenRequestError,
    error::{ConnectionEnd, ConnectionEndedError, SendGoawayError, StreamWriteError},
    head,
    message::{CancelOnDrop, SendEnd, remove_host_for_authority, remove_what_http3_does_not_carry},
    quic::{BidirectionalStream, QuicLayer as _, ReceiveStream as _, SendStream},
    server::ReceivedRequest,
};

/// Why a request could not be accepted.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum AcceptRequestError {
    /// The connection ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// This endpoint is a client: only a server accepts requests ([RFC 9114
    /// §3]).
    ///
    /// [RFC 9114 §3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-3
    #[snafu(display("a client accepts no requests"))]
    NotServer,
}

/// Why a request could not be sent.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum SendRequestError {
    /// The connection ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// This endpoint is a server: only a client sends requests ([RFC 9114
    /// §3]).
    ///
    /// [RFC 9114 §3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-3
    #[snafu(display("a server sends no requests"))]
    NotClient,
    /// The server sent a GOAWAY frame: no new request is sent on the
    /// connection ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display("the server sent a GOAWAY frame"))]
    Goaway {
        /// The identifier of the last GOAWAY frame.
        goaway: GoawayId,
    },
    /// The request is an extended CONNECT, which has `:protocol`: this
    /// endpoint does not know whether the server allows it, since it does
    /// not read SETTINGS_ENABLE_CONNECT_PROTOCOL, and a server that does not
    /// takes the request for malformed ([RFC 8441 §3], [RFC 9220 §3]).
    ///
    /// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    #[snafu(display("an extended CONNECT request is not sent: the server's setting is not known"))]
    ExtendedConnect,
    /// The head could not be written to the stream, and the connection has
    /// not ended.
    #[snafu(transparent)]
    Stream {
        /// What failed.
        source: StreamWriteError,
    },
}

/// Why the connection could not be closed.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
pub enum CloseError {
    /// The connection had ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
}

/// The application's handle on an HTTP/3 connection whose
/// [`ConnectionDriver`](crate::ConnectionDriver) is in the wrapper `S`, which
/// the host spawns a [`SharedConnectionDriver`](crate::SharedConnectionDriver)
/// on. A clone is a handle on the same connection.
///
/// A server takes the requests of its clients with
/// [`accept_request`](Self::accept_request); a client sends them with
/// [`send_request`](Self::send_request) ([RFC 9114 §4.1]). Either may send a
/// GOAWAY frame, close the connection, and look at what the peer's control
/// stream told it.
///
/// Each operation borrows the connection for as long as it runs, not while
/// it waits. What waits is woken by the connection, so the handle needs the
/// future that drives it to be polled. Each wake of a task that waits to
/// accept a request wakes every such task, for each to look again: it costs
/// as much as there are tasks that wait, which the application bounds. A
/// task that waits to open a stream waits on the layer of QUIC, with a waker
/// of its own.
///
/// # Panics
///
/// Every operation of a handle, and the observation of the connection, panics
/// (with "the connection panicked earlier") once an entry of the connection
/// panicked, in the future that drives it or in an operation: the connection
/// is not used after that, and nothing waits quietly on it.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
pub struct ConnectionHandle<S: SharedConnection> {
    shared: S,
}

impl<S: SharedConnection> Clone for ConnectionHandle<S> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl<S: SharedConnection> ConnectionHandle<S> {
    /// A handle on the connection in `shared`.
    pub const fn new(shared: S) -> Self {
        Self { shared }
    }

    /// Waits for the next request of a client ([RFC 9114 §4.1]), whose head
    /// is read and which has not been taken by another call.
    ///
    /// Any number of tasks may wait; each request goes to one. The requests
    /// come in the order their heads were read, which is not the order of
    /// their streams.
    ///
    /// A request stream that starts with a frame of a type no part of the
    /// connection has is turned away with H3_REQUEST_REJECTED, and is not
    /// given: [RFC 9114 §4.1] and [RFC 9114 §9] have an endpoint ignore such
    /// frames, so this deviates from them.
    ///
    /// # Errors
    ///
    /// [`AcceptRequestError`]: this endpoint is a client, or the connection
    /// ended.
    ///
    /// # Cancellation
    ///
    /// Dropping the future loses nothing: the request stays for the next
    /// call.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
    pub async fn accept_request(&self) -> Result<ReceivedRequest<S>, AcceptRequestError> {
        if self.shared.with(|driver| driver.role()) != Role::Server {
            return Err(AcceptRequestError::NotServer);
        }
        let parts = poll_fn(|cx| self.shared.with(|driver| driver.poll_request(cx)))
            .await
            .map_err(|end| ConnectionEndedError { end })?;
        Ok(ReceivedRequest::new(self.shared.clone(), parts))
    }

    /// Sends a request ([RFC 9114 §4.1]): opens a request stream, waiting
    /// while the server allows no more streams, and writes the head.
    ///
    /// The connection-specific fields of the head are not written ([RFC 9114
    /// §4.2]); `TE` is kept when it holds nothing but `trailers`. The Host
    /// field is not written either when the request has an authority, which
    /// goes in `:authority` ([RFC 9114 §4.3.1]). The head
    /// is not checked against the size the server allows with
    /// SETTINGS_MAX_FIELD_SECTION_SIZE, which an endpoint SHOULD NOT exceed
    /// ([RFC 9114 §4.2.2]).
    ///
    /// # Errors
    ///
    /// [`SendRequestError`]: this endpoint is a server, the head has a
    /// `:protocol` ([RFC 8441 §3]), the server sent a GOAWAY frame ([RFC 9114
    /// §5.2]), the connection ended, or the head could not be written.
    ///
    /// # Cancellation
    ///
    /// Dropping the future before the stream was opened loses nothing. After
    /// that, it drops the stream with the head half written, which is reset
    /// with H3_REQUEST_CANCELLED.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    /// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
    /// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub async fn send_request(
        &self,
        mut head: RequestHead,
    ) -> Result<SentRequest<S>, SendRequestError> {
        if self.shared.with(|driver| driver.role()) != Role::Client {
            return Err(SendRequestError::NotClient);
        }
        if head.protocol().is_some() {
            return Err(SendRequestError::ExtendedConnect);
        }
        let to_error = |error| match error {
            OpenRequestError::Ended { end } => ConnectionEndedError { end }.into(),
            OpenRequestError::Goaway { goaway } => SendRequestError::Goaway { goaway },
        };
        let layer = self
            .shared
            .with(|driver| driver.request_layer())
            .map_err(to_error)?;
        let BidirectionalStream {
            mut receive,
            mut send,
        } = match layer.open_bidirectional().await {
            Ok(opened) => opened,
            Err(_) => {
                // The layer ended: the connection completes soon.
                let end = poll_fn(|cx| self.shared.with(|driver| driver.poll_end(cx))).await;
                return Err(ConnectionEndedError { end }.into());
            }
        };
        // A GOAWAY frame may have arrived while the stream was waited for:
        // the stream is not used.
        if let Err(error) = self.shared.with(|driver| driver.request_layer()) {
            receive.stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
            send.reset(ErrorCode::H3_REQUEST_CANCELLED);
            return Err(to_error(error));
        }
        let id = send.stream_id();
        remove_what_http3_does_not_carry(head.fields_mut(), true);
        remove_host_for_authority(&mut head);
        let mut section = BytesMut::new();
        head::encode_request_head(&head, &mut section);
        let mut body = BodyWriter::new(self.shared.clone(), SendEnd::new(send), None);
        let response = ResponseReceiver {
            shared: self.shared.clone(),
            receive: StoppedOnDrop::new(
                CodelessReceiveStream::new(receive),
                StopOnDrop::With(ErrorCode::H3_REQUEST_CANCELLED),
            ),
            method: head.method().clone(),
            cancellation: CancelOnDrop::new(self.shared.clone(), id),
        };
        // On failure the writer and the receiver are dropped, which resets
        // the stream and stops the server.
        body.send_head(section)
            .await
            .map_err(|failure| -> SendRequestError {
                match failure {
                    BodyWriteError::ConnectionEnded { source } => source.into(),
                    BodyWriteError::Stream { source } => source.into(),
                    // invariant: the writer was made a moment ago, and nothing
                    // wrote to it before.
                    BodyWriteError::Abandoned { .. } => {
                        unreachable!("a new writer is not abandoned")
                    }
                }
            })?;
        Ok(SentRequest { id, body, response })
    }

    /// Has the connection send a GOAWAY frame with `id` on its control
    /// stream ([RFC 9114 §5.2]).
    ///
    /// A server names a client-initiated bidirectional stream: the requests
    /// on it and on the streams above it are not and will not be processed,
    /// and a request on such a stream that arrives later, or whose head was
    /// read already and waits for [`accept_request`](Self::accept_request),
    /// is turned away with H3_REQUEST_REJECTED. A request the application has
    /// taken is not: the frame may not name its stream or one below it, which
    /// [`SendGoawayError::Accepted`] says. A client names a Push ID. Either may only lower
    /// the identifier from one frame to the next. Only the frame asked for
    /// last is sent if several are asked for before the control stream takes
    /// them. The frame is written once the connection has opened its control
    /// stream and its QPACK encoder stream, which a peer that lets it open two
    /// unidirectional streams allows ([RFC 9114 §6.2]); until then it waits.
    ///
    /// # Errors
    ///
    /// [`SendGoawayError`]: for the identifier, the requests the application
    /// has taken, or the connection having ended.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    /// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
    pub fn send_goaway(&self, id: GoawayId) -> Result<(), SendGoawayError> {
        self.shared.with(|driver| driver.send_goaway(id))
    }

    /// Closes the connection with the application error `code` ([RFC 9114
    /// §5.2], [RFC 9114 §8]): the layer is closed with it, and the connection
    /// ends with [`ConnectionEnd::Closed`] unless something ended it first.
    /// The operations that wait fail once it ended.
    ///
    /// # Errors
    ///
    /// [`CloseError`]: the connection had ended.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    pub fn close(&self, code: ErrorCode) -> Result<(), CloseError> {
        self.shared
            .with(|driver| driver.close(code))
            .map_err(|end| ConnectionEndedError { end }.into())
    }

    /// How the connection ended, once it did.
    pub fn end(&self) -> Option<ConnectionEnd> {
        self.shared.with(|driver| driver.end().cloned())
    }

    /// The identifier of the last GOAWAY frame the peer sent ([RFC 9114
    /// §5.2]), or `None` if it sent none.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub fn peer_goaway(&self) -> Option<GoawayId> {
        self.shared.with(|driver| driver.peer_goaway())
    }

    /// The highest Push ID the peer allowed with MAX_PUSH_ID ([RFC 9114
    /// §7.2.7]), or `None` if it sent none.
    ///
    /// [RFC 9114 §7.2.7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7
    pub fn peer_max_push_id(&self) -> Option<hatate_wire::frame::PushId> {
        self.shared.with(|driver| driver.peer_max_push_id())
    }

    /// Whether the peer's SETTINGS frame arrived ([RFC 9114 §7.2.4]).
    ///
    /// [RFC 9114 §7.2.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4
    pub fn peer_settings_received(&self) -> bool {
        self.shared.with(|driver| driver.peer_settings_received())
    }

    /// The peer's SETTINGS_MAX_FIELD_SECTION_SIZE, if its SETTINGS frame
    /// arrived and had one ([RFC 9114 §7.2.4.1]).
    ///
    /// [RFC 9114 §7.2.4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4.1
    pub fn peer_max_field_section_size(
        &self,
    ) -> Option<hatate_wire::settings::MaxFieldSectionSize> {
        self.shared
            .with(|driver| driver.peer_max_field_section_size())
    }

    /// The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY, if its SETTINGS frame
    /// arrived and had one ([RFC 9204 §5]).
    ///
    /// [RFC 9204 §5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-5
    pub fn peer_qpack_max_table_capacity(&self) -> Option<QpackMaxTableCapacity> {
        self.shared
            .with(|driver| driver.peer_qpack_max_table_capacity())
    }

    /// The peer's SETTINGS_QPACK_BLOCKED_STREAMS, if its SETTINGS frame
    /// arrived and had one ([RFC 9204 §5]).
    ///
    /// [RFC 9204 §5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-5
    pub fn peer_qpack_blocked_streams(&self) -> Option<QpackBlockedStreams> {
        self.shared
            .with(|driver| driver.peer_qpack_blocked_streams())
    }
}
