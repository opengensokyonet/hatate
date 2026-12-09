//! The application's handle on a connection ([`ConnectionHandle`]): the
//! request streams a server accepts and a client opens, and what either
//! observes and asks of the connection.
use core::future::poll_fn;

use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use hatate_wire_qpack::{QpackBlockedStreams, QpackMaxTableCapacity};
use snafu::Snafu;

use crate::{
    RequestStreamReader, RequestStreamWriter, SharedConnection,
    composition::RequestLayerError,
    error::{ConnectionEnd, ConnectionEndedError, SendGoawayError},
    method_slot::MethodSlot,
    quic::{BidirectionalStream, QuicLayer as _, ReceiveStream as _, SendStream},
    state::DispatchedRequest,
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

/// Why a request stream could not be opened.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum OpenRequestError {
    /// The connection ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// This endpoint is a server: only a client opens request streams
    /// ([RFC 9114 §3]).
    ///
    /// [RFC 9114 §3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-3
    #[snafu(display("a server opens no request streams"))]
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
/// A server takes the request streams of its clients with
/// [`accept_request`](Self::accept_request); a client opens them with
/// [`open_request`](Self::open_request) ([RFC 9114 §4.1]). Both give the two
/// ends of the stream, a [`RequestStreamReader`] and a
/// [`RequestStreamWriter`]: what is read from and written to the stream is
/// the frames of the message, the head included, which the application
/// drives from there. Either endpoint may send a GOAWAY frame, close the
/// connection, and look at what the peer's control stream told it.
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

    /// Waits for the next request stream of a client ([RFC 9114 §4.1]) that
    /// has not been taken by another call, and gives its two ends.
    ///
    /// Any number of tasks may wait; each stream goes to one. The streams
    /// come in the order their first frames were read, which is not the
    /// order of the streams. Only that first frame is read before the stream
    /// is given: the type and Length of its head, so that a client that is
    /// slow to send the rest holds up no other request. The reader gives the
    /// frames from there, the HEADERS frame of the request first; the writer
    /// writes the response ([`RequestStreamReader`], [`RequestStreamWriter`]).
    ///
    /// A request stream that starts with a frame of a type no part of the
    /// connection has is turned away with H3_STREAM_CREATION_ERROR, and is
    /// not given: [RFC 9114 §4.1] and [RFC 9114 §9] have an endpoint ignore
    /// such frames, so this deviates from them.
    ///
    /// A request stream that starts with a DATA frame fails the connection
    /// with H3_FRAME_UNEXPECTED, and is not given: no request starts with
    /// one ([RFC 9114 §4.1]).
    ///
    /// # Errors
    ///
    /// [`AcceptRequestError`]: this endpoint is a client, or the connection
    /// ended.
    ///
    /// # Cancellation
    ///
    /// Dropping the future loses nothing: the stream stays for the next
    /// call.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
    pub async fn accept_request(
        &self,
    ) -> Result<
        BidirectionalStream<RequestStreamReader<S>, RequestStreamWriter<S>>,
        AcceptRequestError,
    > {
        if self.shared.with(|driver| driver.role()) != Role::Server {
            return Err(AcceptRequestError::NotServer);
        }
        let DispatchedRequest { id, frames, send } =
            poll_fn(|cx| self.shared.with(|driver| driver.poll_request(cx)))
                .await
                .map_err(|end| ConnectionEndedError { end })?;
        let slot = MethodSlot::new();
        Ok(BidirectionalStream {
            receive: RequestStreamReader::new(self.shared.clone(), id, Role::Server, frames)
                .with_method_slot(slot.clone()),
            send: RequestStreamWriter::new(self.shared.clone(), send, Role::Server, Some(slot)),
        })
    }

    /// Opens a request stream ([RFC 9114 §4.1]), waiting while the server
    /// allows no more streams, and gives its two ends. Nothing is written
    /// to the stream: the writer writes the head of the request, and the
    /// reader reads the response ([`RequestStreamWriter`],
    /// [`RequestStreamReader`]).
    ///
    /// The two ends share what the response depends on of the request, its
    /// method, which the writer notes when it writes the head: a response
    /// to HEAD has no content, and a successful response to CONNECT starts a
    /// tunnel ([RFC 9114 §4.1.2], [RFC 9114 §4.4]).
    ///
    /// # The stream is open before the head
    ///
    /// The stream is opened before the head of the request is written, so it
    /// is open when this call completes, whatever the head is. A head that the
    /// writer refuses to write, such as an extended CONNECT request while the
    /// peer has not enabled it
    /// ([`WriteRequestStreamError::ExtendedConnectNotEnabled`](crate::WriteRequestStreamError::ExtendedConnectNotEnabled)),
    /// is found before anything is written: the stream stays open and the
    /// writer is as it was, so the head can be corrected and written again.
    /// Dropping both ends without writing one resets the sending end with
    /// H3_REQUEST_CANCELLED and stops the peer's sending end with the same
    /// code ([RFC 9114 §4.1.1]).
    ///
    /// # Errors
    ///
    /// [`OpenRequestError`]: this endpoint is a server, the server sent a
    /// GOAWAY frame ([RFC 9114 §5.2]), or the connection ended.
    ///
    /// # Cancellation
    ///
    /// Dropping the future before the stream was opened loses nothing. The
    /// stream is opened by the last step of the future, so a future that
    /// completes gives the stream.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub async fn open_request(
        &self,
    ) -> Result<BidirectionalStream<RequestStreamReader<S>, RequestStreamWriter<S>>, OpenRequestError>
    {
        if self.shared.with(|driver| driver.role()) != Role::Client {
            return Err(OpenRequestError::NotClient);
        }
        let to_error = |error| match error {
            RequestLayerError::Ended { end } => ConnectionEndedError { end }.into(),
            RequestLayerError::Goaway { goaway } => OpenRequestError::Goaway { goaway },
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
        // the stream is not used ([RFC 9114 §5.2]).
        //
        // [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
        if let Err(error) = self.shared.with(|driver| driver.request_layer()) {
            receive.stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
            send.reset(ErrorCode::H3_REQUEST_CANCELLED);
            return Err(to_error(error));
        }
        let id = send.stream_id();
        let slot = MethodSlot::new();
        Ok(BidirectionalStream {
            receive: RequestStreamReader::unread(self.shared.clone(), id, Role::Client, receive)
                .with_method_slot(slot.clone()),
            send: RequestStreamWriter::new(self.shared.clone(), send, Role::Client, Some(slot)),
        })
    }

    /// Has the connection send a GOAWAY frame with `id` on its control
    /// stream ([RFC 9114 §5.2]).
    ///
    /// A server names a client-initiated bidirectional stream: the requests
    /// on it and on the streams above it are not and will not be processed,
    /// and a request on such a stream that is dispatched later is turned away
    /// with H3_REQUEST_REJECTED. A request that was dispatched already, which
    /// waits for [`accept_request`](Self::accept_request) or which the
    /// application took, is not: the frame may not name its stream or one
    /// below it, which [`SendGoawayError::Accepted`] says. A client names a
    /// Push ID. Either may only lower the identifier from one frame to the
    /// next. Only the frame asked for last is sent if several are asked for
    /// before the control stream takes them. The frame is written once the
    /// connection has opened its control stream and its QPACK encoder stream,
    /// which a peer that lets it open two unidirectional streams allows
    /// ([RFC 9114 §6.2]); until then it waits.
    ///
    /// # Errors
    ///
    /// [`SendGoawayError`]: for the identifier, the requests dispatched to the
    /// application, or the connection having ended.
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

#[cfg(test)]
mod tests;
