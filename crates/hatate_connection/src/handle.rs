//! The application's handle on a connection ([`ConnectionHandle`]): the
//! request streams a server accepts and a client opens, and what either
//! observes and asks of the connection.
use core::{
    future::poll_fn,
    pin::pin,
    task::{Context, Poll},
};

use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeSet as _},
    frame::GoawayId,
};
use hatate_wire_qpack::{QpackBlockedStreams, QpackMaxTableCapacity};
use nitori_driver::{
    call::RootOf,
    driver::{AuthorizedNeed, Lend, PublicNeed},
};
use snafu::Snafu;

use crate::{
    Client, ConnectionComposition, ConnectionEnded, ConnectionLoan, KeptOutside, ReceiveEnd,
    RequestStreamRole, SendEnd, Server, SharedConnection,
    composition::RequestLayerError,
    error::{ConnectionEnd, ConnectionEndedError, SendGoawayError, SharedBidirectionalStreamError},
    message::SendStreamOf,
    protocol::{
        PartListStart,
        stream_ends::{ReceiveStart, SendStart, StartedStream},
    },
    quic::{
        BidirectionalStream, QuicLayer as _, ResetStream, StopSending as _, StreamId,
        StreamIdentity as _,
    },
    request_record::RequestRecord,
    shared::Operate as _,
    state::{AcceptedRequest, KeptRequestEnds},
    wakes::ConnectionIdentity,
};

/// The error codes that the protocol parts of the connection `S` define.
type DefinedCodes<S> = <<<S as SharedConnection>::Composition as ConnectionComposition>::Protocol as PartListStart>::Wires;

/// The reader and the writer of a request stream of the connection `S`.
type RequestEndsOf<S, R> = BidirectionalStream<ReceiveEnd<S, R>, SendEnd<S, R>>;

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
    /// The layer did not hand over both ends exclusively. HTTP/3 gave
    /// this stream up before writing any part of the request.
    #[snafu(transparent)]
    SharedStream {
        /// The affected stream and direction.
        source: SharedBidirectionalStreamError,
    },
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
/// [`ConnectionCore`](crate::ConnectionCore) is in the wrapper `S`, which
/// the host spawns a [`ConnectionDriver`](crate::ConnectionDriver)
/// on. A clone is a handle on the same connection.
///
/// A server takes the request streams of its clients with
/// [`accept_request`](Self::accept_request); a client opens them with
/// [`open_request`](Self::open_request) ([RFC 9114 §4.1]). Both give the two
/// ends of the stream, a [`ReceiveEnd`] and a
/// [`SendEnd`]: what is read from and written to the stream is
/// the frames of the message, the head included, which the application
/// drives from there. Either endpoint may send a GOAWAY frame, close the
/// connection, and look at what the peer's control stream told it.
///
/// Each operation borrows the connection for as long as it runs, not while
/// it waits. What waits is woken by the connection, so the handle needs the
/// future that drives it to be polled. Calls waiting to accept a request
/// take turns in FIFO order. Only the head waits for incoming requests. A
/// blocked open waits independently for QUIC stream credit and for
/// GOAWAY or connection shutdown.
///
/// A panic inside a driver entry tears down the tree, wakes the waiters
/// and ends the connection with
/// [`ConnectionEnd::Panicked`](crate::error::ConnectionEnd::Panicked); later
/// handle operations report that end instead of panicking again.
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
    pub(crate) const fn from_claimed(shared: S) -> Self {
        Self { shared }
    }
    /// A handle on the connection in `shared`.
    ///
    /// Returns [`DriverUnclaimedError`] until the driver is claimed.
    pub fn new(shared: S) -> Result<Self, DriverUnclaimedError> {
        if !nitori_sync::SharedState::with(&shared, |core| core.claimed()) {
            return Err(DriverUnclaimedError);
        }
        Ok(Self { shared })
    }

    /// Borrows the underlying shared connection wrapper for crate-internal
    /// operations.
    pub(crate) const fn shared(&self) -> &S {
        &self.shared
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
    /// writes the response ([`ReceiveEnd`], [`SendEnd`]).
    ///
    /// Reserved frames ([RFC 9114 §7.2.8]) and frames of unknown types no part
    /// of the connection claims ([RFC 9114 §4.1], [RFC 9114 §9]) before the
    /// first recognized frame are skipped; if the stream ends at a frame
    /// boundary before any recognized frame, the server resets its response
    /// with H3_REQUEST_INCOMPLETE and the stream is not given.
    ///
    /// A request stream that starts with a DATA frame (directly or after
    /// skipped frames) fails the connection with H3_FRAME_UNEXPECTED, and is
    /// not given: no request starts with one ([RFC 9114 §4.1]).
    ///
    /// # Errors
    ///
    /// [`AcceptRequestError`]: this endpoint is a client, or the connection
    /// ended.
    ///
    /// # Cancellation
    ///
    /// Dropping the future loses nothing: the stream stays for the next
    /// call. A future that waited borrows the connection as it is dropped, to
    /// take its waker back.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §7.2.8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.8
    /// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
    pub async fn accept_request(
        &self,
    ) -> Result<BidirectionalStream<ReceiveEnd<S, Server>, SendEnd<S, Server>>, AcceptRequestError>
    {
        let (role, connection) = self
            .shared
            .operate(|driver| (driver.role(), driver.identity()));
        if role != Role::Server {
            return Err(AcceptRequestError::NotServer);
        }
        let mut turn = pin!(nitori_sync::Turn::new(&self.shared, |q| &mut q
            .queues
            .accept));
        let _grant = turn.as_mut().acquire().await;
        let AcceptedRequest {
            id,
            frames,
            send,
            request,
        } = loop {
            let mut wait = pin!(nitori_sync::Wait::new(&self.shared, |q| &mut q
                .queues
                .request));
            poll_fn(|cx| wait.as_mut().poll_if(cx, |q| !q.queues.available)).await;
            if let Poll::Ready(result) = self.shared.operate(|op| op.poll_request()) {
                break result.map_err(|end| ConnectionEndedError { end })?;
            }
        };
        Ok(self.request_ends(connection, id, StartedStream::Frames(frames), send, request))
    }

    /// Opens a request stream ([RFC 9114 §4.1]), waiting while the server
    /// allows no more streams, and gives its two ends. Nothing is written
    /// to the stream: the writer writes the head of the request, and the
    /// reader reads the response ([`SendEnd`],
    /// [`ReceiveEnd`]).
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
    /// Where a GOAWAY frame turns the request away
    /// ([`WriteRequestStreamError::Goaway`](crate::WriteRequestStreamError::Goaway)),
    /// no other head helps: the request goes on another connection.
    /// Dropping both ends without writing one resets the sending end with
    /// H3_REQUEST_CANCELLED and stops the peer's sending end with the same
    /// code ([RFC 9114 §4.1.1]).
    ///
    /// # Errors
    ///
    /// [`OpenRequestError`]: this endpoint is a server, the server sent a
    /// GOAWAY frame ([RFC 9114 §5.2]), the connection ended, or the
    /// layer handed over a shared stream ([`OpenRequestError::SharedStream`]).
    ///
    /// # Cancellation
    ///
    /// Dropping the future before the stream was opened loses nothing. The
    /// stream is opened by the last step of the future, so a future that
    /// succeeds gives both ends. A shared stream is given up in that
    /// same step. Dropping a blocked open cancels the QUIC wait and borrows
    /// the connection to withdraw its GOAWAY and shutdown registration.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub async fn open_request(
        &self,
    ) -> Result<BidirectionalStream<ReceiveEnd<S, Client>, SendEnd<S, Client>>, OpenRequestError>
    {
        let (role, connection) = self
            .shared
            .operate(|driver| (driver.role(), driver.identity()));
        if role != Role::Client {
            return Err(OpenRequestError::NotClient);
        }
        let to_error = |error| match error {
            RequestLayerError::Ended { end } => ConnectionEndedError { end }.into(),
            RequestLayerError::Goaway { goaway } => OpenRequestError::Goaway { goaway },
        };
        let layer = self
            .shared
            .operate(|driver| driver.request_layer())
            .map_err(to_error)?;
        let opened = {
            let mut wait = pin!(nitori_sync::Wait::new(&self.shared, |q| &mut q
                .queues
                .opening));
            let mut registered = false;
            let mut opening = pin!(Some(layer.open_bidirectional()));
            poll_fn(|cx| -> Poll<Result<_, OpenRequestError>> {
                let subscribed = registered;
                let mut check_shutdown = |cx: &mut Context<'_>| {
                    registered = true;
                    if wait.as_mut().poll_if(cx, |_| true).is_ready() {
                        Err(to_error(self.shared.operate(|op| op.open_stopped())))
                    } else {
                        Ok(())
                    }
                };
                // After blocking, give shutdown priority over newly available credit.
                if subscribed {
                    check_shutdown(cx)?;
                }
                if let Some(future) = opening.as_mut().as_pin_mut() {
                    match future.poll(cx) {
                        Poll::Ready(Ok(stream)) => return Poll::Ready(Ok(stream)),
                        // Wait for the driver to publish the connection's end.
                        Poll::Ready(Err(_)) => opening.set(None),
                        Poll::Pending => {}
                    }
                }
                // The first successful poll needs no subscription. Otherwise
                // the atomic check and registration also catch shutdown during
                // the first QUIC poll, including an already ended layer.
                if !subscribed {
                    check_shutdown(cx)?;
                }
                Poll::Pending
            })
            .await?
        };
        let BidirectionalStream { receive, send } = crate::exclusive::take_bidirectional(opened)?;
        // A GOAWAY frame may have arrived while the stream was waited for:
        // the stream is not used ([RFC 9114 §5.2]).
        //
        // [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
        let id = send.stream_id();
        // The application takes the stream over with this check.
        let taken = self.shared.operate(|driver| {
            if let Err(error) = driver.request_layer() {
                return Err((error, receive, send));
            }
            let (receive, send, ends) = KeptRequestEnds::share(receive, send);
            let request = RequestRecord::new();
            driver.request_delivered(id, ends, &request);
            Ok((receive, send, request))
        });
        let (receive, send, request) = match taken {
            Ok(taken) => taken,
            Err((error, mut receive, mut send)) => {
                receive.stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
                send.reset(ErrorCode::H3_REQUEST_CANCELLED);
                return Err(to_error(error));
            }
        };
        Ok(self.request_ends(
            connection,
            id,
            StartedStream::Unread(receive),
            send,
            request,
        ))
    }

    /// The two ends of the stream `id` of this `connection`, with the
    /// components of the protocol parts, which share `request`.
    fn request_ends<R: RequestStreamRole>(
        &self,
        connection: ConnectionIdentity,
        id: StreamId,
        receive: StartedStream<S>,
        send: SendStreamOf<S>,
        request: RequestRecord,
    ) -> RequestEndsOf<S, R> {
        let receive = ReceiveEnd::new(&mut ReceiveStart::new(
            self.clone(),
            connection,
            id,
            receive,
            request.clone(),
        ));
        let send = SendEnd::new(&mut SendStart::new(self.clone(), connection, send, request));
        BidirectionalStream { receive, send }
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
        self.shared.operate(|driver| driver.send_goaway(id))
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
            .operate(|driver| driver.close(code))
            .map_err(|end| ConnectionEndedError { end }.into())
    }

    /// How the connection ended, once it did.
    pub fn end(&self) -> Option<ConnectionEnd> {
        self.shared.operate(|driver| driver.end_mut().cloned())
    }

    /// Whether `code`, with which the peer reset a stream or stopped this
    /// endpoint from sending, means that there was no error: H3_NO_ERROR, or
    /// a code this connection does not know, which counts as H3_NO_ERROR
    /// ([RFC 9114 §8]).
    ///
    /// The connection knows the codes that its protocol parts define. Without
    /// the HTTP Datagram part, for instance, H3_DATAGRAM_ERROR is one it does
    /// not know. Reserved codes are never known.
    ///
    /// Two cases are for the application to tell. A code that is known but
    /// came where it does not belong counts as H3_NO_ERROR too, and this
    /// does not see where it came. A code the application agreed on with its
    /// peer is not known here: compare with those first.
    ///
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    pub fn means_no_error(&self, code: ErrorCode) -> bool {
        code == ErrorCode::H3_NO_ERROR || !DefinedCodes::<S>::defines(code)
    }

    /// The identifier of the last GOAWAY frame the peer sent ([RFC 9114
    /// §5.2]), or `None` if it sent none.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub fn peer_goaway(&self) -> Option<GoawayId> {
        self.shared.operate(|driver| driver.peer_goaway())
    }

    /// The highest Push ID the peer allowed with MAX_PUSH_ID ([RFC 9114
    /// §7.2.7]), or `None` if it sent none.
    ///
    /// [RFC 9114 §7.2.7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7
    pub fn peer_max_push_id(&self) -> Option<hatate_wire::frame::PushId> {
        self.shared.operate(|driver| driver.peer_max_push_id())
    }

    /// Borrow the most recently accepted control fields, including those
    /// retained after a normal connection end. The callback runs under the
    /// connection borrow. It must not reenter this connection.
    pub fn with_peer_control<R>(
        &self,
        read: impl FnOnce(
            crate::PeerControl<'_, crate::quic::Metadata<crate::LayerOf<S::Choices>>>,
        ) -> R,
    ) -> R {
        self.shared
            .operate(|driver| driver.read_peer(|peer| read(peer.control)))
    }

    /// Inspect the complete settings of this connection's protocol parts.
    /// The callback runs under the shared borrow and must not reenter this
    /// connection. Returns `None` until the complete frame has arrived.
    pub fn with_peer_settings<R>(
        &self,
        read: impl FnOnce(
            &hatate_wire::settings::set::Settings<crate::protocol::SettingList<S::Composition>>,
        ) -> R,
    ) -> Option<R> {
        // Dropping an unused callback may borrow this connection again.
        let mut read = Some(read);
        self.shared.operate(|driver| {
            driver.with_settings_received(|settings| {
                let settings = settings?;
                read.take().map(|read| read(settings))
            })
        })
    }

    /// Waits for the peer's SETTINGS frame ([RFC 9114 §7.2.4]), then runs
    /// `read` on the settings of this connection's protocol parts and gives
    /// its result: the waiting version of
    /// [`with_peer_settings`](Self::with_peer_settings). The settings are
    /// given at once when the frame arrived already, and also after the
    /// connection ended if it had.
    ///
    /// Any number of tasks may wait; each is woken when the frame arrives
    /// or the connection ends. Like the other operations of the handle, it
    /// borrows the connection while it runs, not while it waits: `read` runs
    /// under the shared borrow, once, and must not reenter this connection.
    ///
    /// # Errors
    ///
    /// [`ConnectionEndedError`]: the connection ended before the frame
    /// arrived.
    ///
    /// # Cancellation
    ///
    /// Dropping the future loses nothing and leaves nothing to clean up:
    /// `read` runs only in the poll that completes it. A future that waited
    /// borrows the connection as it is dropped, to take its waker back.
    ///
    /// [RFC 9114 §7.2.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4
    pub async fn peer_settings<R>(
        &self,
        read: impl FnOnce(
            &hatate_wire::settings::set::Settings<crate::protocol::SettingList<S::Composition>>,
        ) -> R,
    ) -> Result<R, ConnectionEndedError> {
        nitori_sync::Wait::new(&self.shared, |q| &mut q.queues.settings).await;
        let mut read = Some(read);
        self.shared.operate(|op| {
            if let Some(value) = op.with_settings_received(|settings| {
                settings.map(|settings| read.take().expect("one settings callback")(settings))
            }) {
                return Ok(value);
            }
            Err(ConnectionEndedError {
                end: op.end().cloned().expect("SETTINGS wait ended"),
            })
        })
    }

    /// Whether the peer's SETTINGS frame arrived ([RFC 9114 §7.2.4]).
    ///
    /// [RFC 9114 §7.2.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4
    pub fn peer_settings_received(&self) -> bool {
        self.shared
            .operate(|driver| driver.peer_settings_received())
    }

    /// Borrows the connection once with public needs `N` at the root node, or
    /// lends how the connection ended and a shared reference to the outside
    /// record `K` (`()` for none) once the tree has ended.
    ///
    /// Evaluates [`PublicNeed::public_proof`] before locking the shared
    /// connection, so a panicking capability proof never borrows or poisons the
    /// driver.
    ///
    /// Mutable component needs (`Mut<...>`) are rejected without an authority
    /// proof:
    ///
    /// ```compile_fail,E0277
    /// use std::{cell::RefCell, rc::Rc};
    /// use hatate_connection::{
    ///     ConnectionCore, ConnectionHandle, LayerChoices,
    ///     driver_declarations::LocalSide,
    ///     test_support::MemoryLayer,
    /// };
    /// use nitori_driver::need::Mut;
    ///
    /// type Shared = Rc<RefCell<ConnectionCore<LayerChoices<MemoryLayer>>>>;
    /// fn mutate(handle: &ConnectionHandle<Shared>) {
    ///     handle.lend_connection::<Mut<LocalSide>, (), _>(|_| ());
    /// }
    /// ```
    ///
    /// The legacy `with_driver` and `shared_connection` escape hatches are no
    /// longer exposed:
    ///
    /// ```compile_fail,E0599
    /// use std::{cell::RefCell, rc::Rc};
    /// use hatate_connection::{ConnectionCore, ConnectionHandle, LayerChoices, test_support::MemoryLayer};
    ///
    /// type Shared = Rc<RefCell<ConnectionCore<LayerChoices<MemoryLayer>>>>;
    /// fn bypass(handle: &ConnectionHandle<Shared>) {
    ///     handle.with_driver(|_| ());
    /// }
    /// ```
    ///
    /// ```compile_fail,E0599
    /// use std::{cell::RefCell, rc::Rc};
    /// use hatate_connection::{
    ///     ConnectionCore, LayerChoices, ReceiveEnd, Server,
    ///     test_support::MemoryLayer,
    /// };
    ///
    /// type Shared = Rc<RefCell<ConnectionCore<LayerChoices<MemoryLayer>>>>;
    /// fn bypass(reader: &ReceiveEnd<Shared, Server>) {
    ///     let _ = reader.shared_connection();
    /// }
    /// ```
    pub fn lend_connection<N, K, R>(
        &self,
        op: impl for<'a> FnOnce(ConnectionLoan<'a, S::Composition, N, &'a K>) -> R,
    ) -> R
    where
        N: PublicNeed,
        <S::Composition as ConnectionComposition>::Driver:
            Lend<RootOf<<S::Composition as ConnectionComposition>::Driver>, N>,
        K: KeptOutside<S::Composition>,
    {
        let proof = nitori_driver::driver::AuthorizedProof::<N>::public();
        self.shared.operate(|driver| {
            let mut op = Some(op);
            if let Some(done) = driver.lend_checked::<N, _>(proof, |needs| {
                op.take().map(|op| op(ConnectionLoan::Live(needs)))
            }) {
                return done.expect("the connection loan runs once");
            }
            let op = op.take().expect("the connection node was not lent");
            let outside = driver.ended_outside_mut();
            op(ConnectionLoan::Ended(ConnectionEnded {
                end: outside.end.clone(),
                kept: crate::entry::get_kept(outside),
            }))
        })
    }

    /// Borrows the connection once with authorized needs `N` at the root node
    /// using `proof`, or lends how the connection ended and a mutable reference
    /// to the outside record `K` (`()` for none) gated by `kept_proof`.
    ///
    /// Evaluates [`AuthorizedNeed::authorize`] on `proof` before locking the
    /// shared connection, so a panicking proof never borrows or poisons the
    /// driver.
    ///
    /// The core keeps its authority private. A unit proof cannot grant
    /// mutable access to its components via
    /// `lend_connection_with`:
    ///
    /// ```compile_fail,E0308
    /// use std::{cell::RefCell, rc::Rc};
    /// use hatate_connection::{
    ///     ConnectionCore, ConnectionHandle, LayerChoices,
    ///     driver_declarations::LocalSide,
    ///     test_support::MemoryLayer,
    /// };
    /// use nitori_driver::need::Mut;
    ///
    /// type Shared = Rc<RefCell<ConnectionCore<LayerChoices<MemoryLayer>>>>;
    /// fn mutate(handle: &ConnectionHandle<Shared>) {
    ///     handle.lend_connection_with::<Mut<LocalSide>, (), _>((), (), |_| ());
    /// }
    /// ```
    ///
    /// Nor can `Quic` be borrowed mutably via `lend_connection_with`:
    ///
    /// ```compile_fail,E0308
    /// use std::{cell::RefCell, rc::Rc};
    /// use hatate_connection::{
    ///     ConnectionCore, ConnectionHandle, LayerChoices,
    ///     driver_declarations::Quic,
    ///     test_support::MemoryLayer,
    /// };
    /// use nitori_driver::need::Mut;
    ///
    /// type Shared = Rc<RefCell<ConnectionCore<LayerChoices<MemoryLayer>>>>;
    /// fn mutate_quic(handle: &ConnectionHandle<Shared>) {
    ///     handle.lend_connection_with::<Mut<Quic<MemoryLayer>>, (), _>((), (), |_| ());
    /// }
    /// ```
    pub fn lend_connection_with<N, K, R>(
        &self,
        proof: N::Proof,
        kept_proof: K::Authority,
        op: impl for<'a> FnOnce(ConnectionLoan<'a, S::Composition, N, &'a mut K>) -> R,
    ) -> R
    where
        N: AuthorizedNeed,
        <S::Composition as ConnectionComposition>::Driver:
            Lend<RootOf<<S::Composition as ConnectionComposition>::Driver>, N>,
        K: KeptOutside<S::Composition>,
    {
        let _ = kept_proof;
        let proof = nitori_driver::driver::AuthorizedProof::<N>::new(proof);
        self.shared.operate(|driver| {
            let mut op = Some(op);
            if let Some(done) = driver.lend_checked::<N, _>(proof, |needs| {
                op.take().map(|op| op(ConnectionLoan::Live(needs)))
            }) {
                return done.expect("the connection loan runs once");
            }
            let op = op.take().expect("the connection node was not lent");
            let outside = driver.ended_outside_mut();
            op(ConnectionLoan::Ended(ConnectionEnded {
                end: outside.end.clone(),
                kept: crate::entry::get_kept_mut(outside),
            }))
        })
    }

    /// Which connection this is a handle on. Not stable.
    #[doc(hidden)]
    pub fn identity(&self) -> ConnectionIdentity {
        self.shared.operate(|driver| driver.identity())
    }

    /// Inspects the immutable settings filled by this endpoint's protocol
    /// parts when the connection started. For extensions; not stable.
    #[doc(hidden)]
    pub fn with_local_settings<R>(
        &self,
        read: impl FnOnce(
            &hatate_wire::settings::set::Settings<crate::protocol::SettingList<S::Composition>>,
        ) -> R,
    ) -> R {
        self.shared.operate(|driver| read(driver.local_settings()))
    }

    /// The peer's SETTINGS_MAX_FIELD_SECTION_SIZE, if its SETTINGS frame
    /// arrived and had one ([RFC 9114 §7.2.4.1]).
    ///
    /// [RFC 9114 §7.2.4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4.1
    pub fn peer_max_field_section_size(
        &self,
    ) -> Option<hatate_wire::settings::MaxFieldSectionSize> {
        self.shared
            .operate(|driver| driver.peer_max_field_section_size())
    }

    /// The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY, if its SETTINGS frame
    /// arrived and had one ([RFC 9204 §5]).
    ///
    /// [RFC 9204 §5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-5
    pub fn peer_qpack_max_table_capacity(&self) -> Option<QpackMaxTableCapacity> {
        self.shared
            .operate(|driver| driver.peer_qpack_max_table_capacity())
    }

    /// The peer's SETTINGS_QPACK_BLOCKED_STREAMS, if its SETTINGS frame
    /// arrived and had one ([RFC 9204 §5]).
    ///
    /// [RFC 9204 §5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-5
    pub fn peer_qpack_blocked_streams(&self) -> Option<QpackBlockedStreams> {
        self.shared
            .operate(|driver| driver.peer_qpack_blocked_streams())
    }
}

#[cfg(test)]
mod tests;

/// A connection handle was requested before its driver was claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, snafu::Snafu)]
#[snafu(display("claim the connection driver before creating handles"))]
pub struct DriverUnclaimedError;
