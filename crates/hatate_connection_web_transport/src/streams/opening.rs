//! Open an ordinary QUIC stream, then write its header.
//! Stream credit and admission of data into the send buffer are independent.
use super::{
    confirmed::Duty as _,
    heading::{EncodingError, Header, Heading},
    *,
};
use hatate_connection::{
    error::SharedBidirectionalStreamError,
    quic::{RequirePrefix, StreamCredit, StreamDirection},
};
use hatate_wire_web_transport::StreamStart;
use nitori_sync::IsExclusive;

/// The session or transport could not be used to query or acquire a stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum StreamAccessError<L> {
    /// The session was rejected, closed or lost its connection.
    #[snafu(transparent)]
    Ended {
        /// The stream owner is no longer active.
        source: StreamsEndedError,
    },
    /// QUIC could not complete the operation.
    #[snafu(display("the QUIC stream operation failed"))]
    Layer {
        /// The transport's original error.
        source: L,
    },
}

/// The local transport retained another sending handle to a newly opened
/// WebTransport data stream.
#[derive(Debug, Snafu)]
#[snafu(display("the QUIC layer shared the sending end of stream {stream:?}"))]
pub struct SharedUnidirectionalStreamError {
    /// The stream whose sending direction was already shared.
    pub stream: StreamId,
}

/// A data stream could not be opened. `L` describes a transport error and
/// `H` a failure to take exclusive ownership of this kind of stream.
/// `P` says why the transport cannot keep the stream header in a reset.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum OpenError<L, H, P> {
    /// The session or transport would not admit the operation.
    #[snafu(transparent)]
    Access {
        /// Why the operation could not proceed.
        source: StreamAccessError<L>,
    },
    /// The two fields of the stream header could not be encoded.
    #[snafu(display("the initial prefix could not be written"))]
    Header {
        /// Failure from the WebTransport header encoder.
        source: EncodingError,
    },
    /// The transport cannot keep the stream header in every reset, for
    /// instance since the peer already stopped the stream.
    #[snafu(display("the transport cannot keep the WebTransport stream header in a reset"))]
    Prefix {
        /// The transport's refusal.
        source: P,
    },
    /// The transport published the stream with another holder of a local end.
    #[snafu(display("the opened stream is shared"))]
    Shared {
        /// The affected stream and direction.
        source: H,
    },
}
pub(super) type Access<S> = StreamAccessError<<Layer<S> as QuicLayer>::Error>;
pub(super) type RawSend<S> = <Layer<S> as QuicLayer>::SendStream;
pub(super) type Options<S> = PrefixOptions<Layer<S>>;
type PrefixError<S> = <RawSend<S> as RequirePrefix>::PrefixError;
pub(super) type Failure<S, H> = OpenError<<Layer<S> as QuicLayer>::Error, H, PrefixError<S>>;

impl<S: WebTransportConnection> SessionAddress<S> {
    fn with_layer<R>(&self, f: impl FnOnce(&Layer<S>) -> R) -> Option<R> {
        lend_sessions(&self.connection, |loan| match loan {
            ConnectionLoan::Live(sessions)
                if sessions.state(self.session) != SessionState::Rejected =>
            {
                Some(f(&sessions.layer))
            }
            _ => None,
        })
    }
    fn layer(&self) -> Result<Layer<S>, Access<S>> {
        self.with_layer(Clone::clone)
            .ok_or(StreamAccessError::Ended {
                source: StreamsEndedError,
            })
    }
    /// Waits for `op` of the layer while the session goes on. The session can
    /// have ended when this gives what `op` did.
    fn wait_layer<'a, R: 'a>(
        &'a self,
        ticket: &'a mut Ticket,
        mut op: Pin<&'a mut impl Future<Output = Result<R, <Layer<S> as QuicLayer>::Error>>>,
    ) -> impl Future<Output = Result<R, Access<S>>> + 'a {
        let mut waiting = Waiting::new(self, Operation::UntilEnd, ticket);
        poll_fn(move |cx| {
            // Capture the whole cancellation guard, not a copy of its key.
            let registration = &mut waiting;
            // Before the layer is asked, for the session can end meanwhile.
            self.on(|b| b.live.until_end.wait(&mut registration.key, cx.waker()))?;
            // Outside the connection: a waker can be dropped at once.
            let result = core::task::ready!(op.as_mut().poll(cx));
            let _ = self.on(|b| b.live.until_end.forget(registration.key.take()));
            Poll::Ready(result.map_err(|source| StreamAccessError::Layer { source }))
        })
    }

    /// Has the session keep a new sending direction. If the session ended
    /// meanwhile, the direction is reset with its header.
    fn keep<V>(
        &self,
        begun: Begun<S>,
        keep: impl FnOnce(&mut SessionStreams<Layer<S>, Share<S>>, Send<S>) -> V,
    ) -> Result<V, Access<S>> {
        let Begun {
            mut writer,
            size,
            header,
        } = begun;
        let (whole, refused) = (
            matches!(header, FirstWrite::Whole),
            matches!(header, FirstWrite::Refused),
        );
        // Dropped outside the connection, if it has ended.
        let mut rest = match header {
            FirstWrite::Waits(heading) => Some(heading),
            FirstWrite::Whole | FirstWrite::Refused => None,
        };
        let kept = lend_sessions(&self.connection, |loan| {
            let ConnectionLoan::Live(sessions) = loan else {
                return None;
            };
            let Some(book) = sessions.streams.active.get_mut(&self.session) else {
                if let Some(mut heading) = rest.take() {
                    heading.reset(WT_SESSION_GONE);
                    sessions
                        .streams
                        .background
                        .keep_heading(writer.stream_id(), heading);
                }
                return None;
            };
            if let Some(heading) = rest.take() {
                book.live.keep_heading(writer.stream_id(), heading);
            }
            let send = self.send(book, writer.clone(), size, refused, !whole && !refused);
            Some(keep(book, send))
        });
        if kept.is_none() && whole {
            Ending::Reset(WT_SESSION_GONE, self.resets.prefix(size)).end(&mut writer);
        }
        kept.ok_or(StreamAccessError::Ended {
            source: StreamsEndedError,
        })
    }
}

/// Resets a new sending direction when it is dropped, for a header that the
/// transport refuses or that wakes a task which panics.
struct Unwritten<W: SendStream + ResetStreamAt>(Option<W>);

impl<W: SendStream + ResetStreamAt> Drop for Unwritten<W> {
    fn drop(&mut self) {
        if let Some(mut writer) = self.0.take() {
            Ending::Abandon.end(&mut writer);
        }
    }
}

/// Stops a new receiving direction with this code when it is dropped, unless
/// the session took it.
struct Untaken<R: ReceiveStream>(Option<R>, ErrorCode);

impl<R: ReceiveStream> Drop for Untaken<R> {
    fn drop(&mut self) {
        if let Some(mut receive) = self.0.take() {
            receive.stop_sending(self.1);
        }
    }
}

/// What the first write of a header left.
enum FirstWrite<W, O> {
    /// The rest of it, for the driver.
    Waits(Heading<W, O>),
    /// Nothing.
    Whole,
    /// The transport took no more of it.
    Refused,
}

/// A new sending direction, of whose header the transport took what it had
/// room for.
struct Begun<S: WebTransportConnection> {
    writer: Writer<S>,
    size: VarInt,
    header: FirstWrite<Writer<S>, Options<S>>,
}

impl<S: WebTransportConnection> Begun<S> {
    /// Not inside the connection: a write can wake a task at once, which may
    /// be the one that reads the stream.
    fn new(
        mut writer: RawSend<S>,
        header: Header,
        options: Options<S>,
        resets: StreamResets,
        slot: &mut Reservation<'_, S>,
    ) -> Result<Self, PrefixError<S>> {
        let size = header.size();
        if resets == StreamResets::Reliable
            && let Err(source) = writer.require_prefix(size)
        {
            writer.reset(ErrorCode::H3_INTERNAL_ERROR);
            return Err(source);
        }
        let writer = writer.into_shared();
        let mut unwritten = Unwritten(Some(writer.clone()));
        let mut heading = Heading::new(writer.clone(), header, options, resets);
        // QUIC can publish the header and then unwind while waking the peer.
        // Return the reservation only on a definite refusal.
        slot.held = false;
        // The driver polls it again, with a waker of its own.
        let waits = heading
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending();
        let header = if waits {
            FirstWrite::Waits(heading)
        } else if heading.reset_kind().is_some() {
            slot.held = true;
            FirstWrite::Refused
        } else {
            FirstWrite::Whole
        };
        if !matches!(header, FirstWrite::Refused) {
            unwritten.0 = None;
        }
        Ok(Self {
            writer,
            size,
            header,
        })
    }
}

struct Reservation<'a, S: WebTransportConnection> {
    session: &'a SessionAddress<S>,
    index: usize,
    held: bool,
}
impl<S: WebTransportConnection> Drop for Reservation<'_, S> {
    fn drop(&mut self) {
        if self.held {
            let _ = self.session.on(|b| {
                if let Some(flow) = &mut b.live.flow {
                    flow.refund(self.index);
                    b.live.credit_changed()
                }
            });
        }
    }
}
impl<S: WebTransportConnection> SessionAddress<S> {
    async fn admission(
        &self,
        direction: StreamDirection,
        reserve: bool,
    ) -> Result<Reservation<'_, S>, Access<S>> {
        let index = crate::flow::index(direction);
        let mut ticket = Ticket::default();
        let mut wait = Waiting::new(self, Operation::Credit, &mut ticket);
        let mut slot = Reservation {
            session: self,
            index,
            held: false,
        };
        poll_fn(|cx| {
            let waiting = &mut wait;
            self.on(|b| {
                if let Some(flow) = &mut b.live.flow {
                    if !flow.can_open(index) {
                        flow.reserve(index, 1, &mut b.live.wakes);
                        b.live.credit.wait(&mut waiting.key, cx.waker());
                        return Poll::Pending;
                    }
                    if reserve {
                        flow.reserve(index, 1, &mut b.live.wakes);
                        slot.held = true;
                    }
                }
                b.live.credit.forget(waiting.key.take());
                Poll::Ready(())
            })
            .map_or_else(
                |error| Poll::Ready(Err(Access::<S>::from(error))),
                |ready| ready.map(Ok),
            )
        })
        .await?;
        Ok(slot)
    }
}
impl<S: WebTransportConnection> SessionAddress<S>
where
    Layer<S>: StreamCredit,
{
    /// Whether the session and QUIC currently have stream credit in `direction`. This does
    /// not reserve credit, prepare a header, or consume a stream identifier.
    ///
    /// # Errors
    ///
    /// [`StreamAccessError`] if the session ended or QUIC failed.
    pub fn can_open(&self, direction: StreamDirection) -> Result<bool, Access<S>> {
        lend_sessions(&self.connection, |loan| {
            let ConnectionLoan::Live(sessions) = loan else {
                return Err(StreamsEndedError.into());
            };
            let book = sessions
                .streams
                .active
                .get(&self.session)
                .ok_or(StreamsEndedError)?;
            if book
                .live
                .flow
                .as_ref()
                .is_some_and(|flow| !flow.can_open(crate::flow::index(direction)))
            {
                return Ok(false);
            }
            sessions
                .layer
                .can_open(direction)
                .map_err(|source| StreamAccessError::Layer { source })
        })
    }
    /// Wait for stream credit without reserving it. Other opens may use
    /// the credit before this task opens a stream. The amount that can be
    /// written is independent of this limit.
    ///
    /// # Errors
    ///
    /// [`StreamAccessError`] if the session ended or QUIC failed.
    pub async fn wait_for_credit(&self, direction: StreamDirection) -> Result<(), Access<S>> {
        let layer = self.layer()?;
        loop {
            self.admission(direction, false).await?;
            self.wait_layer(
                &mut Ticket::default(),
                core::pin::pin!(layer.wait_for_credit(direction)),
            )
            .await?;
            if self.can_open(direction)? {
                return Ok(());
            }
        }
    }
}

impl<S: WebTransportConnection> SessionAddress<S> {
    /// Obtain a sending direction and write the mandatory stream header
    /// with these options. Only the peer's stream limit can delay the open.
    /// The connection driver writes what the transport does not take at once,
    /// before every subsequent write, FIN or reset.
    ///
    /// # Errors
    ///
    /// [`OpenError`] if the session ends, the layer fails to open a stream,
    /// the transport cannot keep the header in a reset or the local end is
    /// shared.
    pub async fn open_unidirectional_with(
        &self,
        options: Options<S>,
    ) -> Result<Send<S>, Failure<S, SharedUnidirectionalStreamError>> {
        let layer = self.layer()?;
        let header = Header::new(StreamStart::Unidirectional, self.session)
            .map_err(|source| OpenError::Header { source })?;
        let mut slot = self
            .admission(StreamDirection::Unidirectional, true)
            .await?;
        let writer = self
            .wait_layer(
                &mut Ticket::default(),
                core::pin::pin!(layer.open_unidirectional()),
            )
            .await?;
        if !writer.is_exclusive() {
            let stream = writer.stream_id();
            let _ = self.on(|b| b.live.shared_unidirectional(stream));
            return Err(OpenError::Shared {
                source: SharedUnidirectionalStreamError { stream },
            });
        }
        let begun = Begun::<S>::new(writer, header, options, self.resets, &mut slot)
            .map_err(|source| OpenError::Prefix { source })?;
        Ok(self.keep(begun, |_, send| send)?)
    }

    /// Open both directions using these options for the initiating header.
    /// The reply has no header and becomes readable on local establishment.
    /// The header can wait for send space after both ends are returned.
    ///
    /// # Errors
    ///
    /// [`OpenError`] if the session ends, the layer fails to open a stream,
    /// the transport cannot keep the header in a reset or a local end is
    /// shared.
    pub async fn open_bidirectional_with(
        &self,
        options: Options<S>,
    ) -> Result<BidirectionalStream<Receive<S>, Send<S>>, Failure<S, SharedBidirectionalStreamError>>
    {
        let layer = self.layer()?;
        let header = Header::new(StreamStart::Bidirectional, self.session)
            .map_err(|source| OpenError::Header { source })?;
        let mut slot = self.admission(StreamDirection::Bidirectional, true).await?;
        let pair = self
            .wait_layer(
                &mut Ticket::default(),
                core::pin::pin!(layer.open_bidirectional()),
            )
            .await?;
        let BidirectionalStream { receive, send } =
            hatate_connection::protocol::take_bidirectional(pair)
                .map_err(|source| OpenError::Shared { source })?;
        let mut receive = Untaken(Some(receive), ErrorCode::H3_INTERNAL_ERROR);
        let begun = Begun::<S>::new(send, header, options, self.resets, &mut slot)
            .map_err(|source| OpenError::Prefix { source })?;
        receive.1 = WT_SESSION_GONE;
        let kept = self.keep(begun, |b, send| {
            let receive = receive.0.take()?;
            Some(BidirectionalStream {
                receive: self.receive(b, receive.into_shared(), None),
                send,
            })
        });
        kept?.ok_or_else(|| {
            StreamAccessError::Ended {
                source: StreamsEndedError,
            }
            .into()
        })
    }
}
