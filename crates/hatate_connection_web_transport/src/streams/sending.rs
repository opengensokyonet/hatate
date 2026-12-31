//! The application's end of a sending direction: writing, ending it and
//! waiting for the end to be acknowledged.
use core::mem;

use super::*;

/// Why a reset could not be requested.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ResetError<E> {
    /// The session already stopped the sending direction.
    #[snafu(transparent)]
    Ended {
        /// The stream owner is no longer active.
        source: StreamsEndedError,
    },
    /// The offset plus the encoded WebTransport stream header cannot fit
    /// in a QUIC variable-length integer.
    #[snafu(display("the offset and header length exceed the QUIC limit"))]
    Offset,
    /// The offset is past the application data written so far, which is none:
    /// the transport has yet to take the whole stream header.
    #[snafu(display("no application data was written yet"))]
    Unwritten,
    /// Draft-02/07 sessions cannot retain application bytes in a reset.
    #[snafu(display("draft-02/07 WebTransport only supports a zero reset offset"))]
    UnsupportedOffset,
    /// QUIC could not honor the requested code or reliable prefix.
    #[snafu(display("the reliable reset was rejected"))]
    Stream {
        /// The refusal from QUIC.
        source: E,
    },
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SendPhase {
    Open,
    Finished,
    Reset,
}

/// Confirmation of the end actually chosen by this application.
/// The end of a sending direction acknowledged by the peer's transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Commitment {
    /// The peer acknowledged all sent data and FIN.
    Fin,
    /// The peer acknowledged the reset and the required data prefix.
    Reset {
        /// The WebTransport application error code.
        code: StreamErrorCode,
        /// The number of application bytes retained, excluding the stream header.
        offset: VarInt,
    },
}

/// Why an application could not confirm the end it requested.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum AwaitCommitError<E> {
    /// The application has requested neither FIN nor a reset.
    #[snafu(display("the send direction is still open"))]
    StillOpen,
    /// QUIC observed a different end, for instance a reset replacing a FIN.
    #[snafu(display("the transport acknowledged another end ({observed:?})"))]
    Replaced {
        /// The end actually acknowledged, with any reliable size measured
        /// from the start of the QUIC stream.
        observed: quic::CommittedEnd,
    },
    /// The session ended before the transport could confirm the operation.
    #[snafu(transparent)]
    Ended {
        /// The stream owner is no longer active.
        source: StreamsEndedError,
    },
    /// The transport failed while awaiting confirmation.
    #[snafu(display("the transport could not confirm the end of the stream"))]
    Stream {
        /// The transport error.
        source: E,
    },
}
// Pending confirmations on a finished direction use its existing slot.
// A reset has no live write endpoint, so only that case uses until_end.
struct Confirmation<'a, S: WebTransportConnection> {
    streams: &'a SessionAddress<S>,
    id: StreamId,
    key: Registration<'a>,
    io: &'a mut Writer<S>,
    awaited: &'a mut bool,
}

impl<S: WebTransportConnection> Confirmation<'_, S> {
    fn poll_committed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<quic::CommittedEnd, <Writer<S> as Committed>::Error>> {
        *self.awaited = true;
        self.io.poll_committed(cx)
    }
}

impl<S: WebTransportConnection> Drop for Confirmation<'_, S> {
    fn drop(&mut self) {
        if mem::take(self.awaited) {
            let _ = without_waker(self.io);
        }
        let Some(key) = self.key.take() else { return };
        let _ = self.streams.on(|b| {
            if let Some(Sending { end, .. }) =
                b.live.writes.get_mut(&self.id).and_then(Option::as_mut)
            {
                // This future borrows the only WT writer exclusively.
                end.waits_no_more(&mut b.live.wakes);
            } else {
                b.live.until_end.forget(Some(key));
            }
        });
    }
}

/// The application writer of a WebTransport data stream. Dropping it
/// before [`finish`](Self::finish) or [`reset_at`](Self::reset_at) requests
/// a reset with application code zero. Only draft-17 retains the header.
#[must_use = "dropping this end abandons the unfinished stream direction"]
pub struct Send<S: WebTransportConnection> {
    pub(super) streams: SessionAddress<S>,
    pub(super) io: Writer<S>,
    pub(super) head: VarInt,
    pub(super) phase: SendPhase,
    /// The end asked for while the header was not whole.
    pub(super) asked: Option<Ending>,
    /// Whether the layer can have the waker of a wait for the acknowledgement.
    pub(super) awaited: bool,
}

/// The result of a wait for the acknowledgement, without a waker for the layer
/// to keep. It drops the one it has. Not inside the connection, for that.
fn without_waker<W: Committed>(writer: &mut W) -> Poll<Result<quic::CommittedEnd, W::Error>> {
    writer.poll_committed(&mut Context::from_waker(Waker::noop()))
}

/// Has an operation of the application go after the end of the stream that
/// follows its header. Once the header is done, the driver ends the stream when
/// nothing borrows the connection. An operation can come before that, and then
/// ends the stream itself. Not inside the connection: the layer can wake a task
/// at once.
pub(super) fn catch_up<W: SendStream + ResetStreamAt>(
    header: HeaderState,
    asked: &mut Option<Ending>,
    writer: &mut W,
) {
    let ending = match header {
        HeaderState::Waits => return,
        HeaderState::Whole => asked.take(),
        HeaderState::Refused => {
            *asked = None;
            Some(Ending::Abandon)
        }
    };
    if let Some(ending) = ending {
        ending.end(writer);
    }
}

impl<S: WebTransportConnection> Unpin for Send<S> {}
family_receiver!(impl [S:WebTransportConnection] for Send<S>);
impl<S: WebTransportConnection> Send<S> {
    /// The QUIC stream identifier.
    pub fn id(&self) -> StreamId {
        self.io.stream_id()
    }
    /// Wait for QUIC to confirm the requested FIN or reset.
    /// This does not imply that the peer application consumed the bytes.
    /// Cancelling this wait leaves the writer and the requested end intact.
    ///
    /// # Errors
    ///
    /// [`AwaitCommitError`] distinguishes an open direction, an unexpected
    /// end, a terminated session and an error from the transport.
    ///
    /// The last two do not mean that the peer lacks the data. If the connection
    /// ended before anything waited for the confirmation, the transport may no
    /// longer know that the peer had confirmed it.
    pub async fn all_data_committed(
        &mut self,
    ) -> Result<Commitment, AwaitCommitError<<Writer<S> as Committed>::Error>> {
        if self.phase == SendPhase::Open {
            return Err(AwaitCommitError::StillOpen);
        }
        let id = self.id();
        let mut ticket = Ticket::default();
        let mut waiting = Confirmation {
            streams: &self.streams,
            id,
            key: Registration::new(&mut ticket),
            io: &mut self.io,
            awaited: &mut self.awaited,
        };
        let observed = poll_fn(|cx| {
            crate::relay::poll_registered(cx, |cx, owner| {
                // The driver ends a direction whose header is not whole after it,
                // and wakes this task then. The transport has nothing to confirm
                // before.
                let header = self.streams.on(|b| {
                    let header = b.live.header_state(id);
                    if header != HeaderState::Waits {
                        return header;
                    }
                    if let Some(Sending { end, .. }) =
                        b.live.writes.get_mut(&id).and_then(Option::as_mut)
                    {
                        let _ = end.observe(owner, Poll::<()>::Pending, &mut b.live.wakes);
                        waiting.key.arm();
                    }
                    header
                });
                // Outside the connection: a waker can be dropped at once.
                let status = match header {
                    Ok(HeaderState::Waits) => return Poll::Pending,
                    Ok(header) => {
                        catch_up(header, &mut self.asked, waiting.io);
                        waiting.poll_committed(cx)
                    }
                    // The result of a session that ended may be there already. If
                    // not, this ends all the same, and the transport must not wake
                    // the task later.
                    Err(_) => without_waker(waiting.io),
                };
                *waiting.awaited = header.is_ok() && status.is_pending();
                let ready = if status.is_ready() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                };
                let live = self.streams.on(|b| {
                    if let Some(Sending { end, .. }) =
                        b.live.writes.get_mut(&id).and_then(Option::as_mut)
                    {
                        if end.observe(owner, ready, &mut b.live.wakes).is_ready() {
                            waiting.key.take();
                            b.live.remove_write(id);
                        } else {
                            waiting.key.arm();
                        }
                    } else if ready.is_ready() {
                        // An explicit reset needs no session-owned QUIC endpoint.
                        b.live.until_end.forget(waiting.key.take());
                    } else {
                        b.live.until_end.wait(&mut waiting.key, owner.waker());
                    }
                });
                match (status, live) {
                    // Retain a completed result if the session ended before the
                    // task got scheduled. A different end cannot confirm a FIN.
                    (Poll::Ready(Ok(observed)), _) => Poll::Ready(Ok(observed)),
                    (_, Err(source)) => {
                        if mem::take(waiting.awaited) {
                            // The session ended just now.
                            let _ = without_waker(waiting.io);
                        }
                        Poll::Ready(Err(AwaitCommitError::Ended { source }))
                    }
                    (Poll::Ready(Err(source)), Ok(())) => {
                        Poll::Ready(Err(AwaitCommitError::Stream { source }))
                    }
                    (Poll::Pending, Ok(())) => Poll::Pending,
                }
            })
        })
        .await?;
        match (self.phase, observed) {
            (SendPhase::Finished, quic::CommittedEnd::Fin) => Ok(Commitment::Fin),
            (
                SendPhase::Reset,
                quic::CommittedEnd::Reset {
                    code,
                    reliable_size,
                },
            ) => {
                let Some(code) = StreamErrorCode::of(code) else {
                    return Err(AwaitCommitError::Replaced { observed });
                };
                let Some(offset) = reliable_size.checked_sub(self.head) else {
                    return Err(AwaitCommitError::Replaced { observed });
                };
                Ok(Commitment::Reset { code, offset })
            }
            _ => Err(AwaitCommitError::Replaced { observed }),
        }
    }
    /// Ask QUIC to finish the sending direction. The driver can keep
    /// observing this FIN if the application drops the writer.
    ///
    /// The FIN follows the stream header if QUIC has yet to take all of it.
    /// Until then a repeated call, or one after [`reset_at`](Self::reset_at),
    /// has no effect.
    ///
    /// # Errors
    ///
    /// [`StreamError`] if the session ended or the stream could not finish.
    pub fn finish(&mut self) -> Result<(), StreamError<quic::SendError<Layer<S>>>> {
        let id = self.id();
        let header = self.streams.on(|b| {
            if let Some(heading) = b.live.headings.get_mut(id) {
                heading.finish();
                if self.phase == SendPhase::Open {
                    b.live.waits_no_more(id);
                }
            }
            b.live.header_state(id)
        })?;
        if header == HeaderState::Waits {
            if self.phase == SendPhase::Open {
                self.phase = SendPhase::Finished;
                self.asked = Some(Ending::Finish);
            }
            return Ok(());
        }
        // Outside the connection: the layer can wake a task at once. If that
        // task panics, the stream has ended all the same.
        catch_up(header, &mut self.asked, &mut self.io);
        let before = mem::replace(&mut self.phase, SendPhase::Finished);
        let finished = self.io.finish();
        if finished.is_err() {
            self.phase = before;
        }
        let live = self.streams.on(|b| {
            if finished.is_ok() {
                b.live.waits_no_more(id);
            }
        });
        if let Err(source) = finished {
            // The session can have ended, and reset the stream, meanwhile.
            live?;
            return Err(StreamError::classify(source, Writer::<S>::stop_code));
        }
        Ok(())
    }
    /// Draft-02/07 sessions only accept offset zero and send a plain reset.
    /// Otherwise reset with this application code while retaining the first
    /// `offset` application bytes. The writer adds the size of any
    /// WebTransport header sent in this direction.
    ///
    /// The reset follows the stream header if QUIC has yet to take all of it.
    /// Until then it replaces an end asked for before.
    ///
    /// # Errors
    ///
    /// [`ResetError`] if the session ended, the resulting reliable size
    /// overflows or is past what was written, or QUIC refuses the reset.
    /// A nonzero draft-02/07 offset returns [`ResetError::UnsupportedOffset`].
    pub fn reset_at(
        &mut self,
        code: StreamErrorCode,
        offset: VarInt,
    ) -> Result<(), ResetError<quic::ResetError<Layer<S>>>> {
        if self.streams.resets == StreamResets::Plain && offset != VarInt::ZERO {
            return Err(ResetError::UnsupportedOffset);
        }
        let reliable =
            VarInt::new(self.head.get() + offset.get()).map_err(|_| ResetError::Offset)?;
        let id = self.id();
        let header = self.streams.on(|b| {
            if let Some(heading) = b.live.headings.get_mut(id) {
                if offset > VarInt::ZERO {
                    return Err(ResetError::Unwritten);
                }
                heading.reset(code.http_code());
                b.live.waits_no_more(id);
            }
            Ok(b.live.header_state(id))
        })??;
        if header == HeaderState::Waits {
            self.phase = SendPhase::Reset;
            self.asked = Some(Ending::Reset(
                code.http_code(),
                self.streams.resets.prefix(reliable),
            ));
            return Ok(());
        }
        // As for a finish.
        catch_up(header, &mut self.asked, &mut self.io);
        let before = mem::replace(&mut self.phase, SendPhase::Reset);
        let reset = match self.streams.resets {
            StreamResets::Reliable => self.io.reset_stream_at(code.http_code(), reliable),
            StreamResets::Plain => {
                self.io.reset(code.http_code());
                Ok(())
            }
        };
        if reset.is_err() {
            self.phase = before;
        }
        let live = self.streams.on(|b| {
            if reset.is_ok() {
                b.live.remove_write(id);
            }
        });
        if let Err(source) = reset {
            // The session can have ended, and reset the stream, meanwhile.
            live?;
            return Err(ResetError::Stream { source });
        }
        Ok(())
    }
}
pub(super) type WriteFamily<S> = <Writer<S> as Receiver>::Family;
pub(super) type WriteFailure<S, O> = <WriteFamily<S> as Write<O>>::Error;

impl<S: WebTransportConnection, O> Write<O> for Send<S>
where
    WriteFamily<S>: Write<O>,
    Writer<S>: PeerStopCode<WriteFailure<S, O>>,
{
    type Error = StreamError<WriteFailure<S, O>>;
    type Report = <WriteFamily<S> as Write<O>>::Report;
    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &O,
    ) -> Poll<WriteResult<Self, O>>
    where
        Self: 'v,
    {
        let wanted = input.remaining();
        host.get_pin_mut().get_mut().with_write(
            cx,
            wanted,
            wanted == 0,
            |r: &Option<nitori_io::WriteSegment<_>>| r.as_ref().map_or(0, |seg| seg.count.get()),
            |io, cx, grant| {
                let view = Pin::new(io).view();
                <WriteFamily<S> as Write<O>>::poll_write(
                    core::pin::pin!(view),
                    cx,
                    &mut input.take(grant),
                    options,
                )
            },
        )
    }
}

/// The driver is behind this in ending a stream whose header was not whole, and
/// ends it as asked for before.
impl<S: WebTransportConnection> Drop for Send<S> {
    fn drop(&mut self) {
        if self.awaited {
            // Has the layer drop the waker now. It would else wake a task that
            // waits no more, or drop it when the driver takes over, inside the
            // connection.
            let _ = without_waker(&mut self.io);
        }
        let id = self.id();
        let sending = self.streams.on(|b| {
            if let Some(heading) = b.live.headings.get_mut(id) {
                heading.let_go();
                b.live.remove_write(id);
                return None;
            }
            // It is still there after a reset whose task panicked.
            let sending = b.live.remove_write(id)?;
            if sending.refused || self.phase == SendPhase::Reset {
                return None;
            }
            if self.phase == SendPhase::Open {
                return Some(sending);
            }
            let observer = confirmed::Observer::new(sending.end.quic, sending.prefix);
            b.live.detached.push(id, observer);
            b.live.wake_driver();
            None
        });
        if let Ok(Some(Sending {
            mut end,
            prefix: head,
            ..
        })) = sending
        {
            // A STOP can have caused QUIC to reset already, including
            // with a different code. Either way the app has let go.
            Ending::Reset(StreamErrorCode::new(0).http_code(), head).end(&mut end.quic);
        }
    }
}
