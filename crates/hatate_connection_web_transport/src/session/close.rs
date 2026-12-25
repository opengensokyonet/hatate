//! The capsules the session writes: WT_CLOSE_SESSION, which ends the
//! session ([`SessionWriter::close`]), and WT_DRAIN_SESSION
//! ([`SessionWriter::request_drain`]), each the payload of a DATA frame of its own.
use core::{
    future::poll_fn,
    pin::{Pin, pin},
    task::Poll,
};

use hatate_connection::{
    DataFramesSink, FinishRequestStreamError, RequestStreamRole, RequestStreamWriter,
    WriteRequestStreamError, frame::Data,
};
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::{CapsuleHeader, WriteCapsuleHeaderError, WriteCapsuleHeaderExt as _};
use iku_web_transport::{
    CloseSession, DrainSession, WriteCloseSessionValueError, WriteCloseSessionValueExt as _,
};
use nitori_call::{
    DirectAccess, IntoReceiverAccess, LentCall, LentSlot, Operation, Receiver, ReceiverAccess,
    Start,
};
use nitori_codec::{EncodeOn, Widen};
use nitori_io::{Combine, KnownLen, Write};
use nitori_sync::Synchronization;
use snafu::{ResultExt as _, Snafu};

use super::{
    ConnectWriter, FinishSessionError, InactiveSessionError, SendErrorOf, SessionEnd,
    SessionWriter, TerminatedSessionError, finish_session_error,
    running::{Life, Outcome, Shared, Task, Work},
};
use crate::connection::WebTransportConnection;
use hatate_wire::error_code::ErrorCode;

/// A WT_CLOSE_SESSION capsule, written whole as the payload of one DATA
/// frame.
struct CloseSessionCapsule<'a>(&'a CloseSession);

/// A WT_DRAIN_SESSION capsule, written whole as the payload of one DATA
/// frame: its header, with no value.
struct DrainSessionCapsule;

impl KnownLen for CloseSessionCapsule<'_> {
    type Length = u64;
    fn known_len(&self) -> u64 {
        capsule_len(self.0.header().capsule_header())
    }
}

impl KnownLen for DrainSessionCapsule {
    type Length = u64;
    fn known_len(&self) -> u64 {
        capsule_len(DrainSession::header())
    }
}

impl IntoReceiverAccess for CloseSessionCapsule<'_> {
    type Access = DirectAccess<Self>;
    fn into_receiver_access(self) -> Self::Access {
        DirectAccess(self)
    }
}

impl IntoReceiverAccess for DrainSessionCapsule {
    type Access = DirectAccess<Self>;
    fn into_receiver_access(self) -> Self::Access {
        DirectAccess(self)
    }
}

/// The length of a capsule with `header`: the header and the value.
fn capsule_len(header: CapsuleHeader) -> u64 {
    let header_len =
        header.capsule_type_field().encoded_len() + header.length_field().encoded_len();
    Widen::<u64>::widen(header_len) + header.length().get()
}

/// The header, then the code and the message.
impl<'x, A> EncodeOn<&'x mut A> for CloseSessionCapsule<'_>
where
    A: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = <A::Family as Write<()>>::Report;
    type Error = WriteCloseSessionCapsuleError<<A::Family as Write<()>>::Error>;

    type EncodingOn = impl Future<Output = Result<Self::Output, Self::Error>>;
    fn encode_on(self, io: &'x mut A) -> Self::EncodingOn {
        async move {
            let header = io
                .write_capsule_header(self.0.header().capsule_header())
                .await
                .context(write_close_session_capsule_error::HeaderSnafu)?;
            let value = io
                .write_close_session_value(self.0)
                .await
                .context(write_close_session_capsule_error::ValueSnafu)?;
            Ok(header.combine(value))
        }
    }
}

/// The header alone: the value is empty.
impl<'x, A> EncodeOn<&'x mut A> for DrainSessionCapsule
where
    A: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = <A::Family as Write<()>>::Report;
    type Error = WriteCapsuleHeaderError<<A::Family as Write<()>>::Error>;

    type EncodingOn = impl Future<Output = Result<Self::Output, Self::Error>>;
    fn encode_on(self, io: &'x mut A) -> Self::EncodingOn {
        async move { io.write_capsule_header(DrainSession::header()).await }
    }
}

/// Why a WT_CLOSE_SESSION capsule could not be written as the payload of a
/// DATA frame. `E` is the failure of the sending end of the stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum WriteCloseSessionCapsuleError<E> {
    /// The header could not be written.
    #[snafu(display("could not write the header of the WT_CLOSE_SESSION capsule"))]
    Header {
        /// Why.
        source: WriteCapsuleHeaderError<E>,
    },
    /// The value, the code and the message, could not be written.
    #[snafu(display("could not write the value of the WT_CLOSE_SESSION capsule"))]
    Value {
        /// Why.
        source: WriteCloseSessionValueError<E>,
    },
}

/// Why [`SessionWriter::close`] did not close the session. `W` is the failure of
/// the layer's sending end of the CONNECT stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum CloseSessionError<W> {
    /// The session is not established, or was terminated: it is closed once
    /// at most.
    #[snafu(display("the session writes no capsules"))]
    Inactive {
        /// Which.
        source: InactiveSessionError,
    },
    /// The DATA frame of the WT_CLOSE_SESSION capsule could not be written,
    /// as [`RequestStreamWriter::write_frame`] fails: the session reset the
    /// CONNECT stream and stopped the peer from sending on it with
    /// WT_SESSION_GONE, and is terminated.
    ///
    /// [`RequestStreamWriter::write_frame`]: hatate_connection::RequestStreamWriter::write_frame
    #[snafu(display("could not write the WT_CLOSE_SESSION capsule"))]
    Write {
        /// Why.
        source: WriteRequestStreamError<W, !, WriteCloseSessionCapsuleError<W>>,
    },
    /// The CONNECT stream could not be finished after the WT_CLOSE_SESSION
    /// capsule, and the writer reset it, as
    /// [`RequestStreamWriter::finish`] does: the capsule was written, and
    /// the session is terminated.
    ///
    /// [`RequestStreamWriter::finish`]: hatate_connection::RequestStreamWriter::finish
    #[snafu(display("could not finish the CONNECT stream after WT_CLOSE_SESSION"))]
    Finish {
        /// Why.
        source: FinishRequestStreamError<W>,
    },
}

/// Why [`SessionWriter::request_drain`] did not send WT_DRAIN_SESSION. `W` is the
/// failure of the layer's sending end of the CONNECT stream.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum RequestDrainError<W> {
    /// The session is not established, or was terminated.
    #[snafu(display("the session writes no capsules"))]
    Inactive {
        /// Which.
        source: InactiveSessionError,
    },
    /// The DATA frame of the WT_DRAIN_SESSION capsule could not be written,
    /// as [`RequestStreamWriter::write_frame`] fails: the capsules of the
    /// CONNECT stream are broken off, and the session reset the stream and
    /// stopped the peer from sending on it with WT_SESSION_GONE, and is
    /// terminated.
    ///
    /// [`RequestStreamWriter::write_frame`]: hatate_connection::RequestStreamWriter::write_frame
    #[snafu(display("could not write the WT_DRAIN_SESSION capsule"))]
    Write {
        /// Why.
        source: WriteRequestStreamError<W, !, WriteCapsuleHeaderError<W>>,
    },
}

// A single direction has one owner. While flow control is disabled,
// no automatic writes compete for the boundary. Merely constructing
// the future does not take the turn.
enum Turn<S: WebTransportConnection, R: RequestStreamRole> {
    Waiting,
    BetweenPolls,
    Polling(RequestStreamWriter<S, R>),
}

struct Writing<'a, S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> {
    writer: &'a mut SessionWriter<S, R, Y>,
    turn: Turn<S, R>,
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> Drop
    for Writing<'_, S, R, Y>
{
    fn drop(&mut self) {
        if !matches!(self.turn, Turn::Waiting) {
            let _ = self.writer.0.visit(|work| {
                // On unwind the application may still have the sending end.
                if let Turn::Polling(writer) = core::mem::replace(&mut self.turn, Turn::Waiting) {
                    work.writer.returned(writer);
                }
                work.waits.forget(Task::Writing);
                if matches!(work.life, Life::Live | Life::LocalClose) {
                    work.interrupt(Outcome::End(SessionEnd::WriteCancelled), WT_SESSION_GONE);
                } else {
                    work.waits.wake(Task::Reading);
                    work.waits.wake(Task::Resident);
                }
            });
        }
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> Work<S, R> {
    fn active(&self) -> Result<(), TerminatedSessionError> {
        match self.end() {
            Some(end) => Err(TerminatedSessionError { end }),
            None => Ok(()),
        }
    }

    /// Ends the session, and hands out the sending end to finish it when
    /// nothing borrows the session ([`Finishing`]).
    fn start_finish(&mut self) -> RequestStreamWriter<S, R> {
        self.close_directions();
        self.life = Life::LocalClose;
        self.writer.take_for_poll()
    }

    /// The stream was finished, or reset because it could not be.
    fn finished(&mut self, finished: bool) {
        let (writer, end) = if finished {
            (ConnectWriter::Finished, SessionEnd::LocallyClosed)
        } else {
            (ConnectWriter::Reset, SessionEnd::WriteFailed)
        };
        self.writer = writer;
        // Dropping the driver meanwhile ended the session. This is the last to
        // use its tree, and a reader that waits is woken as the tree is dropped.
        if matches!(self.life, Life::LocalClose) {
            self.reader.stop_later(WT_SESSION_GONE);
            self.done(Outcome::End(end));
        }
    }
}

/// Finishes the CONNECT stream while nothing borrows the session. The QUIC
/// layer may wake a task from the very call that finishes or resets it, and the
/// task uses the session. Dropping this records the result, also when such a
/// task panics.
struct Finishing<'a, S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization>
{
    session: &'a Shared<S, R, Y>,
    finished: bool,
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization> Drop
    for Finishing<'_, S, R, Y>
{
    fn drop(&mut self) {
        let _ = self.session.visit_only(|work| work.finished(self.finished));
    }
}

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: Synchronization>
    SessionWriter<S, R, Y>
{
    /// Finishes the stream with the `writer` of [`Work::start_finish`].
    fn finish_with(
        &mut self,
        writer: RequestStreamWriter<S, R>,
    ) -> Result<(), FinishRequestStreamError<SendErrorOf<S>>> {
        let mut finishing = Finishing {
            session: &self.0,
            finished: false,
        };
        let result = writer.finish();
        finishing.finished = result.is_ok();
        result
    }

    // Hand the sending end out of the tree just for one synchronous poll.
    // The payload's encoder can itself be waiting on the application reader.
    // A concurrent close requests FIN or reset when this loan ends.
    // A payload that closes the session gives the sending end to finish.
    pub(super) async fn send<P, O, E, W>(
        &mut self,
        payload: P,
        close: bool,
        inactive: impl Fn(TerminatedSessionError) -> E,
        write_error: impl Fn(WriteRequestStreamError<SendErrorOf<S>, !, W>) -> E,
    ) -> Result<(O, Option<RequestStreamWriter<S, R>>), E>
    where
        Data<P>: Operation<
                DataFramesSink<S>,
                Output = Result<O, WriteRequestStreamError<SendErrorOf<S>, !, W>>,
                Yield = !,
            > + for<'a> Start<'a, LentSlot<'a, DataFramesSink<S>>>,
    {
        let mut call = pin!(LentCall::<DataFramesSink<S>, _>::new(Data(payload)));
        let mut writing = Writing {
            writer: self,
            turn: Turn::Waiting,
        };
        let result = poll_fn(|cx| {
            let start = writing.writer.0.visit(|work| {
                if matches!(writing.turn, Turn::Waiting) {
                    work.active()?;
                    if close {
                        work.close_directions();
                        work.life = Life::LocalClose;
                    }
                } else if !close || !matches!(work.life, Life::LocalClose) {
                    work.active()?;
                }
                work.waits.wait(Task::Writing, cx.waker());
                Ok::<_, TerminatedSessionError>(work.writer.take_for_poll())
            });
            let writer = start.and_then(core::convert::identity).map_err(&inactive)?;
            writing.turn = Turn::Polling(writer);
            let poll = {
                let Turn::Polling(writer) = &mut writing.turn else {
                    unreachable!("the write just took the sending end")
                };
                let mut sink = writer.data_frame_writer();
                call.as_mut()
                    .poll_return_with_views(pin!(Pin::new(&mut sink).view()), cx)
            };
            let Turn::Polling(writer) = core::mem::replace(&mut writing.turn, Turn::BetweenPolls)
            else {
                unreachable!("only this poll holds the sending end")
            };
            // Return the writing end before propagating either result.
            let returned = writing.writer.0.visit(|work| {
                work.writer.returned(writer);
                if (!close || !matches!(work.life, Life::LocalClose))
                    && let Some(end) = work.end()
                {
                    work.waits.wake(Task::Resident);
                    work.waits.wake(Task::Reading);
                    return Err(inactive(TerminatedSessionError { end }));
                }
                if poll.is_ready() {
                    work.waits.forget(Task::Writing);
                    if matches!(&poll, Poll::Ready(Err(_))) {
                        work.interrupt(Outcome::End(SessionEnd::WriteFailed), WT_SESSION_GONE);
                    } else if close {
                        return Ok(Some(work.start_finish()));
                    }
                }
                Ok(None)
            });
            // The encoder may have read a value from this same session.
            // Preserve its error even when that read also ended the session.
            let sent = poll.map_err(&write_error)?;
            let writer = returned.map_err(&inactive)??;
            sent.map(|sent| Ok((sent, writer)))
        })
        .await;
        writing.turn = Turn::Waiting;
        result
    }

    /// Sends WT_DRAIN_SESSION in one DATA frame. The application keeps
    /// using the session while asking its peer to wind down.
    ///
    /// # Cancellation
    ///
    /// After the writer takes the frame, cancellation terminates the session.
    ///
    /// # Errors
    ///
    /// Returns a termination or the original error writing the capsule.
    #[doc(alias = "WT_DRAIN_SESSION")]
    pub async fn request_drain(&mut self) -> Result<(), RequestDrainError<SendErrorOf<S>>> {
        self.send(
            DrainSessionCapsule,
            false,
            |source| RequestDrainError::Inactive {
                source: source.into(),
            },
            |source| RequestDrainError::Write { source },
        )
        .await
        .map(drop)
    }

    /// Ends the session, writes the close capsule and sends FIN. Datagram
    /// and stream admission ends as soon as the writer takes the close.
    ///
    /// When this returns, the peer may not have received the capsule yet. If the
    /// connection is closed right after, the peer can see the connection end
    /// without the close of the session, its code and its message. Wait first until
    /// [`SessionDriver`](super::SessionDriver) returns, which it does once the peer
    /// closed the CONNECT stream too (draft-ietf-webtrans-http3-17 §6). Give that
    /// wait a timeout: a peer may never close its side.
    ///
    /// # Cancellation
    ///
    /// Abandoning the frame resets CONNECT and requests a stop with
    /// WT_SESSION_GONE even if the first byte is still blocked.
    ///
    /// # Errors
    ///
    /// Returns a termination or the error writing the capsule or FIN.
    #[doc(alias = "WT_CLOSE_SESSION")]
    pub async fn close(
        &mut self,
        close: &CloseSession,
    ) -> Result<(), CloseSessionError<SendErrorOf<S>>> {
        let (_, writer) = self
            .send(
                CloseSessionCapsule(close),
                true,
                |source| CloseSessionError::Inactive {
                    source: source.into(),
                },
                |source| CloseSessionError::Write { source },
            )
            .await?;
        let Some(writer) = writer else {
            unreachable!("a payload that closes the session gives the sending end")
        };
        self.finish_with(writer)
            .context(close_session_error::FinishSnafu)
    }

    /// Ends the session with FIN and no close capsule. As with
    /// [`close`](Self::close), the peer may not have received it yet when this
    /// returns, and [`SessionDriver`](super::SessionDriver) returns once the peer
    /// ended the stream too.
    ///
    /// # Errors
    ///
    /// Fails if the session has already ended or sending FIN failed.
    pub fn finish(&mut self) -> Result<(), FinishSessionError<SendErrorOf<S>>> {
        let writer = self.0.visit(|work| {
            work.active()?;
            Ok::<_, TerminatedSessionError>(work.start_finish())
        })??;
        self.finish_with(writer)
            .context(finish_session_error::FinishSnafu)
    }

    /// Aborts this CONNECT stream in both directions.
    ///
    /// # Errors
    ///
    /// Returns the reason if the session already ended.
    pub fn abort(&mut self, code: ErrorCode) -> Result<(), TerminatedSessionError> {
        self.0.visit(|work| {
            work.active()?;
            work.interrupt(Outcome::End(SessionEnd::Aborted { code }), code);
            Ok(())
        })?
    }
}
