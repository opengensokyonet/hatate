//! What the capsules of the CONNECT stream say, as the session reads them
//! ([`SessionReader::next_event`], [`SessionEvent`]).
use core::{
    fmt,
    future::poll_fn,
    ops::ControlFlow,
    pin::{Pin, pin},
    str::Utf8Error,
    task::{Context, Poll, ready},
};

#[cfg(doc)]
use hatate_connection::DataStreamReader;
use hatate_connection::{ContentSource, NextDataFrame, ReadRequestStreamError, RequestStreamRole};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::{Capsule, CapsuleHeader, CapsulePayload, CapsuleType};
use iku_web_transport::{
    ApplicationErrorMessageTooLongError, CloseSessionHeader, CloseSessionHeaderError, DrainSession,
    ReadCloseSessionExt as _,
};
use nitori_call::{
    CallSlot, Direct, DirectView, Emitter, LentAccess as _, LentCall, LentSlot, Operation,
    Segmented, Start,
};
use nitori_codec::{DecodeFrom, Poisonable, Whole};
#[cfg(doc)]
use nitori_io::prelude::*;
use nitori_io::{
    AtEnd as _, AtEndExt as _,
    adapters::{Joined, SegmentJoin},
};
use sakuya_var_int::VarInt;
use snafu::Snafu;

use super::{
    MetadataOf, ReceiveErrorOf, SessionCapsuleType, SessionReader, TerminatedSessionError,
    running::{Life, Outcome, ReadTurn, Task, Work},
};
use crate::SessionStorage;
mod value;
use crate::connection::WebTransportConnection;
pub use value::{CapsuleValue, ReadCapsuleValueError};

mod failure;
mod received_close;

use failure::Failure;
pub use received_close::ReceivedClose;

/// What the capsules of the CONNECT stream of an established [`super::Session`]
/// say ([`SessionReader::next_event`]).
pub enum SessionEvent<
    'a,
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: SessionStorage<S, R>,
> {
    /// The peer closed the session ([draft §6]). [`ReceivedClose`] distinguishes
    /// WT_CLOSE_SESSION from a FIN without a close capsule.
    ///
    /// The session is terminated as soon as it read the capsule: the
    /// connection no longer keeps it, and its HTTP datagrams are no longer
    /// sent. It finished its side of the stream in response (a stream that
    /// the peer stopped is reset instead), and does not stop the peer from
    /// sending. The event comes once the peer finished its side too: nothing
    /// may follow the capsule, and the session reads on until the end of
    /// the stream to check that nothing does. Something that comes makes
    /// the stream malformed: the session stops the peer from sending on it
    /// with H3_MESSAGE_ERROR, and resets its own side with it unless it
    /// finished it already, and gives the event all the same. A peer that
    /// leaves its side open keeps the event waiting, as one that sends
    /// nothing does.
    ///
    /// The resident driver checks the tail even when the application is
    /// not waiting for an event. A completed close remains available once
    /// after the driver ends. If the tail check fails, the reader instead
    /// receives [`NextEventError::Read`]. The cause is still
    /// [`PeerClosed`](super::SessionEnd::PeerClosed).
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    #[doc(alias = "WT_CLOSE_SESSION")]
    Closed(ReceivedClose<MetadataOf<S>>),
    /// The peer sent a WT_DRAIN_SESSION capsule ([draft §4.7]): it asks the
    /// application to end the session as soon as it can. The session goes
    /// on as before. The header retains both fields with their widths and
    /// metadata. The value is empty.
    ///
    /// [draft §4.7]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.7
    #[doc(alias = "WT_DRAIN_SESSION")]
    DrainRequested(CapsuleHeader<CapsuleType, MetadataOf<S>>),
    /// A capsule outside this session's vocabulary. Its type can still be
    /// known to the application or another version of HTTP. Interpret its
    /// original header and read its bounded payload as needed, then drop it.
    ///
    /// The capsules of flow control ([draft §5.6]: WT_MAX_DATA,
    /// WT_MAX_STREAMS, WT_DATA_BLOCKED and WT_STREAMS_BLOCKED) are not given:
    /// the driver processes them internally when enabled and otherwise
    /// ignores them ([draft §5.1]). Nor are WT_MAX_STREAM_DATA and
    /// WT_STREAM_DATA_BLOCKED, which are prohibited
    /// ([`NextEventError::MaxStreamDataProhibited`],
    /// [`NextEventError::StreamDataBlockedProhibited`]).
    ///
    /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
    /// [draft §5.6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.6
    UninterpretedCapsuleReceived(UninterpretedCapsule<'a, S, R, Y>),
}

/// An application capsule with both original fields and the right to
/// read just this value from the session. Change the type representation
/// with `Capsule::try_into_type` without giving up that right.
pub type UninterpretedCapsule<'a, S, R, Y> =
    Capsule<CapsuleType, CapsuleValue<'a, S, R, Y>, MetadataOf<S>>;

impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>> fmt::Debug
    for SessionEvent<'_, S, R, Y>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed(close) => f.debug_tuple("Closed").field(close).finish(),
            Self::DrainRequested(header) => f
                .debug_tuple("DrainRequested")
                .field(&header.without_metadata())
                .finish(),
            Self::UninterpretedCapsuleReceived(capsule) => f
                .debug_tuple("UninterpretedCapsuleReceived")
                .field(&capsule.header.without_metadata())
                .field(&capsule.payload)
                .finish(),
        }
    }
}

/// Why [`SessionReader::next_event`] gave no event. `E` is the failure of the
/// layer's receiving end of the CONNECT stream.
///
/// A variant that says the session reset the stream: the session reset its
/// side of the CONNECT stream and stopped the peer from sending on it, with
/// H3_MESSAGE_ERROR ([draft §6], RFC 9297 §3.3), and is terminated.
///
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum NextEventError<E> {
    /// The peer violated draft §5. CONNECT was reset with WT_FLOW_CONTROL_ERROR.
    #[snafu(display("session flow control violation"))]
    FlowControl {
        /// The rule that was violated.
        source: crate::FlowControlError,
    },
    /// The payload did not contain exactly one variable-length integer: the
    /// session reset the stream.
    #[snafu(display("invalid flow control capsule length"))]
    FlowControlLength,
    /// The session already ended.
    #[snafu(display("the session reads no capsules"))]
    Inactive {
        /// How it ended.
        source: TerminatedSessionError,
    },
    /// Reading the data stream of the CONNECT stream failed, as
    /// [`DataStreamReader`] fails, the peer resetting the stream included:
    /// the session reset its side of the stream and stopped the peer from
    /// sending on it with WT_SESSION_GONE, and is terminated.
    #[snafu(display("could not read the CONNECT stream"))]
    Read {
        /// Why.
        source: ReadRequestStreamError<E>,
    },
    /// The CONNECT stream ended inside a capsule ([RFC 9297 §3.3]): the
    /// session reset the stream.
    ///
    /// [RFC 9297 §3.3]: https://www.rfc-editor.org/rfc/rfc9297.html#section-3.3
    #[snafu(display("the CONNECT stream ended inside a capsule"))]
    Truncated,
    /// A WT_CLOSE_SESSION capsule is shorter than its Application Error
    /// Code: the session reset the stream.
    #[snafu(display("a WT_CLOSE_SESSION capsule is shorter than its application error code"))]
    CloseSessionTooShort,
    /// The Application Error Message of a WT_CLOSE_SESSION capsule is
    /// longer than 1024 bytes ([draft §6]): the session reset the stream.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    #[snafu(display("the application error message of a WT_CLOSE_SESSION capsule is too long"))]
    CloseMessageTooLong {
        /// How long it is.
        source: ApplicationErrorMessageTooLongError,
    },
    /// The Application Error Message of a WT_CLOSE_SESSION capsule is not
    /// UTF-8 ([draft §6]): the session reset the stream.
    ///
    /// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
    #[snafu(display("the application error message of a WT_CLOSE_SESSION capsule is not UTF-8"))]
    CloseMessageNotUtf8 {
        /// Where the text stops being UTF-8.
        source: Utf8Error,
    },
    /// A WT_DRAIN_SESSION capsule has a value ([draft §4.7]): the session
    /// reset the stream.
    ///
    /// [draft §4.7]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.7
    #[snafu(display("a WT_DRAIN_SESSION capsule is not empty"))]
    DrainSessionNotEmpty,
    /// A WT_MAX_STREAM_DATA capsule came, which WebTransport over HTTP/3
    /// prohibits ([draft §5.4]): it is a session error, for which the draft
    /// defines no code, and the session reset the stream with
    /// H3_MESSAGE_ERROR.
    ///
    /// [draft §5.4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.4
    #[doc(alias = "WT_MAX_STREAM_DATA")]
    #[snafu(display("a WT_MAX_STREAM_DATA capsule came, which is prohibited"))]
    MaxStreamDataProhibited,
    /// A WT_STREAM_DATA_BLOCKED capsule came, which WebTransport over
    /// HTTP/3 prohibits ([draft §5.4]): it is a session error, for which
    /// the draft defines no code, and the session reset the stream with
    /// H3_MESSAGE_ERROR.
    ///
    /// [draft §5.4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.4
    #[doc(alias = "WT_STREAM_DATA_BLOCKED")]
    #[snafu(display("a WT_STREAM_DATA_BLOCKED capsule came, which is prohibited"))]
    StreamDataBlockedProhibited,
}

type Body<S, R> = Joined<ContentSource<S, R>>;
type Sources<S, R> = (Body<S, R>, Direct<VarInt>);
pin_project_lite::pin_project! {
    /// Only the resident call pins the decoder and the next DATA frame.
    pub(super) struct Progress<S: WebTransportConnection, R: RequestStreamRole> {
        #[pin]
        next: CallSlot<ContentSource<S, R>, NextDataFrame>,
        #[pin]
        events: LentCall<Sources<S, R>, ReadEvents>,
    }
}
impl<S: WebTransportConnection, R: RequestStreamRole> Progress<S, R> {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            next: CallSlot::new(),
            events: LentCall::new(ReadEvents(enabled)),
        }
    }
}
struct ReadEvents(bool);

/// A close takes effect before the operation waits for FIN. The close
/// itself stays in the operation until the stream ends or data follows.
enum Notice<M> {
    Update(crate::flow::Update),
    DrainRequested(CapsuleHeader<CapsuleType, M>),
    Uninterpreted(CapsuleHeader<CapsuleType, M>),
    CloseReceived,
}

enum End<M> {
    AtEnd(ReceivedClose<M>),
    TrailingData(ReceivedClose<M>),
}

impl<S: WebTransportConnection, R: RequestStreamRole> Operation<Sources<S, R>> for ReadEvents {
    type Output = Result<End<MetadataOf<S>>, Failure<ReceiveErrorOf<S>>>;
    type Yield = Notice<MetadataOf<S>>;
}

type Slots<'s, S, R> = (LentSlot<'s, Body<S, R>>, LentSlot<'s, Direct<VarInt>>);

impl<'s, S: WebTransportConnection, R: RequestStreamRole> Start<'s, Slots<'s, S, R>>
    for ReadEvents
{
    type Fut = impl Future<Output = <Self as Operation<Sources<S, R>>>::Output>;

    fn start(
        self,
        (io, mut unread): Slots<'s, S, R>,
        mut out: Emitter<'s, Notice<MetadataOf<S>>>,
    ) -> Self::Fut {
        async move {
            let mut io = Poisonable::new(io);
            while !io.get_mut().at_end().await.map_err(Failure::Read)? {
                let Whole(header) =
                    Whole::<CapsuleHeader<CapsuleType, MetadataOf<S>>>::decode_from(&mut io)
                        .await?;
                use SessionCapsuleType as Type;
                match Type::of(header.capsule_type()) {
                    Some(Type::FlowControl) if self.0 => {
                        use iku_web_transport::{
                            DataBlocked, DecodeMaximumStreamsError, MaxData, MaxStreams,
                            StreamsBlocked, WebTransportCapsuleType as Kind,
                        };
                        let kind = Kind::from_capsule_type(header.capsule_type()).unwrap();
                        let mut payload = CapsulePayload::new(io.get_mut(), header.length());
                        let result = match kind {
                            Kind::MaxData => MaxData::<MetadataOf<S>>::decode_from(&mut payload)
                                .await
                                .map(|v| v.maximum_data()),
                            Kind::DataBlocked => {
                                DataBlocked::<MetadataOf<S>>::decode_from(&mut payload)
                                    .await
                                    .map(|v| v.maximum_data())
                            }
                            _ => {
                                let count = if matches!(
                                    kind,
                                    Kind::MaxStreamsUnidirectional | Kind::MaxStreamsBidirectional
                                ) {
                                    MaxStreams::<MetadataOf<S>>::decode_from(&mut payload)
                                        .await
                                        .map(|v| v.maximum_streams())
                                } else {
                                    StreamsBlocked::<MetadataOf<S>>::decode_from(&mut payload)
                                        .await
                                        .map(|v| v.maximum_streams())
                                };
                                match count {
                                    Ok(n) => Ok(n.into()),
                                    Err(DecodeMaximumStreamsError::TooMany { source }) => {
                                        Ok(source.value())
                                    }
                                    Err(DecodeMaximumStreamsError::Read { source }) => Err(source),
                                }
                            }
                        };
                        let value = match result {
                            Ok(v) if payload.remaining() == VarInt::ZERO => v,
                            Err(sakuya_var_int::stream::ReadVarIntError::Receiver {
                                source,
                                ..
                            }) => return Err(source.into()),
                            _ => return Err(Failure::Malformed(NextEventError::FlowControlLength)),
                        };
                        out.emit(Notice::Update(crate::flow::Update { kind, value }))
                            .await;
                    }
                    Some(Type::FlowControl) => {
                        CapsulePayload::new(io.get_mut(), header.length())
                            .finish()
                            .await?;
                    }
                    Some(Type::MaxStreamData) => {
                        return Err(Failure::Malformed(NextEventError::MaxStreamDataProhibited));
                    }
                    Some(Type::StreamDataBlocked) => {
                        return Err(Failure::Malformed(
                            NextEventError::StreamDataBlockedProhibited,
                        ));
                    }
                    Some(Type::CloseSession) => {
                        let length = header.length();
                        let header = CloseSessionHeader::new(header).map_err(|error| {
                            Failure::Malformed(match error {
                                CloseSessionHeaderError::TooShort { .. } => {
                                    NextEventError::CloseSessionTooShort
                                }
                                CloseSessionHeaderError::MessageTooLong { source } => {
                                    NextEventError::CloseMessageTooLong { source }
                                }
                                CloseSessionHeaderError::NotCloseSession { .. } => {
                                    unreachable!("the type was matched above")
                                }
                            })
                        })?;
                        let value = CapsulePayload::new(io.get_mut(), length)
                            .read_close_session(header.without_metadata())
                            .await?;
                        let close = ReceivedClose::Capsule { header, value };
                        out.emit(Notice::CloseReceived).await;
                        return Ok(if io.get_mut().at_end().await.map_err(Failure::Read)? {
                            End::AtEnd(close)
                        } else {
                            End::TrailingData(close)
                        });
                    }
                    Some(Type::DrainSession) => {
                        if DrainSession::from_header(header.without_metadata()).is_err() {
                            return Err(Failure::Malformed(NextEventError::DrainSessionNotEmpty));
                        }
                        out.emit(Notice::DrainRequested(header)).await;
                    }
                    None => {
                        out.emit(Notice::Uninterpreted(header)).await;
                        // The application released its limited view. From here
                        // the skip owns its progress, even across cancelled waits.
                        let left = unread
                            .with(|view| core::mem::take(view.into_pin().get_pin_mut().get_mut()));
                        // The application already consumed the prefix on this IO.
                        CapsulePayload::new(io.get_mut(), left).finish().await?;
                    }
                }
            }
            Ok(End::AtEnd(ReceivedClose::Fin))
        }
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> Work<S, R> {
    /// Drive the decoder up to an application decision, not past it.
    /// A pending DATA header remains in the same slot even if the reader
    /// finishes early while waiting for it.
    pub(super) fn progress(
        &mut self,
        progress: Pin<&mut Progress<S, R>>,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        if matches!(self.life, Life::Done(_)) {
            if self.polling() {
                self.waits.wait(Task::Resident, cx.waker());
                return Poll::Pending;
            }
            return Poll::Ready(());
        }
        self.waits.wait(Task::Resident, cx.waker());
        if matches!(self.life, Life::LocalClose) {
            return Poll::Pending;
        }
        let mut progress = progress.project();
        match &mut self.read {
            ReadTurn::Offered(_) | ReadTurn::Drain(_) => return Poll::Pending,
            ReadTurn::Taken => {
                if self.waits.waits(Task::AdvanceData) {
                    debug_assert_ne!(self.unread, VarInt::ZERO);
                    let mut content = self.reader.content();
                    let mut view = Pin::new(&mut content);
                    // poll_ready skips empty DATA and can also finish at FIN.
                    // The application still needs bytes from this capsule.
                    let end = match ready!(ContentSource::<S, R>::poll_ready(
                        progress.next,
                        view.as_mut(),
                        cx,
                    )) {
                        Ok(()) => ready!(ContentSource::<S, R>::poll_at_end(view, cx)),
                        Err(source) => Err(source),
                    };
                    match end {
                        Ok(false) => self.waits.wake(Task::AdvanceData),
                        Ok(true) => {
                            self.interrupt(
                                Outcome::Failure(NextEventError::Truncated),
                                ErrorCode::H3_MESSAGE_ERROR,
                            );
                            return Poll::Ready(());
                        }
                        Err(source) => {
                            self.interrupt(
                                Outcome::Failure(NextEventError::Read { source }),
                                WT_SESSION_GONE,
                            );
                            return Poll::Ready(());
                        }
                    }
                }
                return Poll::Pending;
            }
            ReadTurn::Driver => {}
        }
        loop {
            let result = {
                let mut body = pin!(SegmentJoin::borrowing(
                    self.reader.content(),
                    progress.next.as_mut()
                ));
                progress.events.as_mut().poll_with_views(
                    (body.as_mut(), pin!(DirectView(Pin::new(&mut self.unread)))),
                    cx,
                )
            };
            match result {
                Poll::Pending => {
                    self.waits.replaced_in_layer();
                    if matches!(self.life, Life::PeerClose) {
                        self.writer.finish_later();
                    }
                    return Poll::Pending;
                }
                Poll::Ready(ControlFlow::Continue(Notice::Update(update))) => {
                    if let Err(source) = self.update_credit(update) {
                        self.violation(source);
                        return Poll::Ready(());
                    }
                }
                Poll::Ready(ControlFlow::Continue(Notice::Uninterpreted(header))) => {
                    self.unread = header.length();
                    if self.skip {
                        continue;
                    }
                    self.read = ReadTurn::Offered(header);
                    self.waits.wake(Task::Reading);
                    return Poll::Pending;
                }
                Poll::Ready(ControlFlow::Continue(Notice::DrainRequested(header))) => {
                    if self.skip {
                        continue;
                    }
                    self.read = ReadTurn::Drain(header);
                    self.waits.wake(Task::Reading);
                    return Poll::Pending;
                }
                Poll::Ready(ControlFlow::Continue(Notice::CloseReceived)) => {
                    self.close_directions();
                    self.life = Life::PeerClose;
                    self.waits.wake(Task::Writing);
                }
                Poll::Ready(ControlFlow::Break(end)) => {
                    match end {
                        Ok(End::AtEnd(close)) => {
                            self.close_directions();
                            self.writer.finish_later();
                            self.done(Outcome::PeerClose(Ok(close)));
                        }
                        Ok(End::TrailingData(close)) => self
                            .interrupt(Outcome::PeerClose(Ok(close)), ErrorCode::H3_MESSAGE_ERROR),
                        Err(Failure::Read(source)) if matches!(self.life, Life::PeerClose) => {
                            self.interrupt(Outcome::PeerClose(Err(source)), WT_SESSION_GONE)
                        }
                        Err(Failure::Read(source)) => self.interrupt(
                            Outcome::Failure(NextEventError::Read { source }),
                            WT_SESSION_GONE,
                        ),
                        Err(Failure::Malformed(error)) => {
                            self.interrupt(Outcome::Failure(error), ErrorCode::H3_MESSAGE_ERROR)
                        }
                    }
                    return Poll::Ready(());
                }
            }
        }
    }
}

enum Handoff<M> {
    Value(CapsuleHeader<CapsuleType, M>),
    Drain(CapsuleHeader<CapsuleType, M>),
    Closed(ReceivedClose<M>),
}

struct Waiting<
    'a,
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: SessionStorage<S, R>,
>(&'a SessionReader<S, R, Y>);
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>> Drop
    for Waiting<'_, S, R, Y>
{
    fn drop(&mut self) {
        let _ = self.0.0.visit_only(|work| {
            work.waits.forget(Task::Reading);
        });
    }
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Y: SessionStorage<S, R>>
    SessionReader<S, R, Y>
{
    /// Waits for the next handoff from the resident session driver.
    /// Until it returns, dropping this future cancels just the wait. Once
    /// a value has been handed over, drop it to skip the remainder. A drain is complete upon delivery.
    ///
    /// # Errors
    ///
    /// Returns a failure of the CONNECT stream once, then the session's
    /// termination reason. The same applies to a peer close after its
    /// details have been delivered once.
    pub async fn next_event(
        &mut self,
    ) -> Result<SessionEvent<'_, S, R, Y>, NextEventError<ReceiveErrorOf<S>>> {
        let wait = Waiting(&*self);
        let handoff = poll_fn(|cx| {
            let mut task = Some(cx.waker().clone());
            wait.0.0.read_only(
                |work| {
                    if work.automatic && matches!(work.life, Life::LocalClose) {
                        return Poll::Ready(Err(NextEventError::Inactive {
                            source: TerminatedSessionError {
                                end: super::SessionEnd::LocallyClosed,
                            },
                        }));
                    }
                    if work.end().is_some() {
                        // A closing write or flow control violation is already
                        // terminal for new handoffs. Its final cause and a peer
                        // close's details may still need the active poll, the
                        // driver's flow check, or the peer FIN to complete.
                        work.waits
                            .wait_owned(Task::Reading, task.take().expect("one wait"));
                        return Poll::Pending;
                    }
                    match core::mem::replace(&mut work.read, ReadTurn::Driver) {
                        ReadTurn::Offered(header) => {
                            work.read = ReadTurn::Taken;
                            Poll::Ready(Ok(Handoff::Value(header)))
                        }
                        ReadTurn::Drain(header) => {
                            work.waits.wake(Task::Resident);
                            Poll::Ready(Ok(Handoff::Drain(header)))
                        }
                        other => {
                            work.read = other;
                            work.waits
                                .wait_owned(Task::Reading, task.take().expect("one wait"));
                            Poll::Pending
                        }
                    }
                },
                |out| {
                    Poll::Ready(match out.take() {
                        Outcome::PeerClose(tail) => tail
                            .map(Handoff::Closed)
                            .map_err(|source| NextEventError::Read { source }),
                        Outcome::Failure(error) => Err(error),
                        Outcome::End(end) => Err(NextEventError::Inactive {
                            source: TerminatedSessionError { end },
                        }),
                    })
                },
            )
        })
        .await?;
        drop(wait);
        Ok(match handoff {
            Handoff::Value(header) => {
                SessionEvent::UninterpretedCapsuleReceived(UninterpretedCapsule {
                    header,
                    payload: CapsuleValue::new(self),
                })
            }
            Handoff::Drain(header) => SessionEvent::DrainRequested(header),
            Handoff::Closed(close) => SessionEvent::Closed(close),
        })
    }
}
