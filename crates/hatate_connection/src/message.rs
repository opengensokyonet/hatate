//! What the ends of a message on a request stream have in common: writing
//! frames to the sending end, reading a field section out of a HEADERS frame,
//! and what a head written to the peer may hold.
use bytes::BytesMut;
use core::{
    future::poll_fn,
    pin::pin,
    task::{Context, Poll},
};
use hatate_wire::error_code::ErrorCode;
use nitori_call::{Receiver, ReceiverAccess};
use nitori_codec::DecodeOn;
use nitori_io::{Read, ReadExt as _};

use crate::{
    ConnectionDriver, DecoderOriginsOf, LayerOf, SharedConnection,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, StreamWriteError},
    head::{DecodeHeadError, Decoded},
    origins::{EntryOf, Reads},
    protocol::StreamSide,
    qpack_table::{DecodeFailure, DecoderTable},
    quic::{FinishSending, ResetStream, SendError, StreamId, StreamIdentity},
    shared::Operate as _,
    state::RequestSendEnd,
    waiting::Waiting,
};

/// Why writing to a sending end failed: `W` is the failure of the layer's
/// sending end ([`SendError`]).
#[derive(Debug)]
pub(crate) enum SendFailure<W> {
    /// An earlier write was dropped before it completed: the end is in the
    /// middle of a frame and is abandoned.
    Abandoned,
    /// The stream cannot be written any more: the peer stopped it, or the
    /// layer ended.
    Stream(W),
}

/// The sending end of a request stream, until it is finished or reset: what
/// is written to it, and what becomes of it when it is dropped.
///
/// A write that is dropped before it completes may have written part of a
/// frame, so the end is abandoned: later writes fail with
/// [`SendFailure::Abandoned`]. An end dropped neither finished nor reset is
/// reset with H3_REQUEST_CANCELLED ([RFC 9114 §4.1.1]), or with
/// H3_DATAGRAM_ERROR when a protocol part aborted the stream for an HTTP
/// datagram and the writer did not see it yet ([RFC 9297 §2]). Dropped,
/// it tells the protocol parts that the sending side closed, whatever became
/// of the stream ([`CloseSideOnDrop`]).
///
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
pub(crate) struct SendEnd<S: SharedConnection> {
    pub(crate) request: crate::request_record::RequestRecord,
    stream: Option<SendStreamOf<S>>,
    state: SendEndState,
    /// Dropped after the stream, which the end resets first if it has it.
    side: CloseSideOnDrop<S>,
}

/// Where the writes of a [`SendEnd`] are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SendEndState {
    /// No write is under way.
    Ready,
    /// A write was begun and has not completed.
    Busy,
    /// The stream was reset for a protocol part ([`SendEnd::abort`]): it is
    /// written no more, and not reset again.
    Aborted(crate::protocol::RequestAbort),
}

/// How the connection ended, if it did, as the error of an operation that
/// read or wrote a stream that failed: the stream failed because of that.
pub(crate) fn connection_ended<S: SharedConnection>(shared: &S) -> Option<ConnectionEndedError> {
    shared
        .operate(|driver| driver.end_mut().cloned())
        .map(|end| ConnectionEndedError { end })
}

/// An error of an operation on a writer that has the variants for a write that
/// was dropped before it completed, and for a stream that a protocol part
/// aborted: the one definition of those failures.
pub(crate) trait Interrupted {
    /// The error of an operation on a writer abandoned by an earlier write.
    fn interrupted() -> Self;
    /// The error of an operation on a writer whose stream was aborted.
    fn aborted(reason: crate::protocol::RequestAbort) -> Self;
}

impl<W> SendFailure<W> {
    /// The error of an operation that wrote, which says the connection ended
    /// if it did: the stream could not be written because of that. If it did
    /// not, the failure of the layer is the source.
    pub(crate) fn into_error<S, E>(self, shared: &S) -> E
    where
        S: SharedConnection,
        E: From<ConnectionEndedError> + From<StreamWriteError<W>> + Interrupted,
    {
        match self {
            Self::Abandoned => E::interrupted(),
            Self::Stream(source) => match connection_ended(shared) {
                Some(ended) => ended.into(),
                None => StreamWriteError { source }.into(),
            },
        }
    }
}

/// The sending end of a request stream of the connection `S`.
pub(crate) type SendStreamOf<S> = RequestSendEnd<<S as SharedConnection>::Composition>;

/// The receiver family of the sending end of a request stream of the
/// connection `S`.
pub(crate) type SendFamily<S> = <SendStreamOf<S> as Receiver>::Family;

/// The failure of writing to the sending end of the layer of the connection
/// `S`.
type SendErrorOf<S> = SendError<LayerOf<<S as SharedConnection>::Choices>>;

impl<S: SharedConnection> SendEnd<S> {
    /// The end of `stream`, a request stream of the connection `shared`.
    pub(crate) fn new(
        stream: SendStreamOf<S>,
        shared: &S,
        request: crate::request_record::RequestRecord,
    ) -> Self {
        let side = CloseSideOnDrop::new(shared, stream.stream_id(), StreamSide::Send);
        Self {
            request,
            stream: Some(stream),
            state: SendEndState::Ready,
            side,
        }
    }

    /// Begins a write: the end is busy until [`complete`](Self::complete) says
    /// the write left no frame half written. A write that is dropped, or that fails inside a frame,
    /// leaves it busy, which abandons the end.
    ///
    /// The writer asks whether the end was [`aborted`](Self::aborted) before
    /// it begins: an aborted end fails as one that is abandoned, which writes
    /// no more either.
    pub(crate) fn begin(&mut self) -> Result<&mut SendStreamOf<S>, SendFailure<SendErrorOf<S>>> {
        if self.state != SendEndState::Ready {
            return Err(SendFailure::Abandoned);
        }
        let stream = self
            .stream
            .as_mut()
            // invariant: the stream is taken by the methods that consume the
            // end, and this is another one.
            .expect("an end that is not consumed has its stream");
        self.state = SendEndState::Busy;
        Ok(stream)
    }

    /// The stream, to write on a write begun with [`begin`](Self::begin) that
    /// has not completed: `None` when no write is under way.
    pub(crate) fn begun(&mut self) -> Option<&mut SendStreamOf<S>> {
        if self.state != SendEndState::Busy {
            return None;
        }
        self.stream.as_mut()
    }

    /// Whether a write was dropped before it completed, or failed inside a
    /// frame: the end writes no more.
    pub(crate) fn abandoned(&self) -> bool {
        self.state == SendEndState::Busy
    }

    /// Why a protocol part has already reset the sending side.
    pub(crate) fn aborted(&self) -> Option<crate::protocol::RequestAbort> {
        match self.state {
            SendEndState::Aborted(reason) => Some(reason),
            SendEndState::Ready | SendEndState::Busy => None,
        }
    }

    /// The write begun with [`begin`](Self::begin) is over, and no frame is
    /// half written.
    pub(crate) fn complete(&mut self) {
        if self.state == SendEndState::Busy {
            self.state = SendEndState::Ready;
        }
    }

    /// Reset just once. Keep the reason for later operations on this end.
    pub(crate) fn abort(&mut self, reason: crate::protocol::RequestAbort) {
        if self.aborted().is_some() {
            return;
        }
        self.state = SendEndState::Aborted(reason);
        if let Some(stream) = self.stream.as_mut() {
            stream.reset(reason.code());
        }
    }

    /// Gives the stream up as it is, which is no longer the end's to reset
    /// when it is dropped, and its side, which is open: `None` if it was
    /// finished or reset.
    pub(crate) fn into_stream(mut self) -> Option<(SendStreamOf<S>, CloseSideOnDrop<S>)> {
        let stream = self.stream.take()?;
        Some((stream, self.side.take()))
    }

    /// Ends what is written: the message is complete, and the end is only to
    /// be dropped, whether this succeeds or not.
    pub(crate) fn finish(&mut self) -> Result<(), SendFailure<SendErrorOf<S>>> {
        if self.state != SendEndState::Ready {
            return Err(SendFailure::Abandoned);
        }
        let stream = self
            .stream
            .as_mut()
            // invariant: the stream is taken by the methods after which the
            // end is only dropped, and this is one of them.
            .expect("an end that is not consumed has its stream");
        match stream.finish() {
            Ok(()) => {
                self.stream = None;
                Ok(())
            }
            // The stream is dropped reset.
            Err(source) => Err(SendFailure::Stream(source)),
        }
    }

    /// Abandons the stream with `code`, unless it was reset already
    /// ([`abort`](Self::abort)).
    pub(crate) fn reset(mut self, code: ErrorCode) {
        if let Some(mut stream) = self.stream.take()
            && !matches!(self.state, SendEndState::Aborted(_))
        {
            stream.reset(code);
        }
    }
}

impl<S: SharedConnection> Drop for SendEnd<S> {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.as_mut()
            && !matches!(self.state, SendEndState::Aborted(_))
        {
            // An abort for an HTTP datagram that was not carried out is
            // carried out with its own code ([RFC 9297 §2]).
            //
            // [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
            let code = self
                .side
                .shared
                .as_ref()
                .and_then(|shared| self.request.pending_abort(shared, StreamSide::Send))
                .map_or(
                    ErrorCode::H3_REQUEST_CANCELLED,
                    crate::protocol::RequestAbort::code,
                );
            stream.reset(code);
        }
    }
}

/// Tells the connection that a side of a request stream closed, and that the
/// application no longer holds that end of the stream, when it is dropped.
/// The connection lets go of what it keeps of the end, and tells the protocol
/// parts that track request streams
/// ([`TrackRequestStreams::side_closed`](crate::protocol::TrackRequestStreams::side_closed),
/// [`TrackRequestStreams::released`](crate::protocol::TrackRequestStreams::released)).
///
/// The sending end of a writer holds one, and drops it with itself, which the
/// writer does when it is dropped, or when a method that consumes it is done
/// with it, whatever the method did to the stream; and so does an end that a
/// reader or a writer gave up. It holds the connection only when a part
/// tracks.
pub struct CloseSideOnDrop<S: SharedConnection> {
    shared: Option<S>,
    stream: StreamId,
    side: StreamSide,
}

impl<S: SharedConnection> CloseSideOnDrop<S> {
    /// For the `side` of the request stream `stream`, which is open.
    pub(crate) fn new(shared: &S, stream: StreamId, side: StreamSide) -> Self {
        Self {
            shared: ConnectionDriver::<S::Composition>::TRACKS.then(|| shared.clone()),
            stream,
            side,
        }
    }

    /// Moves this out: what stays tells nothing.
    fn take(&mut self) -> Self {
        Self {
            shared: self.shared.take(),
            ..*self
        }
    }

    /// The side closed, though the end is still held.
    pub(crate) fn close(&self) {
        if let Some(shared) = &self.shared {
            shared.operate(|driver| driver.request_side_closed(self.stream, self.side));
        }
    }
}

impl<S: SharedConnection> Drop for CloseSideOnDrop<S> {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            shared.operate(|driver| {
                driver.request_side_closed(self.stream, self.side);
                driver.request_released(self.stream, self.side);
            });
        }
    }
}

/// The compressed lines after the field section prefix. Their boundaries
/// become known only when QPACK decodes them, so a recorder that needs
/// the individual reads keeps their lengths and metadata here.
pub(crate) struct FieldSectionBytes<R> {
    pub(crate) bytes: BytesMut,
    pub(crate) reads: R,
}

impl<'x, S, R> DecodeOn<&'x mut S> for FieldSectionBytes<R>
where
    S: ReceiverAccess<Family: Read>,
    R: Reads<<S::Family as Read>::Metadata>,
{
    type Error = <S::Family as Read>::Error;

    type DecodingOn = impl Future<Output = Result<Self, Self::Error>>;
    fn decode_on(io: &'x mut S) -> Self::DecodingOn {
        async move {
            let mut bytes = BytesMut::new();
            let mut reads = R::default();
            while let Some(segment) = io.read(&mut bytes).await? {
                reads.observe(bytes.len(), segment.count.get(), segment.metadata);
            }
            Ok(Self { bytes, reads })
        }
    }
}

/// The largest field section this endpoint takes, as the decoders count it.
pub(crate) fn maximum_section_size() -> usize {
    usize::try_from(crate::MAXIMUM_FIELD_SECTION_SIZE).unwrap_or(usize::MAX)
}

/// The longest payload of a HEADERS frame this endpoint reads, as the
/// payloads of frames count it.
pub(crate) fn maximum_payload_length() -> u64 {
    u64::from(crate::MAXIMUM_FIELD_SECTION_PAYLOAD)
}

/// Reads a field section of the request stream `stream` with `decode` against
/// the decoder's dynamic table, for a reader of the application: it waits
/// while the table lacks the entries the section requires ([RFC 9204
/// §2.2.1]), and the section is acknowledged once it is read ([RFC 9204
/// §4.4.1]).
///
/// `decode` is called again, from the start of the section, each time the
/// table has received more.
///
/// # Errors
///
/// How the connection ended, if it did before the section was read; or why
/// the section could not be.
///
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
pub(crate) async fn decode_section<S: SharedConnection, T>(
    shared: &S,
    stream: StreamId,
    mut decode: impl FnMut(
        &DecoderTable<EntryOf<S::Choices>>,
        &mut DecoderOriginsOf<S::Choices>,
        bool,
    ) -> Result<Decoded<T>, DecodeHeadError>,
    mut complete: impl FnMut(&mut ConnectionDriver<S::Composition>, &T),
) -> Result<Result<T, DecodeFailure>, ConnectionEnd> {
    poll_fn(|cx| {
        shared.operate(|driver| {
            let advertised = driver.connect_advertised();
            let decoded = driver.poll_decode_section(cx, stream, |table, origins| {
                decode(table, origins, advertised)
            });
            // Release the decoder's component loan before borrowing other
            // parts, but keep the same shared connection until publication.
            if let core::task::Poll::Ready(Ok(Ok(section))) = &decoded {
                complete(driver, section);
            }
            decoded
        })
    })
    .await
}

/// Tells the peer's QPACK encoder that this endpoint stopped reading a
/// request stream, or that the peer reset it ([RFC 9204 §2.2.2.2], [RFC 9204
/// §4.4.2]): the reader of the stream holds one until the stream ended, or the
/// connection is failing. The reader tells it with [`cancel_now`] when it
/// gives up reading; a reader that is dropped without that tells it when it
/// drops this. It also removes the stream from the blocked ones.
///
/// With that, and when the stream ended ([`ended`]), it tells the protocol
/// parts that track request streams that the receiving side of the stream
/// closed
/// ([`TrackRequestStreams::side_closed`](crate::protocol::TrackRequestStreams::side_closed)).
/// When it is dropped, which the reader does when it is dropped or given
/// up, it tells them that the reader is released
/// ([`TrackRequestStreams::released`](crate::protocol::TrackRequestStreams::released)),
/// even when the connection fails.
///
/// [`cancel_now`]: Self::cancel_now
/// [`ended`]: Self::ended
///
/// [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
pub(crate) struct CancelOnDrop<S: SharedConnection> {
    shared: S,
    stream: StreamId,
    /// Whether dropping it tells the encoder.
    armed: bool,
    /// Whether the reader has its stream, and did not give it up to the
    /// application ([`hand_over`](Self::hand_over)).
    holds: bool,
    /// The last read of a DATA payload that waited. The payload is polled
    /// through views, which do not tell when a read is dropped: its waker is
    /// taken back when the next read is over or begins, or with this.
    payload: Waiting<S>,
}

impl<S: SharedConnection> CancelOnDrop<S> {
    /// For the request stream `stream`, whose reading is yet to be done.
    pub(crate) const fn new(shared: S, stream: StreamId) -> Self {
        Self {
            shared,
            stream,
            armed: true,
            holds: true,
            payload: Waiting::new(),
        }
    }

    /// An abort due on the next operation of this reader or its DATA payload.
    pub(crate) fn pending_abort(
        &self,
        request: &crate::request_record::RequestRecord,
    ) -> Option<crate::protocol::RequestAbort> {
        request.pending_abort(&self.shared, StreamSide::Receive)
    }

    /// A read of the DATA payload waits: an abort wakes its task. This is
    /// the abort, if one came before.
    pub(crate) fn payload_waits(
        &mut self,
        request: &crate::request_record::RequestRecord,
        cx: &Context<'_>,
    ) -> Option<crate::protocol::RequestAbort> {
        self.payload
            .on(&self.shared, self.stream, StreamSide::Receive, cx);
        self.pending_abort(request)
    }

    /// The last read of the DATA payload does not wait any more.
    pub(crate) fn payload_read(&mut self) {
        self.payload.over();
    }

    /// Runs `read`, which reads the stream for this reader, until an abort
    /// interrupts it: the abort, which the reader carries out.
    pub(crate) async fn unless_aborted<F: Future>(
        &mut self,
        request: &crate::request_record::RequestRecord,
        read: F,
    ) -> Result<F::Output, crate::protocol::RequestAbort> {
        self.payload_read();
        let mut waiting = Waiting::new();
        let mut read = pin!(read);
        poll_fn(|cx| {
            if let Some(reason) = self.pending_abort(request) {
                return Poll::Ready(Err(reason));
            }
            if let Poll::Ready(output) = read.as_mut().poll(cx) {
                return Poll::Ready(Ok(output));
            }
            waiting.on(&self.shared, self.stream, StreamSide::Receive, cx);
            match self.pending_abort(request) {
                Some(reason) => Poll::Ready(Err(reason)),
                None => Poll::Pending,
            }
        })
        .await
    }

    /// Fails the connection with `error`: dropping this tells the encoder
    /// nothing, nor that the receiving side closed.
    pub(crate) fn fail_connection(&mut self, error: ConnectionError) {
        self.armed = false;
        self.shared.operate(|driver| driver.fail(error));
    }

    /// The stream was read to its end: the encoder is told nothing, and the
    /// protocol parts are told that the receiving side closed. Dropping this
    /// tells nothing more.
    pub(crate) fn ended(&mut self) {
        if self.armed {
            self.armed = false;
            if ConnectionDriver::<S::Composition>::TRACKS {
                let stream = self.stream;
                self.shared
                    .operate(|driver| driver.request_side_closed(stream, StreamSide::Receive));
            }
        }
    }

    /// The application takes the stream from the reader: tells the encoder,
    /// and gives what tells of the receiving side from then on. The side stays
    /// open. Dropping this tells nothing more.
    pub(crate) fn hand_over(&mut self) -> CloseSideOnDrop<S> {
        if core::mem::replace(&mut self.armed, false) {
            let stream = self.stream;
            self.shared.operate(|driver| driver.cancel_stream(stream));
        }
        self.holds = false;
        CloseSideOnDrop::new(&self.shared, self.stream, StreamSide::Receive)
    }

    /// The reading of the stream is given up now, though the reader is not
    /// dropped yet: tells the encoder, and removes the stream from the
    /// blocked ones, and tells the protocol parts that the receiving side
    /// closed. Dropping this tells nothing more.
    pub(crate) fn cancel_now(&mut self) {
        if self.armed {
            self.armed = false;
            let stream = self.stream;
            self.shared.operate(|driver| {
                driver.cancel_stream(stream);
                driver.request_side_closed(stream, StreamSide::Receive);
            });
        }
    }
}

impl<S: SharedConnection> Drop for CancelOnDrop<S> {
    fn drop(&mut self) {
        let cancel = core::mem::replace(&mut self.armed, false);
        if cancel || (self.holds && ConnectionDriver::<S::Composition>::TRACKS) {
            let stream = self.stream;
            self.shared.operate(|driver| {
                if cancel {
                    driver.cancel_stream(stream);
                    driver.request_side_closed(stream, StreamSide::Receive);
                }
                if self.holds {
                    driver.request_released(stream, StreamSide::Receive);
                }
            });
        }
    }
}
