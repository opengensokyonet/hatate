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
    ConnectionComposition, ConnectionDriver, DecoderOriginsOf, LayerOf, SharedConnection,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError, StreamWriteError},
    head::{DecodeHeadError, Decoded},
    origins::{EntryOf, Reads},
    protocol::StreamSide,
    qpack_table::{DecodeFailure, DecoderTable},
    quic::{FinishSending, ResetStream, SendError, StreamId, StreamIdentity},
    shared::Operate as _,
    state::RequestSendEnd,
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
/// reset with H3_REQUEST_CANCELLED ([RFC 9114 §4.1.1]), or with the code of
/// the reason when a protocol part aborted the stream and the writer did not
/// see it yet. Dropped, it tells the protocol parts that the sending side
/// closed, whatever became of the stream ([`CloseSideOnDrop`]).
///
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
pub(crate) struct MessageSendEnd<S: SharedConnection> {
    pub(crate) request: crate::request_record::RequestRecord,
    stream: Option<SendStreamOf<S>>,
    state: SendEndState,
    /// Dropped after the stream, which the end resets first if it has it.
    side: CloseSideOnDrop<S>,
}

/// Where the writes of a [`MessageSendEnd`] are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SendEndState {
    /// No write is under way.
    Ready,
    /// A write was begun and has not completed.
    Busy,
    /// The stream was reset for a protocol part ([`MessageSendEnd::abort`]): it is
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

impl<S: SharedConnection> MessageSendEnd<S> {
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

impl<S: SharedConnection> Drop for MessageSendEnd<S> {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.as_mut()
            && !matches!(self.state, SendEndState::Aborted(_))
        {
            // An abort that was not carried out is carried out with the code
            // of its reason.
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
/// tracks. That the side closed is told once: when it is dropped, or before,
/// by an end that is done with the stream and still held.
pub struct CloseSideOnDrop<S: SharedConnection> {
    shared: Option<S>,
    stream: StreamId,
    side: StreamSide,
    told: Told,
}

/// What the connection was told of a side of a request stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    Nothing,
    /// The side closed.
    Closed,
    /// It closed, and the application no longer holds the end.
    Released,
}

/// What the connection is still to be told as the application lets go of one
/// end of a request stream.
#[must_use = "the connection is told by `tell`"]
pub(crate) struct LeftToTell {
    stream: StreamId,
    side: StreamSide,
    /// The peer's QPACK encoder is told that the stream is read no more.
    cancels: bool,
    closes: bool,
    releases: bool,
}

impl LeftToTell {
    pub(crate) fn tell<T: ConnectionComposition>(self, driver: &mut ConnectionDriver<T>) {
        let Self { stream, side, .. } = self;
        if self.cancels {
            driver.cancel_stream(stream);
        }
        if self.closes {
            driver.request_side_closed(stream, side);
        }
        if self.releases {
            driver.request_released(stream, side);
        }
    }
}

impl<S: SharedConnection> CloseSideOnDrop<S> {
    /// For the `side` of the request stream `stream`, which is open.
    pub(crate) fn new(shared: &S, stream: StreamId, side: StreamSide) -> Self {
        Self {
            shared: ConnectionDriver::<S::Composition>::TRACKS.then(|| shared.clone()),
            stream,
            side,
            told: Told::Nothing,
        }
    }

    /// Moves this out: what stays tells nothing.
    pub(crate) fn take(&mut self) -> Self {
        Self {
            shared: self.shared.take(),
            ..*self
        }
    }

    /// The side closed, though the end is still held.
    pub(crate) fn close(&mut self) {
        if let Some(shared) = &self.shared
            && self.told == Told::Nothing
        {
            self.told = Told::Closed;
            shared.operate(|driver| driver.request_side_closed(self.stream, self.side));
        }
    }

    /// Whether dropping this tells the connection anything.
    pub(crate) fn tells(&self) -> bool {
        self.shared.is_some() && self.told != Told::Released
    }

    /// The application lets go of the end: what is to be told, for a caller
    /// that borrows the connection. Dropping this tells nothing more.
    pub(crate) fn let_go(&mut self) -> LeftToTell {
        let releases = self.tells();
        let told = core::mem::replace(&mut self.told, Told::Released);
        LeftToTell {
            stream: self.stream,
            side: self.side,
            cancels: false,
            closes: releases && told == Told::Nothing,
            releases,
        }
    }
}

impl<S: SharedConnection> Drop for CloseSideOnDrop<S> {
    fn drop(&mut self) {
        let left = self.let_go();
        if let Some(shared) = &self.shared
            && left.releases
        {
            shared.operate(|driver| left.tell(driver));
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
    poll_fn(|cx| poll_decode_section(shared, cx, stream, &mut decode, &mut complete)).await
}

/// One poll of [`decode_section`], in one borrow of the connection.
pub(crate) fn poll_decode_section<S: SharedConnection, T>(
    shared: &S,
    cx: &Context<'_>,
    stream: StreamId,
    decode: impl FnOnce(
        &DecoderTable<EntryOf<S::Choices>>,
        &mut DecoderOriginsOf<S::Choices>,
        bool,
    ) -> Result<Decoded<T>, DecodeHeadError>,
    complete: impl FnOnce(&mut ConnectionDriver<S::Composition>, &T),
) -> Poll<Result<Result<T, DecodeFailure>, ConnectionEnd>> {
    shared.operate(|driver| {
        let advertised = driver.connect_advertised();
        let decoded = driver.poll_decode_section(cx, stream, |table, origins| {
            decode(table, origins, advertised)
        });
        // Release the decoder's component loan before borrowing other
        // parts, but keep the same shared connection until publication.
        if let Poll::Ready(Ok(Ok(section))) = &decoded {
            complete(driver, section);
        }
        decoded
    })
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
}

impl<S: SharedConnection> CancelOnDrop<S> {
    /// For the request stream `stream`, whose reading is yet to be done.
    pub(crate) const fn new(shared: S, stream: StreamId) -> Self {
        Self {
            shared,
            stream,
            armed: true,
            holds: true,
        }
    }

    /// An abort due on the next operation of this reader or its DATA payload.
    pub(crate) fn pending_abort(
        &self,
        request: &crate::request_record::RequestRecord,
    ) -> Option<crate::protocol::RequestAbort> {
        request.pending_abort(&self.shared, StreamSide::Receive)
    }

    /// Runs `read`, which reads the stream for this reader, until an abort
    /// interrupts it: the abort, which the reader carries out. The abort gives
    /// up reading the stream, which wakes a read that waits.
    pub(crate) async fn unless_aborted<F: Future>(
        &self,
        request: &crate::request_record::RequestRecord,
        read: F,
    ) -> Result<F::Output, crate::protocol::RequestAbort> {
        let mut read = pin!(read);
        poll_fn(|cx| match self.pending_abort(request) {
            Some(reason) => Poll::Ready(Err(reason)),
            None => read.as_mut().poll(cx).map(Ok),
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
    /// open. If `before_head`, the stream has a request whose head this
    /// connection does not read, which the protocol parts are told
    /// ([`TrackRequestStreams::request_head_given_up`](crate::protocol::TrackRequestStreams::request_head_given_up)).
    /// Dropping this tells nothing more.
    pub(crate) fn hand_over(&mut self, before_head: bool) -> CloseSideOnDrop<S> {
        if core::mem::replace(&mut self.armed, false) {
            let stream = self.stream;
            self.shared.operate(|driver| {
                driver.cancel_stream(stream);
                if before_head {
                    driver.request_head_given_up(stream);
                }
            });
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

    /// Whether dropping this tells the connection anything.
    pub(crate) const fn tells(&self) -> bool {
        self.armed || (self.holds && ConnectionDriver::<S::Composition>::TRACKS)
    }

    /// The application lets go of the reader: what is to be told, for a
    /// caller that borrows the connection. Dropping this tells nothing more.
    pub(crate) const fn let_go(&mut self) -> LeftToTell {
        let cancels = core::mem::replace(&mut self.armed, false);
        LeftToTell {
            stream: self.stream,
            side: StreamSide::Receive,
            cancels,
            closes: cancels,
            releases: core::mem::replace(&mut self.holds, false),
        }
    }
}

impl<S: SharedConnection> Drop for CancelOnDrop<S> {
    fn drop(&mut self) {
        if self.tells() {
            let left = self.let_go();
            self.shared.operate(|driver| left.tell(driver));
        }
    }
}
