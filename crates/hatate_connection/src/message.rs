//! What the ends of a message on a request stream have in common: writing
//! frames to the sending end, reading a field section out of a HEADERS frame,
//! and what a head written to the peer may hold.
use bytes::BytesMut;
use core::task::{Context, Poll};
use nitori_call::{Receiver, ReceiverAccess};
use nitori_codec::DecodeOn;
use nitori_io::{Read, ReadExt as _};

use crate::{
    ConnectionComposition, ConnectionCore, DecoderOriginsOf, SharedConnection,
    error::{ConnectionEnd, ConnectionEndedError, ConnectionError},
    head::{DecodeHeadError, Decoded},
    origins::{EntryOf, Reads},
    protocol::StreamSide,
    qpack_table::{DecodeFailure, DecoderTable},
    quic::StreamId,
    shared::Operate as _,
    state::RequestSendEnd,
    unwinding::Steps,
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

/// The sending end of a request stream of the connection `S`.
pub(crate) type SendStreamOf<S> = RequestSendEnd<<S as SharedConnection>::Composition>;

/// The receiver family of the sending end of a request stream of the
/// connection `S`.
pub(crate) type SendFamily<S> = <SendStreamOf<S> as Receiver>::Family;

/// Tells the connection that a side of a request stream closed, and that the
/// application no longer holds that end of the stream, when it is dropped.
/// The connection lets go of what it keeps of the end, and tells the protocol
/// parts that track request streams
/// ([`TrackRequestStreams::side_closed`](crate::protocol::TrackRequestStreams::side_closed),
/// [`TrackRequestStreams::released`](crate::protocol::TrackRequestStreams::released)).
///
/// The HTTP component of an end holds one, and drops it with itself; so does
/// a stream that was handed out of one. It holds the connection only when a
/// part tracks. That the side closed is told once: when it is dropped, or before,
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
    pub(crate) fn tell<T: ConnectionComposition>(self, driver: &mut crate::ConnectionOp<'_, T>) {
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
            shared: ConnectionCore::<S::Composition>::TRACKS.then(|| shared.clone()),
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

    /// Has `end` end the stream, and closes the side unless that failed. This
    /// wakes the tasks that wait on the stream: if one of them unwinds, the
    /// side closes before the panic goes on.
    pub(crate) fn close_after<E>(&mut self, end: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        let mut failed = None;
        let mut steps = Steps::new();
        steps.run(|| failed = end().err());
        if failed.is_none() {
            steps.run(|| self.close());
        }
        steps.finish();
        failed.map_or(Ok(()), Err)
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
/// the decoder's dynamic table, in one borrow of the connection: it waits
/// while the table lacks the entries the section requires ([RFC 9204
/// §2.2.1]), and the section is acknowledged once it is read ([RFC 9204
/// §4.4.1]). `complete` is called with a section that was read.
///
/// # Errors
///
/// How the connection ended, if it did before the section was read; or why
/// the section could not be.
///
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
pub(crate) fn poll_decode_section<S: SharedConnection, T>(
    shared: &S,
    cx: &Context<'_>,
    stream: StreamId,
    decode: impl FnOnce(
        &DecoderTable<EntryOf<S::Choices>>,
        &mut DecoderOriginsOf<S::Choices>,
        bool,
    ) -> Result<Decoded<T>, DecodeHeadError>,
    complete: impl FnOnce(&mut crate::ConnectionOp<'_, S::Composition>, &T),
) -> Poll<Result<Result<T, DecodeFailure>, ConnectionEnd>> {
    let mut task = Some(cx.waker().clone());
    shared.operate(|driver| {
        let advertised = driver.connect_advertised();
        let decoded = driver.poll_decode_section(&mut task, stream, |table, origins| {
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
            if ConnectionCore::<S::Composition>::TRACKS {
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

    /// Whether the reader did not give its stream up to the application.
    pub(crate) const fn holds(&self) -> bool {
        self.holds
    }

    /// Whether dropping this tells the connection anything.
    pub(crate) const fn tells(&self) -> bool {
        self.armed || (self.holds && ConnectionCore::<S::Composition>::TRACKS)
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
