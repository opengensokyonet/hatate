//! The receiving end beneath a DATA payload lent to the application.
//! Keep the frame's original limit, including its poison state. Only an
//! operation that would touch the stream must first check request aborts.
use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use bytes::BufMut;
use nitori_call::{Receiver, ReceiverFamily};
use nitori_io::{ChunkResult, Min, Read, ReadChunk, ReadResult, Skip};

use super::{Breach, ReaderError, Stage};
use crate::{
    LayerOf, SharedConnection,
    codeless::Codeless,
    error::StreamReadError,
    message::CancelOnDrop,
    protocol::RequestAbort,
    quic::ReceiveError,
    request_record::RequestRecord,
    state::{PositionOf, RequestIo, RequestReceiveEnd},
};

pub(super) type Source<S> = Codeless<
    <RequestReceiveEnd<<S as SharedConnection>::Composition> as Receiver>::Family,
    PositionOf<<S as SharedConnection>::Composition>,
>;

/// Receives bytes on behalf of one request, within a single frame.
pub struct DataSource<S>(PhantomData<fn(S) -> S>);

/// The fields of the request reader needed when reading the payload.
pub struct DataInput<'a, S: SharedConnection> {
    pub(super) stream: &'a mut RequestIo<S::Composition>,
    pub(super) stage: &'a mut Stage,
    pub(super) request: &'a RequestRecord,
    pub(super) cancellation: &'a mut CancelOnDrop<S>,
}

impl<S: SharedConnection> ReceiverFamily for DataSource<S> {
    type ReceiverView<'v>
        = DataInput<'v, S>
    where
        Self: 'v;
}

impl<S: SharedConnection> Receiver for DataInput<'_, S> {
    type Family = DataSource<S>;

    fn view<'v>(self: Pin<&'v mut Self>) -> DataInput<'v, S>
    where
        Self::Family: 'v,
    {
        let this = self.get_mut();
        DataInput {
            stream: this.stream,
            stage: this.stage,
            request: this.request,
            cancellation: this.cancellation,
        }
    }
}

impl<S: SharedConnection> DataInput<'_, S> {
    fn source(
        &mut self,
    ) -> Result<<Source<S> as ReceiverFamily>::ReceiverView<'_>, ReaderError<S>> {
        if *self.stage == Stage::Failed {
            return Err(ReaderError::<S>::Failed);
        }
        if let Some(reason) = self.cancellation.pending_abort(self.request) {
            return Err(self.abort(reason));
        }
        Ok(Pin::new(&mut *self.stream).view())
    }

    /// The frame still borrows the input. Stop it in place and prevent
    /// release of its remaining bytes as a raw stream.
    fn abort(&mut self, reason: RequestAbort) -> ReaderError<S> {
        *self.stage = Stage::Failed;
        self.stream.stop_borrowed(reason.code());
        self.cancellation.cancel_now();
        ReaderError::<S>::aborted(reason)
    }

    /// What `polled`, a read of the stream with room for an octet, says to
    /// the payload. The payload reads the stream only while octets of the
    /// frame are left, so an end of the stream cuts the frame short, which
    /// fails the connection now ([RFC 9114 §7.1]): the application may keep
    /// the payload, and read no more. The payload reports it as truncated.
    /// An abort wakes a read that waits, which fails with it.
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    fn read<T>(
        &mut self,
        cx: &Context<'_>,
        polled: Poll<StreamResult<S, T>>,
    ) -> Poll<Result<Option<T>, ReaderError<S>>> {
        match polled {
            Poll::Ready(Ok(None)) => {
                *self.stage = Stage::Failed;
                self.stream.done_borrowed();
                self.cancellation.payload_read();
                self.cancellation
                    .fail_connection(Breach::Truncated.connection_error());
            }
            Poll::Ready(Ok(_)) => self.cancellation.payload_read(),
            Poll::Ready(Err(_)) => {
                self.cancellation.payload_read();
                // An abort that came since the read looked for one fails it.
                if let Some(reason) = self.cancellation.pending_abort(self.request) {
                    return Poll::Ready(Err(self.abort(reason)));
                }
            }
            Poll::Pending => {
                if let Some(reason) = self.cancellation.payload_waits(self.request, cx) {
                    return Poll::Ready(Err(self.abort(reason)));
                }
            }
        }
        polled.map_err(Into::into)
    }
}

/// What a read of the stream beneath the payload gives.
type StreamResult<S, T> =
    Result<Option<T>, StreamReadError<ReceiveError<LayerOf<<S as SharedConnection>::Choices>>>>;

impl<S: SharedConnection> Read for DataSource<S> {
    type Error = ReaderError<S>;
    type Metadata = <Source<S> as Read>::Metadata;

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut DataInput<'v, S>>,
        cx: &mut Context<'_>,
        destination: &mut B,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        let this = view.get_mut();
        let room = destination.remaining_mut() > 0;
        let polled = <Source<S> as Read>::poll_read(pin!(this.source()?), cx, destination);
        if room || matches!(polled, Poll::Ready(Err(_))) {
            this.read(cx, polled)
        } else {
            polled.map_err(Into::into)
        }
    }
}

impl<S: SharedConnection> ReadChunk for DataSource<S> {
    type Chunk = <Source<S> as ReadChunk>::Chunk;

    fn poll_read_chunk<'v>(
        view: Pin<&mut DataInput<'v, S>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        let this = view.get_mut();
        let polled = <Source<S> as ReadChunk>::poll_read_chunk(pin!(this.source()?), cx, maximum);
        this.read(cx, polled)
    }
}

impl<S: SharedConnection> Skip for DataSource<S> {
    type Count = <Source<S> as Skip>::Count;

    fn poll_skip<'v, M>(
        view: Pin<&mut DataInput<'v, S>>,
        cx: &mut Context<'_>,
        maximum: M,
    ) -> Poll<Result<Option<Self::Count>, Self::Error>>
    where
        Self: 'v,
        M: Min<Self::Count, Output = Self::Count> + Clone,
    {
        let this = view.get_mut();
        let polled = <Source<S> as Skip>::poll_skip(pin!(this.source()?), cx, maximum);
        this.read(cx, polled)
    }
}
