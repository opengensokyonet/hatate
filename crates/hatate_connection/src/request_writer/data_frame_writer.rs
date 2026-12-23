//! The DATA frames of a writer written one payload at a time from bytes the
//! application buffers: the sink that [`RequestStreamWriter`] lends for
//! [`UnitWriteBuffer`](nitori_io::adapters::UnitWriteBuffer)
//! ([`DataFrameWriter`]).
//!
//! The sink writes each payload lent to it as one DATA frame
//! ([`WriteDataFrame`]): the Length of the frame is the length of the
//! payload, and the payload is taken from the view on every poll, so the
//! operation, kept across polls, holds no borrow of it. Its checks are those
//! of [`write_data`](RequestStreamWriter::write_data).
use core::{
    future::{Future, poll_fn},
    marker::PhantomData,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use hatate_wire::frame::Http3FrameType;
use nitori_call::{
    Emitter, Operation, Receiver, ReceiverAccess, ReceiverFamily, ReceiverSlot, Start,
};
use nitori_codec::Widen;
use nitori_io::{Flush, WithPayload, Write, WriteUnit};
use sakuya_var_int::{VarInt, VarIntField};

use super::{MessageWriter, RequestStreamWriter, WriteRequestStreamError};
use crate::{
    LayerOf, SharedConnection,
    message::{Interrupted as _, SendFailure, SendFamily},
    quic::SendError,
    waiting::Waiting,
};

/// The failure of writing to the sending end of the layer of the connection
/// `S`.
type SendErrorOf<S> = SendError<LayerOf<<S as SharedConnection>::Choices>>;

/// The failure of writing a DATA frame through a [`DataFrameWriter`] of the
/// connection `S`, and of flushing it.
type DataFrameError<S> = WriteRequestStreamError<SendErrorOf<S>>;

impl<S: SharedConnection, R: crate::RequestStreamRole> RequestStreamWriter<S, R> {
    /// The sink that writes each payload lent to it as one DATA frame,
    /// through this writer and with its checks ([`DataFrameWriter`]). It
    /// borrows the writer, and allocates nothing.
    ///
    /// Give it to [`UnitWriteBuffer::new`](nitori_io::adapters::UnitWriteBuffer::new)
    /// with storage of the size of the largest payload to buffer the content
    /// in: see [the type](RequestStreamWriter#buffered-data-frames).
    pub const fn data_frame_writer(&mut self) -> DataFrameWriter<'_, S> {
        DataFrameWriter {
            writer: &mut self.stream,
        }
    }
}

/// The sink of a writer that writes each payload lent to it as one DATA
/// frame, lent by [`RequestStreamWriter::data_frame_writer`].
///
/// It is a receiver of `nitori_io` whose family gives [`WriteUnit`] and
/// [`Flush`], for [`UnitWriteBuffer`](nitori_io::adapters::UnitWriteBuffer):
/// [`WriteDataFrame`] writes the payload as a DATA frame with the checks of
/// [`write_data`](RequestStreamWriter::write_data), and a flush checks the
/// writer and has nothing to hand on, as the QUIC layer keeps nothing to be
/// flushed. Both fail with [`WriteRequestStreamError`].
pub struct DataFrameWriter<'a, S: SharedConnection> {
    writer: &'a mut MessageWriter<S>,
}

impl<S: SharedConnection> core::fmt::Debug for DataFrameWriter<'_, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DataFrameWriter")
            .field("id", &self.writer.id)
            .finish_non_exhaustive()
    }
}

/// The receiver family of [`DataFrameWriter`]: a sink that writes a payload
/// as one DATA frame ([`WriteUnit`]), and flushes ([`Flush`]).
pub struct DataFramesSink<S>(PhantomData<fn(S) -> S>);

/// The view of [`DataFramesSink`]: the writer, borrowed.
pub struct DataFrameWriterView<'v, S: SharedConnection> {
    pub(super) writer: &'v mut MessageWriter<S>,
}

impl<S: SharedConnection> ReceiverFamily for DataFramesSink<S> {
    type ReceiverView<'v>
        = DataFrameWriterView<'v, S>
    where
        Self: 'v;
}

impl<S: SharedConnection> Receiver for DataFrameWriter<'_, S> {
    type Family = DataFramesSink<S>;

    fn view<'v>(self: Pin<&'v mut Self>) -> DataFrameWriterView<'v, S>
    where
        Self::Family: 'v,
    {
        DataFrameWriterView {
            writer: &mut *self.get_mut().writer,
        }
    }
}

/// Checks the writer as [`write_data`](RequestStreamWriter::write_data)
/// does before it writes, and is then flushed: the QUIC layer keeps no byte
/// to be flushed, and a DATA frame is written whole by the operation that
/// writes it.
impl<S: SharedConnection> Flush for DataFramesSink<S> {
    type Error = DataFrameError<S>;

    fn poll_flush<'v>(
        host: Pin<&mut DataFrameWriterView<'v, S>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<(), DataFrameError<S>>>
    where
        Self: 'v,
    {
        Poll::Ready(host.get_mut().writer.check_flush())
    }
}

/// A payload is written as one DATA frame ([`WriteDataFrame`]).
impl<S: SharedConnection> WriteUnit for DataFramesSink<S> {
    type WritePayload = WriteDataFrame;

    fn write_payload() -> WriteDataFrame {
        WriteDataFrame
    }
}

/// Writes the payload lent in the view as one DATA frame ([RFC 9114
/// §7.2.1]) through the writer the view borrows: the operation of
/// [`DataFramesSink`] for [`WriteUnit`].
///
/// Its first poll checks the frame as
/// [`write_data`](RequestStreamWriter::write_data) does, and the frame is
/// not written when it breaks a rule; the Length is the length of the
/// payload lent then. Every poll writes on from the payload lent with it,
/// which must be the same until the frame is written.
///
/// A frame is written whole or not at all, as [`WriteUnit`] requires: once
/// the operation put out part of the frame, its Type, Length or payload, and
/// then failed or was dropped before it completed, the writer is abandoned,
/// as when a `write_data` is dropped, and its later writes and flushes fail
/// with [`WriteRequestStreamError::Interrupted`]; the failure itself is
/// reported first. A frame refused by the checks, or by a stream that failed
/// before it took a byte of the frame, put nothing out, and the writer is as
/// it was. Dropped after its first poll, even before a byte of the frame is
/// out, the operation abandons the writer as a dropped `write_data` does.
///
/// [RFC 9114 §7.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1
#[derive(Debug)]
pub struct WriteDataFrame;

impl<S: SharedConnection> Operation<WithPayload<DataFramesSink<S>>> for WriteDataFrame {
    type Output = Result<(), DataFrameError<S>>;
    type Yield = !;
}

impl<'s, S: SharedConnection> Start<'s, ReceiverSlot<'s, WithPayload<DataFramesSink<S>>>>
    for WriteDataFrame
{
    type Fut = impl Future<Output = Result<(), DataFrameError<S>>>;

    fn start(
        self,
        mut io: ReceiverSlot<'s, WithPayload<DataFramesSink<S>>>,
        _: Emitter<'s, !>,
    ) -> Self::Fut {
        async move { write_data_frame(&mut io).await }
    }
}

/// Writes the payload lent in the views of `io` as one DATA frame.
async fn write_data_frame<S, A>(io: &mut A) -> Result<(), DataFrameError<S>>
where
    S: SharedConnection,
    A: ReceiverAccess<Family = WithPayload<DataFramesSink<S>>>,
{
    let mut frame = poll_fn(|cx| {
        io.poll_access(cx, |access, _| {
            let view = access.into_pin();
            let length = view.as_ref().get_ref().payload().len();
            Poll::Ready(view.get_pin_mut().get_mut().writer.begin_data_frame(length))
        })
    })
    .await?;
    let mut waiting = Waiting::new();
    poll_fn(|cx| {
        io.poll_access(cx, |access, cx| {
            let view = access.into_pin();
            let payload = view.as_ref().get_ref().payload();
            view.get_pin_mut().get_mut().writer.poll_data_frame(
                cx,
                &mut waiting,
                &mut frame,
                payload,
            )
        })
    })
    .await
}

/// How far a DATA frame that [`WriteDataFrame`] writes is: its Type and
/// Length encoded, and how much of them and of the payload is written.
struct DataFrameProgress {
    /// The Type and the Length of the frame, encoded.
    head: [u8; 2 * VarInt::MAX_ENCODED_LEN],
    head_len: usize,
    head_written: usize,
    /// The Length of the frame: the length of the payload.
    length: usize,
    payload_written: usize,
}

/// Why a write to the sending end stopped inside a DATA frame.
enum Stopped<W> {
    /// The frame is cut short, and the writer stays abandoned.
    Cut,
    /// The stream cannot be written any more: the failure of the layer.
    Stream(W),
}

impl<S: SharedConnection> MessageWriter<S> {
    /// The checks of a flush: those of
    /// [`write_data`](Self::write_data) on the writer, before it writes.
    fn check_flush(&mut self) -> Result<(), DataFrameError<S>> {
        if let Some(reason) = self.aborted() {
            return Err(WriteRequestStreamError::aborted(reason));
        }
        if self.send.abandoned() {
            return Err(WriteRequestStreamError::Interrupted);
        }
        if let Some(ended) = crate::message::connection_ended(self.connection.shared()) {
            return Err(ended.into());
        }
        Ok(())
    }

    /// Checks a DATA frame whose payload is `length` bytes long, as
    /// [`send_data`](Self::send_data) does, and begins writing it.
    fn begin_data_frame(&mut self, length: usize) -> Result<DataFrameProgress, DataFrameError<S>> {
        self.check_flush()?;
        super::checks::data(self.stage)?;
        let wide = Widen::<u64>::widen(length);
        let encoded_length = VarInt::new(wide)
            .map_err(|_| WriteRequestStreamError::PayloadTooLong { length: wide })?;
        let mut head = [0; 2 * VarInt::MAX_ENCODED_LEN];
        let (r#type, type_len) =
            VarIntField::shortest(VarInt::from(Http3FrameType::Data)).to_encoding();
        let (encoded, length_len) = VarIntField::shortest(encoded_length).to_encoding();
        head[..type_len].copy_from_slice(&r#type[..type_len]);
        head[type_len..type_len + length_len].copy_from_slice(&encoded[..length_len]);
        self.send.begin().map_err(|failure| {
            failure.into_error::<_, DataFrameError<S>>(self.connection.shared())
        })?;
        Ok(DataFrameProgress {
            head,
            head_len: type_len + length_len,
            head_written: 0,
            length,
            payload_written: 0,
        })
    }

    /// Writes on the DATA frame of `frame`, its payload taken from
    /// `payload`, until it is written or the sending end waits.
    fn poll_data_frame(
        &mut self,
        cx: &mut Context<'_>,
        waiting: &mut Waiting<S>,
        frame: &mut DataFrameProgress,
        payload: &[u8],
    ) -> Poll<Result<(), DataFrameError<S>>> {
        if let Some(reason) = self.aborted() {
            return Poll::Ready(Err(WriteRequestStreamError::aborted(reason)));
        }
        let stopped = loop {
            let (mut rest, written) = if frame.head_written < frame.head_len {
                (
                    &frame.head[frame.head_written..frame.head_len],
                    &mut frame.head_written,
                )
            } else if frame.payload_written < frame.length {
                // A payload lent shorter than the one the frame began with
                // breaks the contract of the operation: the frame is cut
                // short.
                match payload.get(frame.payload_written..frame.length) {
                    Some(rest) => (rest, &mut frame.payload_written),
                    None => break Stopped::Cut,
                }
            } else {
                self.send.complete();
                return Poll::Ready(Ok(()));
            };
            match self.poll_send(cx, &mut rest) {
                Poll::Ready(Ok(count)) => *written += count,
                Poll::Ready(Err(stopped)) => break stopped,
                Poll::Pending => {
                    return match self.waits(waiting, cx) {
                        Some(reason) => Poll::Ready(Err(WriteRequestStreamError::aborted(reason))),
                        None => Poll::Pending,
                    };
                }
            }
        };
        Poll::Ready(Err(match stopped {
            Stopped::Cut => WriteRequestStreamError::Interrupted,
            Stopped::Stream(source) => {
                // A frame that was put out in part leaves the writer
                // abandoned, so that no later frame follows the part, which
                // the peer would read as the rest of it ([`WriteUnit`]); one
                // that put nothing out leaves it as it was.
                if frame.head_written == 0 {
                    self.send.complete();
                }
                self.failed(SendFailure::Stream(source))
            }
        }))
    }

    /// Writes a prefix of `input` to the sending end in the middle of a
    /// write: the count of bytes it took.
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        input: &mut &[u8],
    ) -> Poll<Result<usize, Stopped<SendErrorOf<S>>>> {
        // The frame was begun on this writer; one whose write is not under
        // way any more, such as one run with the views of two writers, is
        // cut short.
        let Some(stream) = self.send.begun() else {
            return Poll::Ready(Err(Stopped::Cut));
        };
        let view = pin!(Pin::new(stream).view());
        match ready!(<SendFamily<S> as Write<()>>::poll_write(
            view,
            cx,
            input,
            &()
        )) {
            Ok(Some(segment)) => Poll::Ready(Ok(segment.count.get())),
            // The sending end accepted nothing from a nonempty input, which a
            // sending end does not do: the frame is cut short.
            Ok(None) => Poll::Ready(Err(Stopped::Cut)),
            Err(source) => Poll::Ready(Err(Stopped::Stream(source))),
        }
    }
}
