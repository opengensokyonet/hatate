//! The DATA frames of a writer written from payloads that the application
//! buffers: the sink that a writer lends for
//! [`UnitWriteBuffer`](nitori_io::adapters::UnitWriteBuffer).
//!
//! The payload is taken from the view on every poll, so the operation that
//! writes a frame holds no borrow of it.
use core::{
    fmt,
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll, ready},
};

use hatate_wire::frame::Http3FrameType;
use nitori_call::{
    Emitter, Operation, Receiver, ReceiverAccess, ReceiverFamily, ReceiverSlot, Start,
};
use nitori_codec::Widen;
use nitori_io::{Flush, WithPayload, Write, WriteUnit};
use sakuya_var_int::{VarInt, VarIntField};

use super::{
    Marker, RequestStreamWriter,
    data::Begun,
    send::{
        FrameSink, HttpSend, HttpSendEnd, SendConnectionOf, SendErrorOf, SendRoleOf, Step,
        WriteErrorOf,
    },
};
use crate::{
    RequestStreamRole, SharedConnection, WriteRequestStreamError,
    message::{SendFailure, connection_ended},
    waiting::WaitingWrite,
};

impl<E: HttpSendEnd> RequestStreamWriter<E> {
    /// The sink that writes each payload lent to it as one DATA frame of this
    /// writer. It allocates nothing.
    ///
    /// Give it to [`UnitWriteBuffer::new`](nitori_io::adapters::UnitWriteBuffer::new)
    /// with storage of the size of the largest payload to buffer the content
    /// in.
    pub const fn data_frame_writer(&mut self) -> DataFrameWriter<&mut Self> {
        DataFrameWriter { writer: self }
    }
}

/// Writes each payload lent to it as one DATA frame through the writer `W`,
/// which is a borrow of a [`RequestStreamWriter`].
///
/// It is a receiver whose family gives [`WriteUnit`] and [`Flush`], for
/// [`UnitWriteBuffer`](nitori_io::adapters::UnitWriteBuffer).
/// [`WriteDataFrame`] writes a payload with the checks of
/// [`Data`](super::Data). A flush checks the writer and has nothing to hand
/// on: the QUIC layer keeps nothing to be flushed. Both fail with
/// [`WriteRequestStreamError`].
pub struct DataFrameWriter<W> {
    writer: W,
}

impl<W> fmt::Debug for DataFrameWriter<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataFrameWriter").finish_non_exhaustive()
    }
}

/// The family of a [`DataFrameWriter`].
pub struct DataFramesSink<S, R>(Marker<(S, R)>);

/// A [`DataFrameWriter`] lent to one poll. What it holds is private.
pub struct DataFrameWriterView<'v, S: SharedConnection, R: RequestStreamRole> {
    http: &'v mut HttpSend<S, R>,
}

impl<S: SharedConnection, R: RequestStreamRole> ReceiverFamily for DataFramesSink<S, R> {
    type ReceiverView<'v>
        = DataFrameWriterView<'v, S, R>
    where
        Self: 'v;
}

impl<E: HttpSendEnd> Receiver for DataFrameWriter<&mut RequestStreamWriter<E>> {
    type Family = DataFramesSink<SendConnectionOf<E>, SendRoleOf<E>>;

    fn view<'v>(
        self: Pin<&'v mut Self>,
    ) -> DataFrameWriterView<'v, SendConnectionOf<E>, SendRoleOf<E>>
    where
        Self::Family: 'v,
    {
        DataFrameWriterView {
            http: self.get_mut().writer.view().http,
        }
    }
}

/// Makes the checks of a DATA frame that do not depend on the message. A frame
/// is written whole by the operation that writes it.
impl<S: SharedConnection, R: RequestStreamRole> Flush for DataFramesSink<S, R> {
    type Error = WriteErrorOf<S>;

    fn poll_flush<'v>(
        host: Pin<&mut DataFrameWriterView<'v, S, R>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<(), WriteErrorOf<S>>>
    where
        Self: 'v,
    {
        let http = &mut *host.get_mut().http;
        http.ready::<WriteErrorOf<S>>()?;
        Poll::Ready(match connection_ended(http.connection().shared()) {
            Some(ended) => Err(ended.into()),
            None => Ok(()),
        })
    }
}

/// A payload is written as one DATA frame ([`WriteDataFrame`]).
impl<S: SharedConnection, R: RequestStreamRole> WriteUnit for DataFramesSink<S, R> {
    type WritePayload = WriteDataFrame;

    fn write_payload() -> WriteDataFrame {
        WriteDataFrame
    }
}

/// Writes the payload lent in the view as one DATA frame ([RFC 9114 §7.2.1]):
/// the operation of [`DataFramesSink`] for [`WriteUnit`].
///
/// Its first poll makes the checks of [`Data`](super::Data), and a frame that
/// breaks a rule is not written. The Length is the length of the payload lent
/// then, and each later poll must be lent the same payload.
///
/// A frame is written whole or not at all, as [`WriteUnit`] requires. If the
/// stream fails, or the operation is dropped, before the stream took an octet
/// of the frame, the writer is as it was. After that, the writer is abandoned,
/// and later writes and flushes fail with
/// [`WriteRequestStreamError::Interrupted`]. So they do after a poll that was
/// lent a shorter payload or another stream, and after a write that took
/// nothing.
///
/// [RFC 9114 §7.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1
#[derive(Debug)]
pub struct WriteDataFrame;

impl<S: SharedConnection, R: RequestStreamRole> Operation<WithPayload<DataFramesSink<S, R>>>
    for WriteDataFrame
{
    type Output = Result<(), WriteErrorOf<S>>;
    type Yield = !;
}

impl<'s, S: SharedConnection, R: RequestStreamRole>
    Start<'s, ReceiverSlot<'s, WithPayload<DataFramesSink<S, R>>>> for WriteDataFrame
{
    type Fut = impl Future<Output = Result<(), WriteErrorOf<S>>>;

    fn start(
        self,
        mut io: ReceiverSlot<'s, WithPayload<DataFramesSink<S, R>>>,
        _: Emitter<'s, !>,
    ) -> Self::Fut {
        async move { write_data_frame(&mut io).await }
    }
}

/// Writes the payload lent in the views of `io` as one DATA frame.
async fn write_data_frame<S, R, A>(io: &mut A) -> Result<(), WriteErrorOf<S>>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = WithPayload<DataFramesSink<S, R>>>,
{
    let mut frame = poll_fn(|cx| {
        io.poll_access(cx, |access, _| {
            let view = access.into_pin();
            let length = view.as_ref().get_ref().payload().len();
            Poll::Ready(view.get_pin_mut().get_mut().http.begin_data_frame(length))
        })
    })
    .await?;
    let mut waiting = WaitingWrite::new();
    poll_fn(|cx| {
        io.poll_access(cx, |access, cx| {
            let view = access.into_pin();
            let payload = view.as_ref().get_ref().payload();
            let http = &mut *view.get_pin_mut().get_mut().http;
            http.poll_data_frame(cx, &mut frame, &mut waiting, payload)
        })
    })
    .await
}

/// A DATA frame that is being written.
struct DataFrameProgress {
    begun: Begun,
    /// Whether the stream took an octet of the frame.
    taken: bool,
    /// The Type and the Length, encoded.
    head: [u8; 2 * VarInt::MAX_ENCODED_LEN],
    head_len: usize,
    head_written: usize,
    /// The length of the payload.
    length: usize,
    payload_written: usize,
}

impl<S: SharedConnection, R: RequestStreamRole> HttpSend<S, R> {
    /// Checks a DATA frame with a payload of `length` octets.
    fn begin_data_frame(&mut self, length: usize) -> Result<DataFrameProgress, WriteErrorOf<S>> {
        let begun = self.begin_data::<!, !>()?;
        let wide = Widen::<u64>::widen(length);
        let encoded_length = VarInt::new(wide)
            .map_err(|_| WriteRequestStreamError::PayloadTooLong { length: wide })?;
        let mut head = [0; 2 * VarInt::MAX_ENCODED_LEN];
        let (r#type, type_len) =
            VarIntField::shortest(VarInt::from(Http3FrameType::Data)).to_encoding();
        let (encoded, length_len) = VarIntField::shortest(encoded_length).to_encoding();
        head[..type_len].copy_from_slice(&r#type[..type_len]);
        head[type_len..type_len + length_len].copy_from_slice(&encoded[..length_len]);
        Ok(DataFrameProgress {
            begun,
            taken: false,
            head,
            head_len: type_len + length_len,
            head_written: 0,
            length,
            payload_written: 0,
        })
    }

    /// Writes on, with the payload taken from `payload`, until the frame is
    /// written or the stream waits.
    fn poll_data_frame(
        &mut self,
        cx: &mut Context<'_>,
        frame: &mut DataFrameProgress,
        waiting: &mut WaitingWrite<S>,
        payload: &[u8],
    ) -> Poll<Result<(), WriteErrorOf<S>>> {
        let DataFrameProgress {
            begun: Begun { stream, stage },
            taken,
            head,
            head_len,
            head_written,
            length,
            payload_written,
        } = frame;
        if self.id() != *stream {
            return Poll::Ready(Err(WriteRequestStreamError::Interrupted));
        }
        let written = ready!(self.poll_frame::<_, WriteErrorOf<S>>(
            cx,
            *stage,
            taken,
            waiting,
            |mut view, cx| loop {
                let (rest, written) = if *head_written < *head_len {
                    (head.get(*head_written..*head_len), &mut *head_written)
                } else if *payload_written < *length {
                    (
                        payload.get(*payload_written..*length),
                        &mut *payload_written,
                    )
                } else {
                    return Poll::Ready(Ok(()));
                };
                // The payload is shorter than the one that the frame began
                // with: the frame is cut short.
                let Some(mut rest) = rest else {
                    return Poll::Ready(Err(SendFailure::Abandoned));
                };
                match ready!(FrameSink::<S>::poll_write(
                    view.as_mut(),
                    cx,
                    &mut rest,
                    &()
                )) {
                    Ok(Some(segment)) => *written += segment.count.get(),
                    Ok(None) => return Poll::Ready(Err(SendFailure::Abandoned)),
                    Err(source) => {
                        return Poll::Ready(Err(SendFailure::<SendErrorOf<S>>::Stream(source)));
                    }
                }
            },
        ))?;
        Poll::Ready(match written {
            Ok(()) => {
                self.step = Step::Ready;
                Ok(())
            }
            Err(failure) => Err(self.head_failed::<!, !>(failure, *taken)),
        })
    }
}
