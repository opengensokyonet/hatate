//! A DATA frame can use a writer borrowed for the entire operation or
//! one the owner lends anew on each poll. Both run the same frame codec.
use super::{
    DataFramesSink, DataPayloadSink, MessageWriter, WriteRequestStreamError, checks,
    var_int_failure,
};
use crate::{
    Data, LayerOf, SharedConnection,
    message::{Interrupted as _, SendFailure, SendFamily},
    quic::SendError,
    waiting::Waiting,
};
use core::{
    future::poll_fn,
    pin::{Pin, pin},
    task::Poll,
};
use hatate_wire::frame::{Frame, Http3FrameType, NewFrameError, codec::EncodeFrameError};
use nitori_call::{
    CallSlot, Emitter, IntoReceiverAccess, LentAccess as _, LentSlot, Operation, ProvideAccess,
    Receiver, ReceiverAccess, Start,
};
use nitori_codec::{EncodeInto, Widen, host::EncodeOperation};
use nitori_io::{AtEnd, ExactLen};

pub(super) trait WithWriter<S: SharedConnection> {
    fn with_writer<T>(&mut self, apply: impl FnOnce(&mut MessageWriter<S>) -> T) -> T;
}
impl<S: SharedConnection> WithWriter<S> for MessageWriter<S> {
    fn with_writer<T>(&mut self, apply: impl FnOnce(&mut MessageWriter<S>) -> T) -> T {
        apply(self)
    }
}
impl<S: SharedConnection> WithWriter<S> for LentSlot<'_, DataFramesSink<S>> {
    fn with_writer<T>(&mut self, apply: impl FnOnce(&mut MessageWriter<S>) -> T) -> T {
        self.with(|view| apply(view.into_pin().get_mut().writer))
    }
}

/// Encodes a payload directly into one DATA frame. The caller lends
/// the same writer for the duration of each poll, without interleaving
/// any other writes, and abandons it if this call is cancelled. The
/// operation returns the payload encoder's output to its owner.
impl<S, P, O, E> Operation<DataFramesSink<S>> for Data<P>
where
    S: SharedConnection,
    P: IntoReceiverAccess,
    P::Access: ReceiverAccess<Family: ExactLen<Length: Widen<u64>>>,
    for<'s, 'a> P::Access: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
{
    type Output = Result<
        O,
        WriteRequestStreamError<
            SendError<LayerOf<S::Choices>>,
            <<P::Access as ReceiverAccess>::Family as AtEnd>::RemainderError,
            E,
        >,
    >;
    type Yield = !;
}
impl<'v, S, P, O, E> Start<'v, LentSlot<'v, DataFramesSink<S>>> for Data<P>
where
    S: SharedConnection,
    P: IntoReceiverAccess,
    P::Access: ReceiverAccess<Family: ExactLen<Length: Widen<u64>>>,
    for<'s, 'a> P::Access: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
{
    type Fut = impl Future<Output = <Self as Operation<DataFramesSink<S>>>::Output>;
    fn start(self, mut io: LentSlot<'v, DataFramesSink<S>>, _: Emitter<'v, !>) -> Self::Fut {
        async move { send_data(&mut io, self.0.into_receiver_access()).await }
    }
}

pub(super) async fn send_data<S: SharedConnection, P, O, E>(
    target: &mut impl WithWriter<S>,
    payload: P,
) -> Result<
    O,
    WriteRequestStreamError<
        SendError<LayerOf<S::Choices>>,
        <P::AccessFamily as AtEnd>::RemainderError,
        E,
    >,
>
where
    P: ProvideAccess<AccessFamily: ExactLen<Length: Widen<u64>>>,
    for<'s, 'a> P: EncodeInto<DataPayloadSink<'s, 'a, S>, Output = O, Error = E>,
{
    target.with_writer(|writer| {
        if let Some(reason) = writer.aborted() {
            return Err(WriteRequestStreamError::aborted(reason));
        }
        if writer.send.abandoned() {
            return Err(WriteRequestStreamError::Interrupted);
        }
        if let Some(ended) = crate::message::connection_ended(writer.connection.shared()) {
            return Err(ended.into());
        }
        checks::data(writer.stage)
    })?;
    let mut waiting = Waiting::new();
    let frame = {
        // The payload may wait for its own length.
        let mut frame = pin!(Frame::new_async(Http3FrameType::Data, payload));
        poll_fn(|cx| match frame.as_mut().poll(cx) {
            Poll::Ready(frame) => Poll::Ready(Ok(frame)),
            Poll::Pending => match target.with_writer(|writer| writer.waits(&mut waiting, cx)) {
                Some(reason) => Poll::Ready(Err(WriteRequestStreamError::aborted(reason))),
                None => Poll::Pending,
            },
        })
        .await?
    }
    .map_err(|error| match error {
        NewFrameError::Length { source } => {
            WriteRequestStreamError::PayloadLengthUnknown { source }
        }
        NewFrameError::TooLong { length } => WriteRequestStreamError::PayloadTooLong { length },
        // invariant: DATA is a type of HTTP/3, not of HTTP/2.
        NewFrameError::Http2Type { .. } => {
            unreachable!("DATA is not a frame type of HTTP/2")
        }
    })?;
    let mut op = Some(EncodeOperation::new(frame));
    let mut call = pin!(CallSlot::<SendFamily<S>, _>::new());
    poll_fn(|cx| {
        target.with_writer(|writer| {
            if let Some(reason) = writer.aborted() {
                return Poll::Ready(Err(WriteRequestStreamError::aborted(reason)));
            }
            let stream = if op.is_some() {
                writer.send.begin().map_err(|failure| {
                    failure.into_error::<_, WriteRequestStreamError<_, _, E>>(
                        writer.connection.shared(),
                    )
                })?
            } else {
                writer
                    .send
                    .begun()
                    .ok_or(WriteRequestStreamError::Interrupted)?
            };
            let polled = call
                .as_mut()
                .poll_with(pin!(Pin::new(stream).view()), cx, |_| op.take());
            let Poll::Ready(outcome) = polled else {
                return match writer.waits(&mut waiting, cx) {
                    Some(reason) => Poll::Ready(Err(WriteRequestStreamError::aborted(reason))),
                    None => Poll::Pending,
                };
            };
            // A poll starts the encoding or resumes it. Nothing can remove
            // the operation while the DATA frame is in progress.
            Poll::Ready(
                match outcome.expect("started the frame on the first poll") {
                    Ok(written) => {
                        writer.send.complete();
                        Ok(written.payload)
                    }
                    Err(
                        EncodeFrameError::Type { source } | EncodeFrameError::Length { source },
                    ) => {
                        let failure = var_int_failure(source);
                        // WriteZero cut the frame short. Leave that writer
                        // abandoned.
                        if !matches!(failure, SendFailure::Abandoned) {
                            // The stream cannot be written any more.
                            writer.send.complete();
                        }
                        Err(writer.failed::<WriteRequestStreamError<_, _, E>>(failure))
                    }
                    // An abort that came since the write looked for one
                    // fails the payload as well.
                    Err(EncodeFrameError::ShortPayload { source }) => Err(writer.aborted().map_or(
                        WriteRequestStreamError::PayloadLength { source },
                        WriteRequestStreamError::aborted,
                    )),
                    Err(EncodeFrameError::Payload { source }) => Err(writer.aborted().map_or(
                        WriteRequestStreamError::Payload { source },
                        WriteRequestStreamError::aborted,
                    )),
                },
            )
        })
    })
    .await
}
