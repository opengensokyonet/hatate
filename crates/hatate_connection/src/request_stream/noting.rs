//! Writing a frame to the stream: whether the stream took an octet of it, and
//! how the write failed.
use core::{
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Buf;
use hatate_qpack::section::EncodeFieldSectionError;
use hatate_wire::frame::codec::{EncodePayloadError, EncodeTlvError, WriteHeaderError};
use nitori_call::ReceiverFamily;
use nitori_io::{Write, WriteResult, calls::WriteAllError};
use sakuya_var_int::stream::WriteVarIntError;

use crate::message::SendFailure;

/// Writes to the sending end of the family `F` that note whether the end may
/// have taken an octet. The layer's writes report what they take one at a
/// time, and the encoding of a frame that does not complete reports nothing of
/// them, so they are watched here.
pub struct Noting<F>(PhantomData<fn(F) -> F>);

pin_project_lite::pin_project! {
    /// The view of a sending end lent to one poll of a [`Noting`] write.
    pub struct NotingView<'v, V> {
        #[pin]
        pub(super) end: V,
        pub(super) taken: &'v mut bool,
    }
}

impl<F: ReceiverFamily> ReceiverFamily for Noting<F> {
    type ReceiverView<'v>
        = NotingView<'v, F::ReceiverView<'v>>
    where
        Self: 'v;
}

impl<F: Write<()>> Write<()> for Noting<F> {
    type Error = F::Error;
    type Report = F::Report;

    fn poll_write<'v, I: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut I,
        options: &(),
    ) -> Poll<WriteResult<Self, ()>>
    where
        Self: 'v,
    {
        let view = host.project();
        let before = **view.taken;
        // Until the end answers, it may have taken some: this is what stays
        // if it unwinds instead.
        **view.taken = true;
        let written = F::poll_write(view.end, cx, input, options);
        if !matches!(written, Poll::Ready(Ok(Some(_)))) {
            **view.taken = before;
        }
        written
    }
}

/// Why encoding a HEADERS frame failed, as a failure of writing to the sending end: the failure of the
/// layer is kept.
pub(super) fn send_failure<W>(
    error: EncodeTlvError<
        WriteHeaderError<WriteVarIntError<W>, WriteVarIntError<W>>,
        EncodeFieldSectionError<W>,
        sakuya_var_int::VarInt,
    >,
) -> SendFailure<W> {
    match error {
        EncodeTlvError::Header {
            source: WriteHeaderError::Type { source } | WriteHeaderError::Length { source },
        } => var_int_failure(source),
        EncodeTlvError::Payload {
            source:
                EncodePayloadError::Value {
                    source:
                        EncodeFieldSectionError::Prefix { source }
                        | EncodeFieldSectionError::Line { source, .. },
                },
        } => match source {
            WriteAllError::Receiver { source, .. } => SendFailure::Stream(source),
            // The sending end accepted nothing from a nonempty remainder, which a
            // sending end does not do: the frame is cut short, and nothing is
            // known of the stream.
            WriteAllError::WriteZero { .. } => SendFailure::Abandoned,
        },
        // invariant: the field section writes as many bytes as the length it told.
        EncodeTlvError::Payload {
            source: EncodePayloadError::ShortPayload { .. },
        } => {
            unreachable!("a field section writes as many bytes as it is long")
        }
    }
}

/// Why writing an integer failed, as a failure of writing to the sending end.
pub(super) fn var_int_failure<W>(error: WriteVarIntError<W>) -> SendFailure<W> {
    match error {
        WriteVarIntError::Receiver { source, .. } => SendFailure::Stream(source),
        // The sending end accepted nothing from a nonempty remainder, which a
        // sending end does not do: the frame is cut short, and nothing is
        // known of the stream.
        WriteVarIntError::WriteZero { .. } => SendFailure::Abandoned,
    }
}
