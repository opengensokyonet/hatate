use bytes::Buf;
use core::{
    future::poll_fn,
    marker::PhantomData,
    pin::{Pin, pin},
    task::{Context, Poll},
};
use hatate_qpack::section::EncodeFieldSectionError;
use hatate_wire::frame::codec::EncodeFrameError;
use iku_semantics::{
    field::{FieldLine, FieldSection},
    status::StatusCode,
};
use nitori_call::{Call, CallPoll, Lend, Receiver, ReceiverFamily};
use nitori_codec::host::EncodeOperation;
use nitori_io::{Write, WriteResult};

use super::{
    Headers, MessageWriter, PseudoHeaders, RequestStreamWriter, Stage, WriteAllError,
    WriteRequestStreamError, frame, request_facts, var_int_failure,
};
use crate::{
    ConnectionDriver, LayerOf, RequestStreamRole, Server, SharedConnection,
    composition::EncodeHeadersError,
    error::ConnectionEndedError,
    message::{Interrupted as _, SendFailure, SendFamily},
    protocol::{ContentField, Selected, SendRequest, StreamSide, WireRequest},
    qpack_table::{HeadersFrame, SectionToken},
    quic::SendError,
    request_role::{Head, Message as _},
    shared::Operate as _,
};

/// What a HEADERS frame being written leaves behind when the write ends,
/// however it ends.
///
/// Encoding a section that refers to the dynamic table records it as
/// outstanding, which keeps the entries it refers to from being evicted. The
/// record is taken back here only when the peer is not going to decode the
/// section: the write failed with a failure of the stream (the peer stopped
/// it, or the layer ended), or the write was dropped, or cut short, before the
/// stream took an octet of the frame.
///
/// Once the stream took some octets and the write is dropped, or unwinds, the
/// record stays. The peer may decode what reaches it as it comes, so evicting
/// a referred entry would break the MUST NOT of [RFC 9204 §2.1.1]. Resetting
/// the stream does not make this safe: what was sent before a reset may still
/// be delivered ([RFC 9000 §3.2]). What says that the references are no longer
/// outstanding is the Stream Cancellation of the peer's decoder
/// ([RFC 9204 §2.2.2.2]). A peer that never sends it leaves a record that
/// counts towards the bound on outstanding sections.
///
/// Once QUIC accepts the whole frame the writer must advance, even if waking
/// an application task unwinds the operation.
///
/// [RFC 9000 §3.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2
/// [RFC 9204 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.1
/// [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
struct HeaderWrite<'a, S: SharedConnection> {
    writer: &'a mut super::MessageWriter<S>,
    progress: SectionProgress,
    /// Whether the stream may have taken octets of the frame that the peer
    /// can still read.
    taken: bool,
}

enum SectionProgress {
    Writing(Option<SectionToken>),
    Written(Stage),
}

impl<S: SharedConnection> Drop for HeaderWrite<'_, S> {
    fn drop(&mut self) {
        match self.progress {
            SectionProgress::Writing(Some(token)) if !self.taken => self
                .writer
                .connection
                .shared()
                .operate(|driver| driver.rollback_headers(self.writer.id, token)),
            SectionProgress::Writing(_) => {}
            SectionProgress::Written(next) => {
                self.writer.send.complete();
                self.writer.stage = next;
            }
        }
    }
}

/// Writes to the sending end of the family `F` that note whether the end may
/// have taken an octet. The layer's writes report what they take one at a
/// time, and the encoding of a frame that does not complete reports nothing of
/// them, so they are watched here.
pub struct Noting<F>(PhantomData<fn(F) -> F>);

pin_project_lite::pin_project! {
    /// The view of a sending end lent to one poll of a [`Noting`] write.
    pub struct NotingView<'v, V> {
        #[pin]
        pub(crate) end: V,
        pub(crate) taken: &'v mut bool,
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

/// Why encoding a HEADERS frame whose payload is a [`FieldSectionPayload`]
/// failed, as a failure of writing to the sending end: the failure of the
/// layer is kept.
pub(crate) fn send_failure<W>(
    error: EncodeFrameError<W, EncodeFieldSectionError<W>>,
) -> SendFailure<W> {
    match error {
        EncodeFrameError::Type { source } | EncodeFrameError::Length { source } => {
            var_int_failure(source)
        }
        EncodeFrameError::Payload {
            source:
                EncodeFieldSectionError::Prefix { source }
                | EncodeFieldSectionError::Line { source, .. },
        } => match source {
            WriteAllError::Receiver { source, .. } => SendFailure::Stream(source),
            // The sending end accepted nothing from a nonempty remainder, which a
            // sending end does not do: the frame is cut short, and nothing is
            // known of the stream.
            WriteAllError::WriteZero { .. } => SendFailure::Abandoned,
        },
        // invariant: the field section writes as many bytes as the length it told.
        EncodeFrameError::ShortPayload { .. } => {
            unreachable!("a field section writes as many bytes as it is long")
        }
    }
}

impl<S: SharedConnection, R: RequestStreamRole> RequestStreamWriter<S, R> {
    /// Writes a HEADERS frame: the head of the message, an informational
    /// response before it, or its trailers. The field section is encoded
    /// with QPACK against the connection's encoder dynamic table, streaming
    /// the section payload directly into the frame without buffering an
    /// intermediate byte vector.
    ///
    /// # Errors
    ///
    /// [`WriteRequestStreamError`]: the frame breaks a rule and is not
    /// written, the connection has ended, the stream cannot be written, or the
    /// writer was abandoned.
    pub async fn write_headers<H: frame::IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<(), WriteRequestStreamError<SendError<LayerOf<S::Choices>>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        self.write_frame(frame::Headers(headers)).await
    }

    pub(super) async fn send_headers<H: frame::IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<(), WriteRequestStreamError<SendError<LayerOf<S::Choices>>>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        let checked = self.prepare_headers(headers)?.accept()?;
        let mut write = pin!(checked.encode()?);
        poll_fn(|cx| write.as_mut().poll_unless_aborted(cx))
            .await
            .into_result()
    }

    fn prepare_headers<H: frame::IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<CheckedHeaders<'_, S, R, H>, ErrorOf<S>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        if let Some(reason) = self.stream.aborted() {
            return Err(WriteRequestStreamError::aborted(reason));
        }
        if self.stream.send.abandoned() {
            return Err(WriteRequestStreamError::Interrupted);
        }
        let id = self.stream.id;
        let begins_request =
            matches!(self.message.head(), Head::Request) && self.stream.stage == Stage::Head;
        // Do not consume an application's one-shot source after the
        // connection has ended, or for a request that the server said it
        // turns away. The driver checks the end again before encoding.
        self.stream.connection.shared().operate(|driver| {
            if let Some(end) = driver.end_mut() {
                return Err(ConnectionEndedError { end: end.clone() }.into());
            }
            match driver.peer_goaway() {
                Some(goaway) if begins_request && id.get().get() >= goaway.get().get() => {
                    Err(WriteRequestStreamError::Goaway { goaway })
                }
                _ => Ok(()),
            }
        })?;
        // Finish reading the source before checking the whole section.
        // A late invalid line must not cause an earlier QPACK insertion.
        let Headers { pseudo, fields } = headers.into_headers();
        let headers = Headers {
            pseudo: match pseudo {
                PseudoHeaders::Request(r) => {
                    PseudoHeaders::Request(Selected::<S::Composition>::prepare(r))
                }
                PseudoHeaders::Response(status) => PseudoHeaders::Response(status),
                PseudoHeaders::Trailers => PseudoHeaders::Trailers,
            },
            fields: fields.into_iter().collect::<FieldSection<_>>(),
        };
        let message = self.message.head();
        let next = super::checks::headers(
            self.stream.stage,
            &headers,
            &message,
            &self.stream.send.request,
        )?;
        Ok(CheckedHeaders {
            writer: self,
            headers,
            next,
        })
    }
}

type ErrorOf<S> = WriteRequestStreamError<SendError<LayerOf<<S as SharedConnection>::Choices>>>;

type CollectedHeaders<H> = Headers<
    FieldSection<
        FieldLine<<H as frame::IntoHeaders>::NameData, <H as frame::IntoHeaders>::ValueData>,
    >,
    WireRequest,
>;

impl<S: SharedConnection> RequestStreamWriter<S, Server> {
    /// Checks a response for a protocol that takes ownership of the whole
    /// exchange. The protocol checks the final status and fields before
    /// the writer accepts that status. It can then release its queues
    /// during the last successful QUIC write.
    /// Not stable. Use `write_headers` for ordinary HTTP.
    #[doc(hidden)]
    pub fn prepare_response<H: frame::IntoHeaders, E: From<ErrorOf<S>>>(
        &mut self,
        headers: H,
        validate: impl FnOnce(
            StatusCode,
            &FieldSection<FieldLine<H::NameData, H::ValueData>>,
        ) -> Result<(), E>,
    ) -> Result<CheckedHeaders<'_, S, Server, H>, E>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        let checked = self.prepare_headers(headers)?;
        if let Some(status) = checked.final_status() {
            validate(status, &checked.headers.fields)?;
        }
        Ok(checked.accept()?)
    }
}

impl<S: SharedConnection, H: frame::IntoHeaders> CheckedHeaders<'_, S, Server, H> {
    /// The status of this final head. Informationals do not settle a request.
    pub fn final_status(&self) -> Option<StatusCode> {
        match (&self.headers.pseudo, self.writer.stream.stage, self.next) {
            (PseudoHeaders::Response(status), Stage::Head, next) if next != Stage::Head => {
                Some(status.value)
            }
            _ => None,
        }
    }
}

/// A section checked on the original writer, before QPACK encoding.
#[doc(hidden)]
pub struct CheckedHeaders<'a, S: SharedConnection, R: RequestStreamRole, H: frame::IntoHeaders> {
    writer: &'a mut RequestStreamWriter<S, R>,
    headers: CollectedHeaders<H>,
    next: Stage,
}

impl<'a, S: SharedConnection, R: RequestStreamRole, H: frame::IntoHeaders>
    CheckedHeaders<'a, S, R, H>
{
    fn accept(self) -> Result<Self, ErrorOf<S>> {
        let writer = &mut *self.writer;
        if let (Head::Response(state), Stage::Head, PseudoHeaders::Response(response)) = (
            writer.message.head(),
            writer.stream.stage,
            &self.headers.pseudo,
        ) && self.next != Stage::Head
        {
            // Notify tracking parts before encoding. A final status
            // prevents a later declaration of an extended session, even
            // if this section is never submitted to the transport.
            let id = writer.stream.id;
            state.final_response.get_or_insert(response.value);
            writer.stream.send.request.note_final_response();
            if ConnectionDriver::<S::Composition>::TRACKS
                && let Some(reason) = writer.stream.connection.shared().operate(|driver| {
                    driver.final_response(
                        id,
                        StreamSide::Send,
                        response.value,
                        ContentField::in_section(&self.headers.fields),
                        &writer.stream.send.request,
                    )
                })
            {
                writer.stream.send.abort(reason);
                return Err(WriteRequestStreamError::aborted(reason));
            }
        }
        Ok(self)
    }

    /// Encode a checked field section using this connection's QPACK tables.
    /// The returned future borrows the writer until resolved or dropped.
    pub fn encode(self) -> Result<EncodedHeaders<'a, S>, ErrorOf<S>> {
        let Self {
            writer: endpoint,
            headers,
            next,
            ..
        } = self;
        let facts = match (endpoint.message.head(), &headers.pseudo) {
            (Head::Request, PseudoHeaders::Request(pseudo)) => {
                Some(request_facts(pseudo, &headers.fields))
            }
            _ => None,
        };
        let stream = &endpoint.stream;
        let (frame, token) = stream
            .connection
            .shared()
            .operate(|driver| {
                let encoded = driver.encode_headers(stream.id, headers)?;
                if let Some(facts) = &facts {
                    // The reader of the response needs it as soon as the
                    // response comes, which may be before this write
                    // completes.
                    stream.send.request.note_request(facts);
                    driver.request_head_settled(stream.id, facts);
                }
                Ok(encoded)
            })
            .map_err(|error| match error {
                EncodeHeadersError::SettingsPending => WriteRequestStreamError::SettingsPending,
                EncodeHeadersError::ExtendedConnectNotEnabled => {
                    WriteRequestStreamError::ExtendedConnectNotEnabled
                }
                EncodeHeadersError::ConnectionEnded(end) => ConnectionEndedError { end }.into(),
                EncodeHeadersError::PayloadTooLong(length) => {
                    WriteRequestStreamError::PayloadTooLong { length }
                }
            })?;
        let write = HeaderWrite {
            writer: &mut endpoint.stream,
            progress: SectionProgress::Writing(token),
            taken: false,
        };
        let writer = &mut *write.writer;
        writer.send.begin().map_err(|failure| {
            failure.into_error::<_, WriteRequestStreamError<_>>(writer.connection.shared())
        })?;
        Ok(EncodedHeaders {
            write: Some(write),
            call: Call::new(EncodeOperation::new(frame)),
            next,
        })
    }
}

pin_project_lite::pin_project! {
    /// Writes an encoded HEADERS frame. During a poll only the sending end
    /// is touched. Keep the rollback guard in this future, outside the call:
    /// if QUIC unwinds, it must not reborrow a still-borrowed connection.
    #[doc(hidden)]
    #[must_use = "an encoded HEADERS frame still needs to be written"]
    pub struct EncodedHeaders<'a, S: SharedConnection> {
        write: Option<HeaderWrite<'a, S>>,
        #[pin]
        call: Call<Noting<SendFamily<S>>, EncodeOperation<HeadersFrame>>,
        next: Stage,
    }
}

impl<'a, S: SharedConnection> EncodedHeaders<'a, S> {
    /// Writes on as [`poll`](Future::poll) does, unless a protocol part
    /// aborts the request. The abort resets the stream, which wakes a write
    /// that waits. It borrows the connection, which the caller must not hold.
    fn poll_unless_aborted(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<HeadersWritten<'a, S>> {
        if self.as_mut().writer().aborted().is_none() {
            return self.poll(cx);
        }
        Poll::Ready(HeadersWritten {
            write: self
                .project()
                .write
                .take()
                .expect("the write is returned once"),
            result: Err(SendFailure::Abandoned),
        })
    }

    fn writer(self: Pin<&mut Self>) -> &mut MessageWriter<S> {
        let write = self.project().write.as_mut();
        &mut *write.expect("polled after completion").writer
    }
}

impl<'a, S: SharedConnection> Future for EncodedHeaders<'a, S> {
    type Output = HeadersWritten<'a, S>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let write = this.write.as_mut().expect("polled after completion");
        let poll = {
            let stream = write
                .writer
                .send
                .begun()
                .expect("the encoder began this frame");
            let view = pin!(NotingView {
                end: Pin::new(stream).view(),
                taken: &mut write.taken,
            });
            this.call.poll_return_with(Some(Lend::Fixed(view)), cx)
        };
        let result = match poll {
            CallPoll::Pending => return Poll::Pending,
            CallPoll::NeedsView | CallPoll::Releasable => unreachable!("a fixed view was lent"),
            CallPoll::Ready(Ok(_)) => {
                write.progress = SectionProgress::Written(*this.next);
                Ok(())
            }
            CallPoll::Ready(Err(error)) => {
                let failure = send_failure(error);
                // WriteZero cut the frame short. Leave that writer abandoned.
                if !matches!(failure, SendFailure::Abandoned) {
                    // The stream failed: the peer reads no more of it.
                    write.taken = false;
                    write.writer.send.complete();
                }
                Err(failure)
            }
        };
        Poll::Ready(HeadersWritten {
            write: this.write.take().expect("the write is returned once"),
            result,
        })
    }
}

/// A completed poll. Translate failures and release the QPACK guard after
/// the caller has finished its connection operation.
#[doc(hidden)]
pub struct HeadersWritten<'a, S: SharedConnection> {
    write: HeaderWrite<'a, S>,
    result: Result<(), SendFailure<SendError<LayerOf<S::Choices>>>>,
}

impl<S: SharedConnection> HeadersWritten<'_, S> {
    pub fn complete(&self) -> bool {
        self.result.is_ok()
    }

    pub fn into_result(self) -> Result<(), ErrorOf<S>> {
        let Self { write, result } = self;
        result.map_err(|failure| write.writer.failed(failure))
    }
}
