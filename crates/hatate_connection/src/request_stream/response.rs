//! The responses of a protocol part that takes a whole exchange over: what the
//! final response settles is done in the same borrow of the connection as
//! reading its head, or as the last write of it.
use core::{
    pin::Pin,
    task::{Context, Poll},
};

use iku_semantics::{
    field::{FieldLine, FieldSection},
    status::StatusCode,
};
use nitori_call::{CallSlot, ReceiverAccess};
use nitori_codec::host::EncodeOperation;
use nitori_driver::{
    call::RootOf,
    driver::{AuthorizedNeed, Lend, Lent},
};

use super::{
    IntoHeaders,
    checks::Stage,
    collect::CollectHeaders,
    frame::{Decoded, next_frame_with},
    headers::{Checked, Prepared, Section},
    lend::with_http,
    receive::{HttpReceiveSource, ReadErrorOf},
    section::BuiltBy,
    send::{FrameSink, HttpSend, SendErrorOf, SendState, WriteErrorOf},
};
use crate::{
    Client, ConnectionComposition, ReadRequestStreamError, Server, SharedConnection,
    message::SendFailure,
    protocol::{ContentField, Selected, SendRequest},
    qpack_table,
};

type DriverOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Driver;

/// Reads the next head of the response with the builder `B`, for a protocol
/// part that owns the request. If it is the final one, `settled` gets the
/// components `N` of the connection in the borrow in which it was decoded:
/// nothing else on the connection sees the response before. That is also so
/// when the builder failed, and not when a part aborted the request for it.
///
/// Fails with [`ReadRequestStreamError::Failed`] once the head of the message
/// is behind. Not stable.
#[doc(hidden)]
pub async fn read_response_with<A, S, B, N>(
    io: &mut A,
    proof: N::Proof,
    mut settled: impl for<'a> FnMut(
        Lent<'a, DriverOf<S>, RootOf<DriverOf<S>>, N>,
        StatusCode,
        Option<ContentField>,
    ),
) -> Result<BuiltBy<B>, ReadErrorOf<S>>
where
    S: SharedConnection,
    A: ReceiverAccess<Family = HttpReceiveSource<S, Client>>,
    B: CollectHeaders<S>,
    N: AuthorizedNeed,
    DriverOf<S>: Lend<RootOf<DriverOf<S>>, N>,
{
    if with_http(io, |http| http.past_head()).await {
        return Err(ReadRequestStreamError::Failed);
    }
    let mut proof = Some(nitori_driver::driver::AuthorizedProof::<N>::new(proof));
    let frame = next_frame_with::<A, S, Client, B>(
        io,
        &mut |driver: &mut crate::ConnectionOp<'_, S::Composition>, status, content| {
            driver
                .lend_checked::<N, _>(proof.take().expect("one final response"), |needs| {
                    settled(needs, status, content)
                })
                // invariant: the section was decoded in this borrow of the
                // connection, which is live.
                .expect("the connection is live");
        },
    )
    .await?;
    match frame {
        Some(Decoded::Headers(built)) => Ok(built),
        // No content and no end comes before the head of a message: the
        // access lent the component of another stream.
        Some(Decoded::Data(_)) | None => Err(ReadRequestStreamError::Interrupted),
    }
}

impl<S: SharedConnection> HttpSend<S, Server> {
    /// Checks a head of the response for a protocol part that owns the
    /// exchange, which can then settle it in the same borrow of the connection
    /// as the last write. Trailers are for [`HeadersFrame`](super::HeadersFrame),
    /// which looks at the request again while they wait.
    ///
    /// `validate` sees the status and the fields of a final response that
    /// follows the rules of HTTP, before it is taken for writing: if it fails,
    /// the writer is as it was. Not stable.
    ///
    /// # Errors
    ///
    /// That of [`HeadersFrame`](super::HeadersFrame), or that of `validate`.
    #[doc(hidden)]
    pub fn prepare_response<H: IntoHeaders, X: From<WriteErrorOf<S>>>(
        &mut self,
        headers: H,
        validate: impl FnOnce(
            StatusCode,
            &FieldSection<FieldLine<H::NameData, H::ValueData>>,
        ) -> Result<(), X>,
    ) -> Result<CheckedHeaders<'_, S, H>, X>
    where
        Selected<<S as SharedConnection>::Composition>: SendRequest<H::Request>,
    {
        let http = &mut self.0.0;
        if http.request.writing() {
            return Err(http
                .refused::<WriteErrorOf<S>>(crate::WriteRequestStreamError::WriteBusy)
                .into());
        }
        let checked = http.check(headers)?;
        if let Some(status) = checked.final_status() {
            validate(status, &checked.headers.fields)?;
        }
        http.accept(&checked)?;
        Ok(CheckedHeaders { http, checked })
    }
}

/// A head of a response that was checked, and is not encoded yet. Not stable.
#[doc(hidden)]
pub struct CheckedHeaders<'a, S: SharedConnection, H: IntoHeaders> {
    http: &'a mut SendState<S, Server>,
    checked: Checked<H>,
}

impl<'a, S: SharedConnection, H: IntoHeaders> CheckedHeaders<'a, S, H> {
    /// The status, unless the response is informational.
    pub const fn final_status(&self) -> Option<StatusCode> {
        self.checked.final_status()
    }

    /// Encodes the head with QPACK.
    ///
    /// # Errors
    ///
    /// That of [`HeadersFrame`](super::HeadersFrame).
    pub fn encode(self) -> Result<EncodedHeaders<'a, S>, WriteErrorOf<S>> {
        let Self { http, checked } = self;
        let Prepared {
            frame,
            section,
            stage,
            next,
        } = http.encode(checked)?;
        Ok(EncodedHeaders {
            write: Some(HeadersWrite {
                http,
                section,
                stage,
                next,
            }),
            operation: Some(EncodeOperation::new(frame)),
            call: CallSlot::new(),
        })
    }
}

struct HeadersWrite<'a, S: SharedConnection> {
    http: &'a mut SendState<S, Server>,
    section: Section<S>,
    stage: Stage,
    next: Stage,
}

pin_project_lite::pin_project! {
    /// Writes an encoded head. A poll touches the sending end only, and not
    /// the connection, which the caller may have borrowed. If the poll
    /// unwinds, the QPACK references of the section are given back when this
    /// is dropped, once that borrow is over. Not stable.
    #[doc(hidden)]
    #[must_use = "an encoded head is still to be written"]
    pub struct EncodedHeaders<'a, S: SharedConnection> {
        write: Option<HeadersWrite<'a, S>>,
        operation: Option<EncodeOperation<qpack_table::HeadersFrame>>,
        #[pin]
        call: CallSlot<FrameSink<S>, EncodeOperation<qpack_table::HeadersFrame>>,
    }
}

impl<'a, S: SharedConnection> Future for EncodedHeaders<'a, S> {
    type Output = HeadersWritten<'a, S>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<HeadersWritten<'a, S>> {
        let this = self.project();
        let mut call = this.call;
        let HeadersWrite {
            http,
            section,
            stage,
            next,
        } = this.write.as_mut().expect("polled after completion");
        let polled = http.poll_stream(cx, *stage, &mut section.taken, |view, cx| {
            call.as_mut().poll_with(view, cx, |_| this.operation.take())
        });
        let result = match polled {
            Some(Poll::Pending) => return Poll::Pending,
            Some(Poll::Ready(written)) => {
                // invariant: the first poll starts the operation.
                let written = written.expect("the frame is being written");
                http.headers_written(section, *next, written)
            }
            // An abort reset the stream.
            None => Err(SendFailure::Abandoned),
        };
        Poll::Ready(HeadersWritten {
            // invariant: it was there above.
            write: this.write.take().expect("the write is under way"),
            result,
        })
    }
}

/// How the write of a head ended. Not stable.
#[doc(hidden)]
#[must_use = "the failure of the write is reported by `into_result`"]
pub struct HeadersWritten<'a, S: SharedConnection> {
    write: HeadersWrite<'a, S>,
    result: Result<(), SendFailure<SendErrorOf<S>>>,
}

impl<S: SharedConnection> HeadersWritten<'_, S> {
    /// Whether the head was written to its last octet.
    pub const fn complete(&self) -> bool {
        self.result.is_ok()
    }

    /// The result of the write. This borrows the connection.
    ///
    /// # Errors
    ///
    /// That of [`HeadersFrame`](super::HeadersFrame).
    pub fn into_result(self) -> Result<(), WriteErrorOf<S>> {
        let Self {
            write: HeadersWrite { http, .. },
            result,
        } = self;
        result.map_err(|failure| http.failed(failure))
    }
}
