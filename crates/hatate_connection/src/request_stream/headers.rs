//! Writing a HEADERS frame.
use core::{pin::pin, task::Poll};

use hatate_wire::Role;
use iku_semantics::{
    field::{FieldLine, FieldSection},
    status::StatusCode,
};
use nitori_call::{CallSlot, Operation, ReceiverAccess};
use nitori_codec::{EncodeOn, host::EncodeOperation};

use super::{
    IntoHeaders,
    checks::{self, Stage, request_facts},
    noting::send_failure,
    send::{
        FrameSink, HttpSend, HttpSendSource, SendErrorOf, Step, WriteErrorOf, poll_stream,
        with_http,
    },
};
use crate::{
    ConnectionDriver, Headers, PseudoHeaders, RequestStreamRole, SharedConnection,
    WriteRequestStreamError,
    composition::EncodeHeadersError,
    error::ConnectionEndedError,
    message::{Interrupted as _, SendFailure},
    protocol::{ContentField, Selected, SendRequest, StreamSide, WireRequest},
    qpack_table::{self, SectionToken},
    quic::StreamId,
    shared::Operate as _,
    unwinding::Steps,
};

/// A HEADERS frame with the head or the trailers `H`, encoded into a
/// [`RequestStreamWriter`](super::RequestStreamWriter).
///
/// The headers are checked before QPACK encodes them, and nothing is written
/// if they break a rule. Encoding again after a write that was dropped before
/// the stream took an octet starts from the same QPACK state. So does encoding
/// another one while such a write still waits, which is interrupted then.
///
/// A server may answer before it read the request. If the request turns out to
/// be a CONNECT request, trailers after a successful response are refused
/// ([`WriteRequestStreamError::HeadersInTunnel`]). A write of them that waits
/// for the stream to take a first octet looks at the request again when it is
/// polled next, but reading the request does not wake it. Trailers of which the
/// stream took an octet before are written to their end, and the client of a
/// CONNECT request fails the connection for them.
#[derive(Clone, Copy, Debug)]
pub struct HeadersFrame<H>(pub H);

/// An encoded section, and what is to become of the QPACK references it holds
/// if it is not written.
pub(super) struct Section<S: SharedConnection> {
    shared: Option<S>,
    id: StreamId,
    /// Which one it is of the sections of the stream ([`LastSection`]).
    number: u64,
    /// The section, if it refers to the dynamic table.
    token: Option<SectionToken>,
    /// Whether the peer may read an octet of the frame. It may then decode the
    /// section, so the references stay until its decoder says otherwise.
    pub(super) taken: bool,
}

impl<S: SharedConnection> Drop for Section<S> {
    fn drop(&mut self) {
        let Some(shared) = self.shared.take() else {
            return;
        };
        // The host may panic both when borrowing for rollback and on drop.
        let mut steps = Steps::new();
        if let (Some(token), false) = (self.token, self.taken) {
            steps.run(|| shared.operate(|driver| driver.rollback_headers(self.id, token)));
        }
        steps.run(|| drop(shared));
        steps.finish();
    }
}

/// The section that was encoded last for a stream.
///
/// The decoder of the peer acknowledges the sections of a stream in the order
/// in which it reads them, and the encoder counts on that being the order in
/// which they were encoded. So one that was not written is given up before the
/// next one is encoded, and is not written after that.
#[derive(Debug, Default)]
pub(super) struct LastSection {
    /// How many sections were encoded, which is the number of the last one.
    number: u64,
    /// The section, if it refers to the dynamic table and was not written yet.
    unwritten: Option<SectionToken>,
}

/// The headers of `H` with all their lines, checked against the message.
pub(super) struct Checked<H: IntoHeaders> {
    pub(super) headers: CollectedHeaders<H>,
    /// The stage of the message they were checked at, and the one after them.
    stage: Stage,
    next: Stage,
}

type CollectedHeaders<H> = Headers<
    FieldSection<FieldLine<<H as IntoHeaders>::NameData, <H as IntoHeaders>::ValueData>>,
    WireRequest,
>;

impl<H: IntoHeaders> Checked<H> {
    /// The status, if this is the head of the final response.
    pub(super) const fn final_status(&self) -> Option<StatusCode> {
        match (&self.headers.pseudo, self.stage, self.next) {
            (_, _, Stage::Head) => None,
            (PseudoHeaders::Response(status), Stage::Head, _) => Some(status.value),
            _ => None,
        }
    }
}

/// A HEADERS frame ready to be written.
pub(super) struct Prepared<S: SharedConnection> {
    pub(super) frame: qpack_table::HeadersFrame,
    pub(super) section: Section<S>,
    /// The stage it was checked at, and the one after it.
    pub(super) stage: Stage,
    pub(super) next: Stage,
}

/// What writing a frame of the connection `S` gives.
type FrameWritten<S> =
    <EncodeOperation<qpack_table::HeadersFrame> as Operation<FrameSink<S>>>::Output;

impl<'x, A, S, R, H> EncodeOn<&'x mut A> for HeadersFrame<H>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpSendSource<S, R>>,
    H: IntoHeaders,
    Selected<S::Composition>: SendRequest<H::Request>,
{
    type Output = ();
    type Error = WriteErrorOf<S>;
    type EncodingOn = impl Future<Output = Result<(), Self::Error>>;

    fn encode_on(self, io: &'x mut A) -> Self::EncodingOn {
        async move {
            // Dropped last: the other writes are woken once the section is
            // given up.
            let (mut waiting, prepared) = with_http(io, |http| {
                let checked = http.check(self.0)?;
                http.accept(&checked)?;
                http.encode(checked)
                    .map(|prepared| (http.waiting(), prepared))
            })
            .await?;
            let Prepared {
                frame,
                mut section,
                stage,
                next,
            } = prepared;
            let mut operation = Some(EncodeOperation::new(frame));
            let mut call = pin!(CallSlot::<FrameSink<S>, _>::new());
            poll_stream(io, &mut waiting, |http, waiting, cx| {
                if http.last_section.number != section.number {
                    return Poll::Ready(Err(http.failed(SendFailure::Abandoned)));
                }
                // The request may have become known while the frame waited. If
                // another write is inside a frame, that comes first.
                if !section.taken
                    && http.step == Step::Ready
                    && checks::in_tunnel(stage, &http.request)
                {
                    let refused = WriteRequestStreamError::HeadersInTunnel;
                    return Poll::Ready(Err(http.refused(refused)));
                }
                let taken = &mut section.taken;
                http.poll_frame::<_, WriteErrorOf<S>>(cx, stage, taken, waiting, |view, cx| {
                    call.as_mut().poll_with(view, cx, |_| operation.take())
                })
                .map(|written| {
                    // invariant: the first poll starts the operation.
                    let written = written?.expect("the frame is being written");
                    http.headers_written(&mut section, next, written)
                        .map_err(|failure| http.failed(failure))
                })
            })
            .await
        }
    }
}

impl<S: SharedConnection, R: RequestStreamRole> HttpSend<S, R> {
    /// Takes all the lines of `headers`, and checks them against the message.
    pub(super) fn check<H: IntoHeaders>(
        &mut self,
        headers: H,
    ) -> Result<Checked<H>, WriteErrorOf<S>>
    where
        Selected<S::Composition>: SendRequest<H::Request>,
    {
        self.ready::<WriteErrorOf<S>>()?;
        let id = self.id;
        let stage = self.stage;
        let begins_request = R::ROLE == Role::Client && stage == Stage::Head;
        // The headers are not taken apart after the connection ended, or for
        // a request that the server said it turns away.
        let turned_away = self.connection.shared().operate(|driver| {
            if let Some(end) = driver.end_mut() {
                return Err(ConnectionEndedError { end: end.clone() }.into());
            }
            match driver.peer_goaway() {
                Some(goaway) if begins_request && id.get().get() >= goaway.get().get() => {
                    Err(WriteRequestStreamError::Goaway { goaway })
                }
                _ => Ok(()),
            }
        });
        // The request may have been aborted before the server said so.
        turned_away.map_err(|failure| self.refused(failure))?;
        // All the lines are taken before the section is checked, so that a
        // late invalid one causes no insertion in the QPACK table.
        let Headers { pseudo, fields } = headers.into_headers();
        let headers = Headers {
            pseudo: match pseudo {
                PseudoHeaders::Request(request) => {
                    PseudoHeaders::Request(Selected::<S::Composition>::prepare(request))
                }
                PseudoHeaders::Response(status) => PseudoHeaders::Response(status),
                PseudoHeaders::Trailers => PseudoHeaders::Trailers,
            },
            fields: fields.into_iter().collect::<FieldSection<_>>(),
        };
        // The application may have read the request as it gave the lines, which
        // may have aborted it.
        let next = checks::headers(stage, &headers, R::ROLE, &self.request)
            .map_err(|failure| self.refused(failure))?;
        Ok(Checked {
            headers,
            stage,
            next,
        })
    }

    /// Takes the head of the final response, if `checked` is one: the parts
    /// are told of its status before it is encoded, and may abort the request
    /// for it.
    pub(super) fn accept<H: IntoHeaders>(
        &mut self,
        checked: &Checked<H>,
    ) -> Result<(), WriteErrorOf<S>> {
        let Some(status) = checked.final_status() else {
            return Ok(());
        };
        self.request.note_final_response();
        if !ConnectionDriver::<S::Composition>::TRACKS {
            return Ok(());
        }
        let content = ContentField::in_section(&checked.headers.fields);
        let abort = self.connection.shared().operate(|driver| {
            driver.final_response(self.id, StreamSide::Send, status, content, &self.request)
        });
        match abort {
            Some(reason) => {
                self.abort(reason);
                Err(WriteRequestStreamError::aborted(reason))
            }
            None => Ok(()),
        }
    }

    /// Encodes headers with QPACK, and gives up the section that was encoded
    /// before if nothing of it was written.
    pub(super) fn encode<H: IntoHeaders>(
        &mut self,
        Checked {
            headers,
            stage,
            next,
        }: Checked<H>,
    ) -> Result<Prepared<S>, WriteErrorOf<S>> {
        let id = self.id;
        let facts = match &headers.pseudo {
            PseudoHeaders::Request(pseudo) => Some(request_facts(pseudo, &headers.fields)),
            PseudoHeaders::Response(_) | PseudoHeaders::Trailers => None,
        };
        // Before it is encoded: the write of the other one ends even if this
        // fails.
        self.last_section.number += 1;
        let number = self.last_section.number;
        let given_up = self.last_section.unwritten.take();
        // It gives the references back also if a task that is woken as the
        // connection is given back panics.
        let mut section = Section {
            shared: Some(self.connection.shared().clone()),
            id,
            number,
            token: None,
            taken: false,
        };
        let encoded = self.connection.shared().operate(|driver| {
            if let Some(token) = given_up {
                driver.rollback_headers(id, token);
            }
            let (frame, token) = driver.encode_headers(id, headers)?;
            section.token = token;
            if let Some(facts) = &facts {
                // The response may come before this write completes, and its
                // reader needs them.
                self.request.note_request(facts);
                driver.request_head_settled(id, facts);
            }
            Ok(frame)
        });
        let frame = encoded.map_err(|error| {
            self.refused(match error {
                EncodeHeadersError::SettingsPending => WriteRequestStreamError::SettingsPending,
                EncodeHeadersError::ExtendedConnectNotEnabled => {
                    WriteRequestStreamError::ExtendedConnectNotEnabled
                }
                EncodeHeadersError::ConnectionEnded(end) => ConnectionEndedError { end }.into(),
                EncodeHeadersError::PayloadTooLong(length) => {
                    WriteRequestStreamError::PayloadTooLong {
                        length: length.into(),
                    }
                }
            })
        })?;
        self.last_section.unwritten = section.token;
        Ok(Prepared {
            frame,
            section,
            stage,
            next,
        })
    }

    /// The write of a frame that holds `section` is over, as `written` says,
    /// and the message is at `next` if the frame was written. This does not
    /// borrow the connection.
    pub(super) fn headers_written(
        &mut self,
        section: &mut Section<S>,
        next: Stage,
        written: FrameWritten<S>,
    ) -> Result<(), SendFailure<SendErrorOf<S>>> {
        match written {
            Ok(_) => {
                if R::ROLE == Role::Client && self.stage == Stage::Head {
                    self.request.note_head_written();
                }
                self.stage = next;
                self.step = Step::Ready;
                self.last_section.unwritten = None;
                Ok(())
            }
            Err(error) => {
                let failure = send_failure(error);
                if let SendFailure::Stream(_) = failure {
                    // The peer reads no more of the stream.
                    section.taken = false;
                    self.step = Step::Ready;
                }
                Err(failure)
            }
        }
    }
}
