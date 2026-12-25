//! The steps of a reader through the stages of a message: reading the next
//! frame, checking it against the stage the reader is in, and moving the
//! stage on.
use hatate_wire::{
    Role,
    stream::{FrameStream, FrameStreamParts, ReadFirstFrameError},
};
use iku_semantics::status::{StatusClass, StatusCode};
use nitori_call::OnReceiver;

use super::{
    Breach, Content, Head, Input, MessageReader, ReaderError, ReceivedLineOf, RequestStreamReader,
    Stage, StartOf, Step, next_head, read_section, request_content, response_content,
};
use crate::{
    BuildHeaders, ConnectionDriver, HeadersKind, ReadRequestStreamError, RequestStreamRole,
    SharedConnection,
    error::FrameOrderError,
    head::{self, MalformedMessageError},
    protocol::{ContentField, ReadRequest, Selected, StreamSide},
    request_record::MethodClass,
    request_role::{Head as MessageHead, Message as _},
    state::RequestFrames,
};

impl<S: SharedConnection, R: RequestStreamRole> RequestStreamReader<S, R> {
    pub(super) async fn step<B: BuildHeaders>(
        &mut self,
        settled: impl FnMut(&mut ConnectionDriver<S::Composition>, StatusCode, Option<ContentField>),
    ) -> Result<Step<Result<B::Output, B::Error>>, ReaderError<S>>
    where
        B::Start: for<'m> From<StartOf<'m, B::Request, S::Choices>>,
        B::Line: From<ReceivedLineOf<S::Choices>>,
        Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
    {
        match self.stream.stage {
            Stage::Ended => return Ok(Step::End),
            Stage::Failed => return Err(ReadRequestStreamError::Failed),
            _ => {}
        }
        if let Some(reason) = self.stream.aborted() {
            return Err(ReadRequestStreamError::aborted(reason));
        }
        if self.stream.reading_section {
            // A read was dropped in the middle of a field section.
            return Err(self.stream.interrupted());
        }
        if matches!(self.stream.input, Input::Unread(_)) && !self.read_first_frame().await? {
            return self.stream.end();
        }
        match next_head(&mut self.stream).await? {
            Head::Data { .. } if self.stream.stage == Stage::Head => {
                let error = match R::ROLE {
                    Role::Server => FrameOrderError::RequestWithoutHeaders,
                    Role::Client => FrameOrderError::ResponseWithoutHeaders,
                };
                Err(self.stream.fail_connection(Breach::FrameOrder(error)))
            }
            Head::Data { length } => self.stream.data(length),
            Head::Headers => self.headers::<B>(settled).await,
            Head::PushPromise => Err(self.stream.fail_connection(Breach::PushNotAllowed)),
            Head::End => self.stream.end(),
        }
    }

    /// Reads the first frame of a stream that was not read: whether there is
    /// one, or the stream ended before it.
    ///
    /// The receiving end is borrowed by the read, as it is by the reads that
    /// follow: one dropped before the first byte of the frame leaves it as it
    /// was, and one dropped after it leaves the stream refusing the next read.
    async fn read_first_frame(&mut self) -> Result<bool, ReaderError<S>> {
        let MessageReader {
            input,
            request,
            cancellation,
            ..
        } = &mut self.stream;
        let Input::Unread(io) = input else {
            return Ok(true);
        };
        let read = RequestFrames::<S::Composition>::read::<OnReceiver, _>(io, R::ROLE);
        let read = match cancellation.unless_aborted(request, read).await {
            Ok(read) => read,
            Err(reason) => return Err(self.stream.abort(reason)),
        };
        match read {
            Ok(Some(state)) => {
                let Input::Unread(io) = core::mem::replace(&mut self.stream.input, Input::Gone)
                else {
                    unreachable!("the input was unread above")
                };
                self.stream.input =
                    Input::First(FrameStream::from_parts(FrameStreamParts { io, state }));
                Ok(true)
            }
            // The stream ended: `end` gives the stream up as one that is done.
            Ok(None) => Ok(false),
            Err(ReadFirstFrameError::Refused { .. }) => Err(self.stream.interrupted()),
            // The receiving end stays with the reader until the failure is
            // handled, which gives it up as done: it is not dropped here,
            // which would stop a peer that may have reset the stream
            // ([RFC 9000 §3.5]).
            //
            // [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
            Err(error) => Err(self.stream.read_failed(error.into())),
        }
    }

    /// A HEADERS frame came: the head of the request or of a response, or
    /// trailers.
    async fn headers<B: BuildHeaders>(
        &mut self,
        mut settled: impl FnMut(&mut ConnectionDriver<S::Composition>, StatusCode, Option<ContentField>),
    ) -> Result<Step<Result<B::Output, B::Error>>, ReaderError<S>>
    where
        B::Start: for<'m> From<StartOf<'m, B::Request, S::Choices>>,
        B::Line: From<ReceivedLineOf<S::Choices>>,
        Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
    {
        let kind = if self.stream.stage == Stage::Head {
            match R::ROLE {
                Role::Server => HeadersKind::Request,
                Role::Client => HeadersKind::Response,
            }
        } else {
            self.stream.trailers_kind()?
        };
        let Some(frames) = self.stream.input.frames_mut() else {
            return Err(ReadRequestStreamError::Failed);
        };
        self.stream.reading_section = true;
        let id = self.stream.id;
        let request = &self.stream.request;
        let mut abort = None;
        let read = self
            .stream
            .cancellation
            .unless_aborted(
                request,
                read_section::<S, B>(
                    self.stream.connection.shared(),
                    id,
                    frames,
                    kind,
                    |driver, section| match &section.message {
                        head::Message::Request(facts) => {
                            request.note_request(facts);
                            driver.request_head_settled(id, facts);
                        }
                        &head::Message::Response { status, content }
                            if status.class() != StatusClass::Informational =>
                        {
                            request.note_final_response();
                            abort = driver.final_response(
                                id,
                                StreamSide::Receive,
                                status,
                                content,
                                request,
                            );
                            if abort.is_none() {
                                settled(driver, status, content);
                            }
                        }
                        head::Message::Response { .. } | head::Message::Trailers => {}
                    },
                ),
            )
            .await;
        self.stream.reading_section = false;
        let read = match read {
            Ok(read) => read,
            Err(reason) => return Err(self.stream.abort(reason)),
        };
        let section = read.map_err(|fault| self.stream.section_failed(fault))?;
        match (self.message.head(), section.message) {
            (MessageHead::Request, head::Message::Request(facts)) => {
                self.stream.content = request_content(facts.method(), section.length);
                self.stream.stage = Stage::Content;
            }
            (MessageHead::Response(_), head::Message::Response { status, .. })
                if status.class() == StatusClass::Informational =>
            {
                // An informational response leaves the reader waiting for a final one.
            }
            (MessageHead::Response(response), head::Message::Response { status, .. }) => {
                let method = self.stream.request.method().unwrap_or(MethodClass::Other);
                self.stream.content = response_content(method, status, section.length);
                self.stream.stage = Stage::Content;
                response.final_response = Some(status);
                if let Some(reason) = abort {
                    return Err(self.stream.abort(reason));
                }
            }
            (_, head::Message::Trailers) => self.stream.stage = Stage::Trailers,
            // The section decoder checks the kind selected for this role.
            _ => unreachable!("a checked section matches the incoming direction"),
        }
        Ok(Step::Headers(section.result))
    }
}

impl<S: SharedConnection> MessageReader<S> {
    /// A DATA frame of `length` octets came.
    pub(super) fn data<T>(&mut self, length: u64) -> Result<Step<T>, ReaderError<S>> {
        match self.stage {
            // Frame reads checked the head, and a data stream only
            // advances through the content.
            Stage::Head => unreachable!("the message head was read before the DATA frame"),
            Stage::Trailers => {
                Err(self.fail_connection(Breach::FrameOrder(FrameOrderError::FrameAfterTrailers)))
            }
            _ => {
                let received = self.received.saturating_add(length);
                if let Content::Message {
                    announced: Some(announced),
                } = self.content
                    && received > announced
                {
                    return Err(
                        self.stop_stream(MalformedMessageError::ContentLengthMismatch {
                            announced,
                            received,
                        }),
                    );
                }
                self.received = received;
                Ok(Step::Data)
            }
        }
    }

    /// Checks a HEADERS frame after the head, before decoding its trailers.
    pub(super) fn trailers_kind(&mut self) -> Result<HeadersKind, ReaderError<S>> {
        match self.stage {
            Stage::Trailers => {
                Err(self.fail_connection(Breach::FrameOrder(FrameOrderError::FrameAfterTrailers)))
            }
            Stage::Content if self.content == Content::Tunnel => {
                Err(self.fail_connection(Breach::FrameOrder(FrameOrderError::FrameInTunnel)))
            }
            Stage::Content => {
                self.content_complete()?;
                Ok(HeadersKind::Trailers)
            }
            _ => unreachable!("a reader after the head is in the content or trailers"),
        }
    }

    /// The trailers came: the DATA frames before them are all of the content,
    /// whose length must be the Content-Length of the head ([RFC 9114
    /// §4.1.2]). The DATA frames were checked not to exceed it as they came;
    /// fewer octets make the message malformed, and the peer is stopped with
    /// H3_MESSAGE_ERROR.
    ///
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    fn content_complete(&mut self) -> Result<(), ReaderError<S>> {
        if let Content::Message {
            announced: Some(announced),
        } = self.content
            && announced != self.received
        {
            return Err(
                self.stop_stream(MalformedMessageError::ContentLengthMismatch {
                    announced,
                    received: self.received,
                }),
            );
        }
        Ok(())
    }

    /// The stream ended at a frame boundary: all was well after the head of
    /// the message, and the message is incomplete before it.
    pub(super) fn end<T>(&mut self) -> Result<Step<T>, ReaderError<S>> {
        self.cancellation.ended();
        if let Some(io) = self.input.take_io() {
            io.done();
        }
        let content = self.content;
        let received = self.received;
        let was = self.stage;
        if was == Stage::Head {
            // The stream ended before the head of the message: nothing is
            // sent to the peer, and the sending end is left to the
            // application.
            self.stage = Stage::Failed;
            return Err(ReadRequestStreamError::Incomplete);
        }
        self.stage = Stage::Ended;
        match content {
            Content::Message {
                announced: Some(announced),
            } if announced != received => {
                self.stage = Stage::Failed;
                Err(ReadRequestStreamError::Malformed {
                    source: MalformedMessageError::ContentLengthMismatch {
                        announced,
                        received,
                    },
                })
            }
            _ => Ok(Step::End),
        }
    }
}
