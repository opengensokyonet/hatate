//! The steps of a reader through the stages of a message: reading the next
//! frame, checking it against the stage the reader is in, and moving the
//! stage on.
use bytes::Bytes;
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    stream::{FrameStream, FrameStreamParts, ReadFirstFrameError},
};
use iku_semantics::{head::ResponseHead, method::Method, status::StatusClass};
use nitori_call::OnReceiver;

use super::{
    Content, Head, HeadFailure, Input, RequestStreamReader, Stage, Step, next_head, read_section,
    request_content, response_content,
};
use crate::{
    ReadRequestStreamError, SharedConnection,
    error::ConnectionError,
    head::{self, MalformedMessageError},
    headers::{request_headers, response_headers, trailer_headers},
    message::maximum_section_size,
    method_slot::{MethodClass, MethodSlot},
    state::RequestFrames,
};

impl<S: SharedConnection> RequestStreamReader<S> {
    pub(super) async fn step(&mut self) -> Result<Step, ReadRequestStreamError> {
        match self.stage {
            Stage::Ended => return Ok(Step::End),
            Stage::Failed => return Err(ReadRequestStreamError::Failed),
            _ => {}
        }
        if self.payload_truncated() {
            return Err(self.fail_connection(ConnectionError::RequestStream {
                code: ErrorCode::H3_FRAME_ERROR,
            }));
        }
        if self.reading_section {
            // A read was dropped in the middle of a field section.
            return Err(self.interrupted());
        }
        if matches!(self.input, Input::Unread(_)) && !self.read_first_frame().await? {
            return self.end();
        }
        let at_first_frame = matches!(self.input, Input::First(_));
        let Some(frames) = self.input.frames_mut() else {
            return Err(ReadRequestStreamError::Failed);
        };
        let head = next_head::<S::Layer>(frames, at_first_frame).await;
        self.input.looked_at();
        match head {
            Ok(Head::Data { length }) => self.data(length),
            Ok(Head::Headers) => self.headers().await,
            Ok(Head::PushPromise) => Err(self.fail_connection(ConnectionError::PushNotAllowed)),
            Ok(Head::End) => self.end(),
            Err(HeadFailure::Code(code)) => {
                Err(self.fail_connection(ConnectionError::RequestStream { code }))
            }
            Err(HeadFailure::Stream) => Err(self.stream_failed()),
            Err(HeadFailure::Interrupted) => Err(self.interrupted()),
        }
    }

    /// Reads the first frame of a stream that was not read: whether there is
    /// one, or the stream ended before it.
    ///
    /// The receiving end is borrowed by the read, as it is by the reads that
    /// follow: one dropped before the first byte of the frame leaves it as it
    /// was, and one dropped after it leaves the stream refusing the next read.
    async fn read_first_frame(&mut self) -> Result<bool, ReadRequestStreamError> {
        let Input::Unread(io) = &mut self.input else {
            return Ok(true);
        };
        match RequestFrames::<S::Layer>::read::<OnReceiver, _>(io, self.role).await {
            Ok(Some(state)) => {
                let Input::Unread(io) = core::mem::replace(&mut self.input, Input::Gone) else {
                    unreachable!("the input was unread above")
                };
                self.input = Input::First(FrameStream::from_parts(FrameStreamParts { io, state }));
                Ok(true)
            }
            // The stream ended: `end` gives the stream up as one that is done.
            Ok(None) => Ok(false),
            Err(ReadFirstFrameError::Refused { .. }) => Err(self.interrupted()),
            Err(error) => {
                // The receiving end stays with the reader until the failure
                // is handled, which gives it up as done: it is not dropped
                // here, which would stop a peer that may have reset the
                // stream ([RFC 9000 §3.5]).
                //
                // [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
                Err(match error.error_code() {
                    Some(code) => self.fail_connection(ConnectionError::RequestStream { code }),
                    None => self.stream_failed(),
                })
            }
        }
    }

    /// Whether the application read the payload of a DATA frame to the end
    /// of a stream that ended inside it: a frame cut short, which the reader
    /// answers by failing the connection, as it does when it finds the cut
    /// itself ([RFC 9114 §7.1]). Looked at by the next read, and when the
    /// reader is dropped or its stream is given up.
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    pub(super) fn payload_truncated(&mut self) -> bool {
        self.input
            .frames_mut()
            .is_some_and(|frames| frames.frame().into_payload().truncated())
    }

    /// A DATA frame of `length` octets came.
    fn data(&mut self, length: u64) -> Result<Step, ReadRequestStreamError> {
        match self.stage {
            // A server's reader is not at a DATA frame first when the stream
            // came from the dispatch, which fails the connection for one
            // ([RFC 9114 §4.1]); the reader checks all the same, as a client's
            // does for a response, and as one that did not come from it needs.
            //
            // [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
            Stage::Head => Err(self.fail_connection(match self.role {
                Role::Server => ConnectionError::RequestWithoutHeaders,
                Role::Client => ConnectionError::ResponseWithoutHeaders,
            })),
            Stage::Trailers => Err(self.fail_connection(ConnectionError::FrameAfterTrailers)),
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
                Ok(Step::Data { length })
            }
        }
    }

    /// A HEADERS frame came: the head of the request or of a response, or
    /// trailers.
    async fn headers(&mut self) -> Result<Step, ReadRequestStreamError> {
        match self.stage {
            Stage::Trailers => Err(self.fail_connection(ConnectionError::FrameAfterTrailers)),
            Stage::Content if self.content == Content::Tunnel => {
                Err(self.fail_connection(ConnectionError::FrameInTunnel))
            }
            Stage::Content => self.trailers().await,
            _ => match self.role {
                Role::Server => self.request_head().await,
                Role::Client => self.response_head().await,
            },
        }
    }

    /// Reads the field section of the frame the stream is at, as `decode`
    /// reads it.
    async fn read_section<T>(
        &mut self,
        decode: impl Fn(
            hatate_qpack::section::SectionPrefix,
            Bytes,
            &crate::qpack_table::DecoderTable,
        ) -> Result<crate::head::Decoded<T>, crate::head::DecodeHeadError>,
    ) -> Result<T, ReadRequestStreamError> {
        let Some(frames) = self.input.frames_mut() else {
            return Err(ReadRequestStreamError::Failed);
        };
        self.reading_section = true;
        let read = read_section(&self.shared, self.id, frames, decode).await;
        self.reading_section = false;
        read.map_err(|fault| self.section_failed(fault))
    }

    async fn request_head(&mut self) -> Result<Step, ReadRequestStreamError> {
        let received = self
            .read_section(|prefix, lines, table| {
                head::decode_request_head_after_prefix(prefix, lines, maximum_section_size(), table)
            })
            .await?;
        let head = &received.head;
        // A request with `:protocol` is an extended CONNECT, which a server
        // that did not send SETTINGS_ENABLE_CONNECT_PROTOCOL refuses ([RFC
        // 8441 §4], [RFC 9220 §3]).
        //
        // [RFC 8441 §4]: https://www.rfc-editor.org/rfc/rfc8441.html#section-4
        // [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
        if head.protocol().is_some() && !self.extended_connect {
            return Err(self.stop_stream(MalformedMessageError::ProtocolNotEnabled));
        }
        if let Some(slot) = &self.method_slot {
            slot.set(head.method());
        }
        self.content = request_content(head);
        self.stage = Stage::Content;
        Ok(Step::Headers(request_headers(received)))
    }

    async fn response_head(&mut self) -> Result<Step, ReadRequestStreamError> {
        let head: ResponseHead = self
            .read_section(|prefix, lines, table| {
                head::decode_response_head_after_prefix(
                    prefix,
                    lines,
                    maximum_section_size(),
                    table,
                )
            })
            .await?;
        let status = head.status();
        if status.class() == StatusClass::Informational {
            // HTTP/3 has no 101 response ([RFC 9114 §4.5]); the other
            // informational responses come before the final one.
            //
            // [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
            if status.get() == 101 {
                return Err(self.stop_stream(MalformedMessageError::SwitchingProtocols));
            }
            return Ok(Step::Headers(response_headers(head)));
        }
        let sent = self
            .method_slot
            .as_ref()
            .and_then(MethodSlot::get)
            .map(MethodClass::representative);
        self.content = match self.request_method.as_ref().or(sent.as_ref()) {
            Some(method) => response_content(method, &head),
            None => response_content(&Method::GET, &head),
        };
        self.stage = Stage::Content;
        Ok(Step::Headers(response_headers(head)))
    }

    async fn trailers(&mut self) -> Result<Step, ReadRequestStreamError> {
        let fields = self
            .read_section(|prefix, lines, table| {
                head::decode_trailers_after_prefix(prefix, lines, maximum_section_size(), table)
            })
            .await?;
        self.stage = Stage::Trailers;
        Ok(Step::Headers(trailer_headers(fields)))
    }

    /// The stream ended at a frame boundary: all was well after the head of
    /// the message, and the message is incomplete before it.
    fn end(&mut self) -> Result<Step, ReadRequestStreamError> {
        self.cancellation.disarm();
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
