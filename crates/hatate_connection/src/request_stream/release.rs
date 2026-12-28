//! Handing the stream of a component out to the application.
//!
//! What is handed out is the end that the component has. On a connection
//! without a part that aborts requests, it is the end of the QUIC layer, and
//! says itself whether it is exclusive. On one with such a part, it is a
//! [`RequestReceiveStream`](crate::RequestReceiveStream) or a
//! [`RequestSendStream`](crate::RequestSendStream): one share of the end, of
//! which the connection keeps another until the side closes. These do not say
//! whether they are exclusive ([`IsExclusive`](nitori_sync::IsExclusive)), and
//! can neither be cloned nor taken apart.
use hatate_wire::{
    Role,
    stream::{FrameStream, FrameStreamParts, kind::RequestStreamKind},
};
use nitori_call::Receiver;
use nitori_codec::staged::MapIo as _;
use nitori_io::Read;

use super::receive::{HttpReceive, Input, Stage};
use crate::{
    RequestStreamRole, SharedConnection,
    protocol::{
        WireParts,
        request_ends::{HandedReceiveOf, Released, hand_receive},
    },
};

/// The receiving end of a request stream that its reader gave up
/// ([`HttpReceive::into_stream`](crate::HttpReceive::into_stream)),
/// over the stream `R` of the QUIC layer. The list `L` preserves the original
/// frame classification even after the reader no longer owns this stream.
pub enum ReleasedReceiveStream<
    R: Receiver<Family: Read>,
    L: hatate_wire::frame::set::FrameSetOn<RequestStreamKind> = WireParts,
> {
    /// The reader had read nothing: the stream as the layer gave it.
    Unread(R),
    /// The reader was at a frame: the frames of the stream, read from the
    /// next head on with the poison state the heads are read on.
    Frames(FrameStream<L, RequestStreamKind, R, <R::Family as Read>::Metadata>),
}

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    /// Releases the original stream or the frame cursor, including unread bytes.
    /// An interrupted frame header or field section cannot be handed over.
    /// In that case the stream is stopped using the normal drop code.
    pub fn into_stream(mut self) -> Result<Released<S>, IntoStreamError> {
        let state = &mut self.0.0;
        let abort = match state.input {
            Input::Ended => return Err(IntoStreamError::Ended),
            Input::Failed => return Err(IntoStreamError::Failed),
            Input::Aborted(reason) => Some(reason),
            _ => state.aborted(),
        };
        if let Some(reason) = abort {
            return Err(IntoStreamError::RequestAborted {
                source: crate::RequestAbortedError { reason },
            });
        }
        if state.is_cut() {
            return Err(IntoStreamError::Interrupted);
        }
        let before_head = R::ROLE == Role::Server && state.stage == Stage::Head;
        let side = state.cancellation.hand_over(before_head);
        Ok(match core::mem::replace(&mut state.input, Input::Failed) {
            Input::Unread(io) => ReleasedReceiveStream::Unread(hand_receive::<S>(
                io.into_inner().into_stream(),
                side,
            )),
            Input::Frames { frames, .. } => {
                let FrameStreamParts { io, state } = frames.into_parts();
                let io = io.map_io(|io| hand_receive::<S>(io.into_stream(), side));
                ReleasedReceiveStream::Frames(FrameStream::from_parts(FrameStreamParts {
                    io,
                    state,
                }))
            }
            _ => unreachable!("terminal inputs were rejected before handover"),
        })
    }

    /// Gives the stream up as
    /// [`into_stream`](HttpReceive::into_stream) does, but wherever
    /// the component is in it, even inside a frame head or a field section.
    /// `None` if there is no stream: it was read to its end, stopped or handed
    /// out before, a read failed, or a protocol part aborted the request. The
    /// component is dropped then, and with it a stream that it kept to stop the
    /// peer later ([`defer_stops`](Self::defer_stops)).
    ///
    /// Only for WebTransport: a session that this endpoint closed drops all that
    /// still comes and waits for the end of the stream, so where a frame begins
    /// makes no difference to it. Not stable.
    #[doc(hidden)]
    pub fn into_unframed_stream(mut self) -> Option<HandedReceiveOf<S>> {
        if let Input::Ended | Input::Aborted(_) | Input::Failed = self.0.0.input {
            return None;
        }
        // An abort that is due is carried out, and leaves no stream.
        let _ = self.0.0.aborted();
        let before_head = self.before_head();
        let io = self.0.0.take_io()?;
        let side = self.0.0.cancellation.hand_over(before_head);
        Some(hand_receive::<S>(io.into_stream(), side))
    }

    /// Whether the stream has a request whose head was not read.
    fn before_head(&self) -> bool {
        R::ROLE == Role::Server && self.0.0.stage == Stage::Head
    }
}

/// Why the receiving stream could not be released.
#[derive(Debug, snafu::Snafu)]
#[snafu(module)]
pub enum IntoStreamError {
    /// The message ended normally.
    #[snafu(display("stream ended"))]
    Ended,
    /// A protocol part stopped the request.
    #[snafu(display("cannot release an aborted request"))]
    RequestAborted {
        /// The protocol cause.
        source: crate::RequestAbortedError,
    },
    /// An earlier read failed.
    #[snafu(display("stream failed"))]
    Failed,
    /// A frame header or field section was interrupted.
    #[snafu(display("incomplete framing state"))]
    Interrupted,
}
