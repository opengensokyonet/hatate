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

use super::{
    RequestStreamReader, RequestStreamWriter,
    receive::{At, ConnectionOf, HttpReceive, HttpReceiveEnd, Input, Stage},
    send::{HttpSendEnd, SendConnectionOf},
};
use crate::{
    RequestStreamRole, SharedConnection,
    protocol::{
        WireParts,
        request_ends::{HandedReceiveOf, Released, ReleasedSend, hand_receive},
    },
};

/// The receiving end of a request stream that its reader gave up
/// ([`RequestStreamReader::into_stream`](crate::RequestStreamReader::into_stream)),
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
    /// Hands the stream out, and fails the reads after it. `None` if there is
    /// none, or if it is inside a frame head or a field section: what comes on
    /// it cannot be told then, so the peer is stopped as when the component is
    /// dropped.
    pub(super) fn take_stream(&mut self) -> Option<Released<S>> {
        if let Input::Ended | Input::Aborted(_) | Input::Failed = self.input {
            return None;
        }
        // An abort that is due is carried out, and leaves no stream.
        let _ = self.aborted();
        let before_head = self.before_head();
        match core::mem::replace(&mut self.input, Input::Failed) {
            Input::Unread(io) if io.check().is_ok() => {
                let side = self.cancellation.hand_over(before_head);
                let stream = hand_receive::<S>(io.into_inner().into_stream(), side);
                return Some(ReleasedReceiveStream::Unread(stream));
            }
            Input::Frames {
                frames,
                at: At::NotGiven | At::Given,
            } => {
                let FrameStreamParts { io, state } = frames.into_parts();
                if io.check().is_ok() {
                    let side = self.cancellation.hand_over(before_head);
                    let io = io.map_io(|io| hand_receive::<S>(io.into_stream(), side));
                    return Some(ReleasedReceiveStream::Frames(FrameStream::from_parts(
                        FrameStreamParts { io, state },
                    )));
                }
            }
            _ => {}
        }
        self.cancellation.cancel_now();
        None
    }

    /// Gives the stream up as
    /// [`into_stream`](RequestStreamReader::into_stream) does, but wherever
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
        if let Input::Ended | Input::Aborted(_) | Input::Failed = self.input {
            return None;
        }
        // An abort that is due is carried out, and leaves no stream.
        let _ = self.aborted();
        let before_head = self.before_head();
        let io = self.take_io()?;
        let side = self.cancellation.hand_over(before_head);
        Some(hand_receive::<S>(io.into_stream(), side))
    }

    /// Whether the stream has a request whose head was not read.
    fn before_head(&self) -> bool {
        R::ROLE == Role::Server && self.stage == Stage::Head
    }
}

impl<E: HttpReceiveEnd> RequestStreamReader<E> {
    /// Hands the receiving end of the stream out: from then on, the
    /// application reads it, and not the connection.
    ///
    /// It is [`Unread`](ReleasedReceiveStream::Unread) if nothing was read of
    /// it, and otherwise at the frame that this reader is at, with what is left
    /// of its payload ([`Frames`](ReleasedReceiveStream::Frames)). That is also
    /// so when a read was dropped inside the payload of a frame that is
    /// skipped, such as a reserved one. The peer's QPACK encoder is told that
    /// this endpoint reads the stream no more. The peer is not stopped, and the
    /// receiving side stays open. A server that hands the stream out before the
    /// head of the request was read does not learn what the request is.
    ///
    /// The other components of the end are dropped, unless the reader has a
    /// borrow of the end: then they stay, and the reads through it fail with
    /// [`ReadRequestStreamError::Failed`](crate::ReadRequestStreamError::Failed).
    ///
    /// `None` if there is no stream to hand out: it was read to its end,
    /// stopped or handed out before, a read failed, or a protocol part aborted
    /// the request. `None` as well if a read was dropped inside a frame head or
    /// a field section. The peer is then stopped as when the reader is dropped.
    ///
    /// # Exclusivity
    ///
    /// On a connection without a part that aborts requests, such as HTTP
    /// Datagrams, this is the receiving end of the QUIC layer, which was
    /// exclusive when HTTP/3 took it over: it answers
    /// [`IsExclusive`](nitori_sync::IsExclusive) itself. Otherwise it is a
    /// [`RequestReceiveStream`](crate::RequestReceiveStream), a share of the end.
    /// The connection keeps another one until the side closes, so the end of
    /// the layer is not exclusive, and the type does not implement
    /// `IsExclusive`.
    pub fn into_stream(mut self) -> Option<Released<ConnectionOf<E>>> {
        self.view().http.take_stream()
    }
}

impl<E: HttpSendEnd> RequestStreamWriter<E> {
    /// Hands the sending end of the stream out as it is: from then on, the
    /// application writes octets to it, and the connection checks none of
    /// them. What becomes of the stream when it is dropped is up to the QUIC
    /// layer.
    ///
    /// It is inside a frame if a write was dropped there, and reset if a
    /// protocol part aborted the request. A client that hands the stream out
    /// before an octet of the head of the request was written does not tell the
    /// connection what the request is: the head of a write that was dropped
    /// before that counts no more, though an abort that it led to stays. The
    /// other components of the end are dropped, unless
    /// the writer has a borrow of the end: then they stay, and the writes
    /// through it fail.
    ///
    /// `None` if the end, which was borrowed before, handed the stream out
    /// already.
    ///
    /// # Exclusivity
    ///
    /// As for [`RequestStreamReader::into_stream`]: this is the sending end of
    /// the QUIC layer, or a [`RequestSendStream`](crate::RequestSendStream),
    /// which is a share and does not implement
    /// [`IsExclusive`](nitori_sync::IsExclusive).
    pub fn into_send_stream(mut self) -> Option<ReleasedSend<SendConnectionOf<E>>> {
        self.view().http.take_stream()
    }
}
