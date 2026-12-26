//! What the components know of their message and of the request, for the
//! application and for protocol parts.
use hatate_wire::{
    Role,
    stream::{FrameStream, FrameStreamParts},
};

use super::{
    RequestStreamReader, RequestStreamWriter, checks,
    receive::{At, ConnectionOf, HttpReceive, HttpReceiveEnd, Input, RoleOf, Stage},
    send::{HttpSend, HttpSendEnd, SendConnectionOf, SendRoleOf, Step},
};
use crate::{
    ConnectionHandle, KeptOutside, RemainsOfPart, RequestStreamRole, SharedConnection,
    protocol::{ContentField, RequestAbortHandle},
    quic::{StreamId, StreamIdentity},
};

impl<E: HttpReceiveEnd> RequestStreamReader<E> {
    /// The component, to ask what is known of the message.
    pub fn http(&mut self) -> &HttpReceive<ConnectionOf<E>, RoleOf<E>> {
        self.view().http
    }
}

impl<E: HttpSendEnd> RequestStreamWriter<E> {
    /// The component, to ask what is known of the message and the request.
    pub fn http(&mut self) -> &HttpSend<SendConnectionOf<E>, SendRoleOf<E>> {
        self.view().http
    }
}

impl<S: SharedConnection, R: RequestStreamRole> StreamIdentity for HttpReceive<S, R> {
    fn stream_id(&self) -> StreamId {
        self.id
    }
}

impl<S: SharedConnection, R: RequestStreamRole> StreamIdentity for HttpSend<S, R> {
    fn stream_id(&self) -> StreamId {
        self.id
    }
}

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    /// The identifier of the stream.
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// The connection of the stream.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        self.connection()
    }

    /// Whether the head of the message is behind: a client read the final
    /// response, or a server the head of the request. Also when a read failed,
    /// or the stream was stopped or handed out, before. For a protocol part
    /// that acts only before. Not stable.
    #[doc(hidden)]
    pub fn past_head(&self) -> bool {
        self.stage != Stage::Head || matches!(self.input, Input::Aborted(_) | Input::Failed)
    }

    /// Whether no later read gives a frame: one was dropped inside a frame head
    /// or a field section, or failed, or the stream ended, was stopped or was
    /// handed out. For a protocol part that waits for the head. Not stable.
    #[doc(hidden)]
    pub fn is_abandoned(&mut self) -> bool {
        matches!(self.input, Input::Ended | Input::Aborted(_) | Input::Failed) || self.is_cut()
    }

    /// Whether a read is inside a frame head or a field section, or was dropped
    /// there: no other read can go on.
    pub(super) fn is_cut(&mut self) -> bool {
        match core::mem::replace(&mut self.input, Input::Failed) {
            Input::Unread(io) => {
                let begun = io.check().is_err();
                self.input = Input::Unread(io);
                begun
            }
            Input::Frames { frames, at } => {
                // Only the parts show the poison state.
                let FrameStreamParts { io, state } = frames.into_parts();
                let begun = at == At::InSection || io.check().is_err();
                let frames = FrameStream::from_parts(FrameStreamParts { io, state });
                self.input = Input::Frames { frames, at };
                begun
            }
            over @ (Input::Ended | Input::Aborted(_) | Input::Failed) => {
                self.input = over;
                false
            }
        }
    }

    /// The handle with which the protocol part that keeps `K` aborts this
    /// request. Not stable.
    #[doc(hidden)]
    pub fn request_abort_handle<K>(
        &self,
        _: <K as KeptOutside<S::Composition>>::Authority,
    ) -> RequestAbortHandle
    where
        K: RemainsOfPart + KeptOutside<S::Composition>,
    {
        self.request.abort_handle()
    }
}

impl<S: SharedConnection, R: RequestStreamRole> HttpSend<S, R> {
    /// The identifier of the stream.
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// The connection of the stream.
    pub const fn connection_handle(&self) -> &ConnectionHandle<S> {
        self.connection()
    }

    /// Whether this is the sending end of the request whose receiving end is
    /// `receive`: of the same stream of the same connection.
    ///
    /// The ends of opposite roles are no pair, and have different types.
    pub fn is_paired_with(&self, receive: &HttpReceive<S, R>) -> bool {
        self.id == receive.id && self.request.same_request(&receive.request)
    }

    /// The handle with which the protocol part that keeps `K` aborts this
    /// request. Not stable.
    #[doc(hidden)]
    pub fn request_abort_handle<K>(
        &self,
        _: <K as KeptOutside<S::Composition>>::Authority,
    ) -> RequestAbortHandle
    where
        K: RemainsOfPart + KeptOutside<S::Composition>,
    {
        self.request.abort_handle()
    }

    /// Whether the head of the message was written to its last octet: that of
    /// the request, or that of the final response. For a protocol part that
    /// acts only before. Not stable.
    #[doc(hidden)]
    pub fn past_head(&self) -> bool {
        self.stage != checks::Stage::Head
    }

    /// Whether no later write writes a frame: one was dropped or failed inside
    /// a frame, or the stream failed or was finished, reset or handed out. A
    /// write that was dropped before the stream took an octet does not count.
    /// For a protocol part that waits for the head. Not stable.
    #[doc(hidden)]
    pub fn is_abandoned(&self) -> bool {
        self.stream_failed || self.step != Step::Ready
    }

    /// Whether the head of the request is known for good: a server read it, or
    /// a client wrote it to its last octet. Not stable.
    #[doc(hidden)]
    pub fn request_head_written(&self) -> bool {
        match R::ROLE {
            Role::Server => self.request.method().is_some(),
            Role::Client => self.request.head_written(),
        }
    }

    /// Whether the final response was read by a client, or taken for writing by
    /// a server. Not stable.
    #[doc(hidden)]
    pub fn final_response_reached(&self) -> bool {
        self.request.final_response_reached()
    }

    /// Whether the request is an extended CONNECT request, `false` as long as
    /// its head is not known for good
    /// ([`request_head_written`](Self::request_head_written)): the head that a
    /// client writes in part is known to its reader, but starts nothing. Not
    /// stable.
    #[doc(hidden)]
    pub fn request_is_extended_connect(&self) -> bool {
        self.request_head_written() && self.request.extended_connect().is_some()
    }

    /// Whether the `:scheme` of the extended CONNECT request is `https`. Only
    /// meaningful for one
    /// ([`request_is_extended_connect`](Self::request_is_extended_connect)).
    /// Not stable.
    #[doc(hidden)]
    pub fn request_scheme_is_https(&self) -> bool {
        self.request
            .extended_connect()
            .is_some_and(|marks| marks.https)
    }

    /// Whether the extended CONNECT request has an `:authority`: a Host field
    /// does not count. Only meaningful for one. Not stable.
    #[doc(hidden)]
    pub fn request_has_authority(&self) -> bool {
        self.request
            .extended_connect()
            .is_some_and(|marks| marks.authority)
    }

    /// A content field of the extended CONNECT request, if it has one. Only
    /// meaningful for one. Not stable.
    #[doc(hidden)]
    pub fn request_content_field(&self) -> Option<ContentField> {
        self.request.extended_connect()?.content
    }
}
