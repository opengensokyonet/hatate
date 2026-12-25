//! What is read of a message: the frames, the checks of the message, the
//! dynamic table, and the content as one stream.
use alloc::{boxed::Box, vec, vec::Vec};
use core::{future::Future, num::NonZeroUsize, pin::Pin, task::Poll};

use bytes::{Buf, Bytes};
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
};
use iku_semantics::{field::FieldName, method::Method, status::StatusCode};
use nitori_call::OnReceiver;
use sakuya_var_int::VarInt;

use super::{next as read_frame, *};
use crate::{
    Client, PseudoHeaders, ReadRequestStreamError, ReleasedReceiveStream, RequestPseudoHeaders,
    Server,
    error::{ConnectionEnd, ConnectionError, FrameOrderError},
    head::{MalformedMessageError, test_support::section},
    request_stream::tests::received::{
        DYNAMIC_GET, authority_and_path, data_frame, expect_request, frame, get, headers_frame,
        insert_with_static_name, poll, request_with, response, trailers,
    },
    test_support::MemoryReadError,
};

pub(super) type Reader<R> = RequestStreamReader<Receive<R>>;

impl Rig {
    /// A reader that read the first frame of a stream with `bytes`.
    pub(super) fn http_reader_on<R: RequestStreamRole>(
        &mut self,
        role: R,
        bytes: &[u8],
    ) -> (Reader<R>, MemorySendStream) {
        self.http_reader_on_sharing(role, bytes, &RequestRecord::new())
    }

    pub(super) fn http_reader_on_sharing<R: RequestStreamRole>(
        &mut self,
        role: R,
        bytes: &[u8],
        request: &RequestRecord,
    ) -> (Reader<R>, MemorySendStream) {
        let (http, peer) = self.http_receive(role, bytes, request);
        (Reader::new(http), peer)
    }

    /// A reader that read nothing of a stream with `bytes`.
    pub(super) fn http_unread_reader_on<R: RequestStreamRole>(
        &mut self,
        role: R,
        bytes: &[u8],
    ) -> (Reader<R>, MemorySendStream) {
        let (http, peer) = self.http_unread(role, bytes, &RequestRecord::new());
        (Reader::new(http), peer)
    }
}

mod checks;
mod custom;
mod data_stream;
mod frames;
mod sections;
mod table;
mod unread;
mod waiting;
