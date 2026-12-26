//! The HTTP components on in-memory streams of a real connection, on their
//! own and in ends made of several components.
use alloc::vec::Vec;
use core::num::NonZeroUsize;

use bytes::Buf;
use nitori_driver::nitori_hetero::list::{List0, List2};
use nitori_io::ReadChunkExt as _;

use super::*;
use crate::{
    BuildHeaders, Headers, ReceiveEnd, RequestStreamRole, SendEnd,
    quic::StreamIdentity as _,
    request_record::RequestRecord,
    request_stream::tests::received::{ReadError, Rig, Seen, Shared},
    test_support::{MemoryBidirectionalStream, MemoryReceiveStream, MemorySendStream},
};

mod aborts;
mod amid;
mod cut;
mod data_stream;
mod deferred;
mod failures;
mod frames;
mod generic;
mod held;
mod identity;
mod interleaved;
mod let_go;
mod one_view;
mod reads;
pub(crate) mod received;
mod released;
mod resets;
mod responses;
mod scripted;
mod status;
mod told;
mod tracked;
mod waiting_writes;
mod writes;
pub(crate) mod written;

type Receive<R> = HttpReceive<Shared, R>;
type Send<R> = HttpSend<Shared, R>;
/// An end of the HTTP component and one with nothing to give.
type ComposedReceive<R> = ReceiveEnd<Shared, R, List2<Receive<R>, (), List0>>;
type ComposedSend<R> = SendEnd<Shared, R, List2<Send<R>, (), List0>>;

/// What the peer of an `HttpSend` has: it reads what was written.
struct Written {
    peer: MemoryReceiveStream,
    /// The other direction, which stays open.
    _other: (MemorySendStream, MemoryReceiveStream),
}

impl Written {
    /// What the peer has read since it last did.
    fn take(&self) -> Vec<u8> {
        self.peer.read_available()
    }
}

impl Rig {
    /// A component whose first frame was read, on a stream with `bytes`.
    fn http_receive<R: RequestStreamRole>(
        &mut self,
        _: R,
        bytes: &[u8],
        request: &RequestRecord,
    ) -> (Receive<R>, MemorySendStream) {
        let opened = self.open(bytes);
        let id = opened.receive.stream_id();
        let frames = self.first_frame(R::ROLE, opened.receive);
        let http = Receive::new(self.shared.clone(), id, frames, request.clone());
        (http, opened.peer_send)
    }

    /// A component that read nothing of a stream with `bytes`.
    fn http_unread<R: RequestStreamRole>(
        &mut self,
        _: R,
        bytes: &[u8],
        request: &RequestRecord,
    ) -> (Receive<R>, MemorySendStream) {
        let opened = self.open(bytes);
        let id = opened.receive.stream_id();
        let http = Receive::unread(self.shared.clone(), id, opened.receive, request.clone());
        (http, opened.peer_send)
    }

    fn http_send<R: RequestStreamRole>(
        &mut self,
        _: R,
        request: &RequestRecord,
    ) -> (Send<R>, Written) {
        let MemoryBidirectionalStream { receive, send } = self.own.open_bidirectional();
        let peer = self
            .peer
            .accept_bidirectional()
            .expect("the peer accepts the stream");
        let written = Written {
            peer: peer.receive,
            _other: (peer.send, receive),
        };
        (
            Send::new(self.shared.clone(), send, request.clone()),
            written,
        )
    }
}

fn composed_receive<R: RequestStreamRole>(http: Receive<R>) -> ComposedReceive<R> {
    ReceiveEnd::from_parts(List2(http, (), List0))
}

fn composed_send<R: RequestStreamRole>(http: Send<R>) -> ComposedSend<R> {
    SendEnd::from_parts(List2(http, (), List0))
}

fn most() -> NonZeroUsize {
    NonZeroUsize::new(64).unwrap()
}

/// Reads the next frame, a DATA frame to its end.
async fn next<E>(
    reader: &mut RequestStreamReader<E>,
) -> Result<Seen, receive::ReadErrorOf<receive::ConnectionOf<E>>>
where
    E: HttpReceiveEnd,
    Headers: CollectHeaders<receive::ConnectionOf<E>> + BuildHeaders<Output = Headers, Error = !>,
{
    match reader.next_frame::<Headers>().await? {
        Some(RequestStreamFrame::Headers(received)) => {
            let Ok(headers) = received.headers;
            Ok(Seen::Headers(headers))
        }
        Some(RequestStreamFrame::Data(mut payload)) => {
            let mut data = Vec::new();
            while let Some(segment) = payload.read_chunk(most()).await? {
                let mut chunk = segment.chunk;
                data.extend(chunk.copy_to_bytes(chunk.remaining()));
            }
            Ok(Seen::Data(data))
        }
        None => Ok(Seen::End),
    }
}
