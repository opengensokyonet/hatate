//! The reader of a request stream on in-memory streams of a real
//! connection: the peer is played by the test.
use alloc::{boxed::Box, rc::Rc, vec, vec::Vec};
use core::{
    cell::RefCell,
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use bytes::{Buf, Bytes};
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    poisonable::Poisonable,
};
use iku_semantics::{
    field::{FieldIndexing, FieldName, WithIndexing},
    method::Method,
    status::StatusCode,
};
use nitori_call::OnReceiver;
use nitori_io::ReadChunkHostExt as _;
use sakuya_var_int::VarInt;

use super::*;
use crate::{
    ConnectionDriver, Headers, LayerChoices, PseudoHeaders, RequestPseudoHeaders, Server,
    SharedConnectionDriver,
    codeless::CodelessReceiveStream,
    error::{ConnectionEnd, ConnectionError, FrameOrderError},
    head::test_support::section,
    protocol::WireParts,
    quic::StreamIdentity as _,
    test_support::{
        MemoryBidirectionalStream, MemoryLayer, MemoryReadError, MemoryReceiveStream,
        MemorySendStream, memory_layers,
    },
};
use crate::{codeless::StoppedOnDrop, request_record::RequestRecord};

pub(crate) type Shared = Rc<RefCell<ConnectionDriver<LayerChoices<MemoryLayer>>>>;
pub(crate) type Reader<R> = RequestStreamReader<Shared, R>;
/// The failure of a read of a request stream on the in-memory layer.
pub(crate) type ReadError = ReadRequestStreamError<MemoryReadError>;

pub(crate) fn marked<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// The streams the peer has opened to the connection, which are read for as
/// long as the test lasts.
pub(crate) struct Peer {
    pub(crate) encoder: MemorySendStream,
    pub(crate) _control: MemorySendStream,
}

/// A server connection whose peer is played by the test, and the readers
/// on the request streams the peer opens.
pub(crate) struct Rig {
    pub(crate) shared: Shared,
    pub(crate) driver: SharedConnectionDriver<Shared>,
    pub(crate) end: Option<ConnectionEnd>,
    pub(crate) own: MemoryLayer,
    pub(crate) peer: MemoryLayer,
}

/// A request stream the peer opened: its sending end, which the test writes,
/// and its receiving end, which the reader reads.
pub(crate) struct Opened {
    pub(crate) peer_send: MemorySendStream,
    pub(crate) receive: MemoryReceiveStream,
}

impl Rig {
    pub(crate) fn new() -> Self {
        let (client, server) = memory_layers();
        let shared = Rc::new(RefCell::new(ConnectionDriver::new(
            server.clone(),
            Role::Server,
        )));
        Self {
            driver: SharedConnectionDriver::new(shared.clone()),
            shared,
            end: None,
            own: server,
            peer: client,
        }
    }

    /// Polls the connection until nothing changes any more.
    pub(crate) fn settle(&mut self) {
        for _ in 0..30 {
            if self.end.is_some() {
                return;
            }
            if let Poll::Ready(end) =
                Pin::new(&mut self.driver).poll(&mut Context::from_waker(Waker::noop()))
            {
                self.end = Some(end);
            }
        }
    }

    /// The code the connection closed its layer with, if it did.
    pub(crate) fn closed_with(&self) -> Option<ErrorCode> {
        self.own.closed().map(|(by_this_end, code)| {
            assert!(by_this_end, "the connection closed it, not the peer");
            code
        })
    }

    /// Opens the control stream and the QPACK encoder stream as the peer.
    pub(crate) fn open_peer(&self) -> Peer {
        let control = self.peer.open_unidirectional();
        control.write(&[0x00, 0x04, 0x00]);
        let encoder = self.peer.open_unidirectional();
        encoder.write(&[0x02]);
        Peer {
            encoder,
            _control: control,
        }
    }

    /// The QPACK decoder stream of the connection, which the peer reads.
    pub(crate) fn decoder_stream(&mut self) -> MemoryReceiveStream {
        self.settle();
        let control = self.peer.accept_unidirectional().expect("control");
        let encoder = self.peer.accept_unidirectional().expect("encoder");
        let decoder = self.peer.accept_unidirectional().expect("decoder");
        // They are read for as long as the test lasts.
        core::mem::forget((control, encoder));
        decoder
    }

    /// Opens a request stream as the peer, with `bytes` written to it, and
    /// takes the receiving end: it is not for the connection to dispatch.
    pub(crate) fn open(&self, bytes: &[u8]) -> Opened {
        let stream = self.peer.open_bidirectional();
        stream.send.write(bytes);
        let MemoryBidirectionalStream { receive, .. } = self
            .own
            .accept_bidirectional()
            .expect("the stream is opened");
        Opened {
            peer_send: stream.send,
            receive,
        }
    }

    /// A reader of an endpoint in `role` on a request stream the peer
    /// opened.
    pub(crate) fn reader<R: RequestStreamRole>(
        &mut self,
        role: R,
        opened: Opened,
    ) -> (Reader<R>, MemorySendStream) {
        self.reader_sharing(role, opened, RequestRecord::new())
    }

    /// A reader as [`reader`](Self::reader), that shares the method of the
    /// request through `slot`, if given.
    pub(crate) fn reader_sharing<R: RequestStreamRole>(
        &mut self,
        role: R,
        opened: Opened,
        slot: RequestRecord,
    ) -> (Reader<R>, MemorySendStream) {
        let Opened { peer_send, receive } = opened;
        let id = receive.stream_id();
        let frames = self.first_frame(R::ROLE, receive);
        let reader = Reader::new(self.shared.clone(), id, role, frames, slot);
        (reader, peer_send)
    }

    /// The frames of the stream `receive` for an endpoint in `role`, at the
    /// first one.
    pub(crate) fn first_frame(
        &mut self,
        role: Role,
        receive: MemoryReceiveStream,
    ) -> RequestFrames<LayerChoices<MemoryLayer>> {
        let on_drop = stop_on_drop(role);
        let mut io = Poisonable::new(StoppedOnDrop::new(
            CodelessReceiveStream::new(receive),
            on_drop,
        ));
        let mut start = Box::pin(RequestFrames::<LayerChoices<MemoryLayer>>::read::<
            OnReceiver,
            _,
        >(&mut io, role));
        let state = loop {
            self.settle();
            if let Poll::Ready(read) = poll(&mut start) {
                break read.expect("the head is read").expect("a first frame");
            }
        };
        drop(start);
        RequestFrames::<LayerChoices<MemoryLayer>>::from_parts(FrameStreamParts { io, state })
    }

    /// A reader of `role` on a stream with `bytes` written to it.
    pub(crate) fn reader_on<R: RequestStreamRole>(
        &mut self,
        role: R,
        bytes: &[u8],
    ) -> (Reader<R>, MemorySendStream) {
        let opened = self.open(bytes);
        self.reader(role, opened)
    }

    /// A reader of `role` that has read nothing of a stream with `bytes`
    /// written to it.
    pub(crate) fn unread_reader_on<R: RequestStreamRole>(
        &mut self,
        role: R,
        bytes: &[u8],
    ) -> (Reader<R>, MemorySendStream) {
        let Opened { peer_send, receive } = self.open(bytes);
        let id = receive.stream_id();
        (
            Reader::unread(self.shared.clone(), id, role, receive, RequestRecord::new()),
            peer_send,
        )
    }

    /// A reader of `role` on a stream with `bytes` written to it, that shares
    /// the method of the request through `slot`.
    pub(crate) fn reader_on_sharing<R: RequestStreamRole>(
        &mut self,
        role: R,
        bytes: &[u8],
        slot: &RequestRecord,
    ) -> (Reader<R>, MemorySendStream) {
        let opened = self.open(bytes);
        self.reader_sharing(role, opened, slot.clone())
    }

    /// Runs `future` until it completes, with the connection polled in
    /// between.
    pub(crate) fn run<F: Future>(&mut self, future: F) -> F::Output {
        let mut future = Box::pin(future);
        for _ in 0..20 {
            self.settle();
            if let Poll::Ready(output) = poll(&mut future) {
                return output;
            }
        }
        panic!("the future is stuck");
    }

    /// Whether `future` is still waiting after the connection and it were
    /// polled a few times.
    pub(crate) fn waits<F: Future + Unpin>(&mut self, future: &mut F) -> bool {
        for _ in 0..5 {
            self.settle();
            if poll(future).is_ready() {
                return false;
            }
        }
        true
    }

    pub(crate) fn blocked_streams(&self) -> usize {
        self.shared.borrow_mut().blocked_streams()
    }
}

pub(crate) fn poll<F: Future + Unpin + ?Sized>(future: &mut F) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// What a frame is, with the payload of a DATA frame read.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "the test compares complete frames without boxing the headers"
)]
pub(crate) enum Seen {
    Headers(Headers),
    Data(Vec<u8>),
    End,
}

/// Reads the next frame, a DATA frame to its end.
pub(crate) async fn read_frame<R: RequestStreamRole>(
    reader: &mut Reader<R>,
) -> Result<Seen, ReadError> {
    match reader.next_frame::<RequestStreamFrame<_>>().await? {
        Some(RequestStreamFrame::Headers(headers)) => Ok(Seen::Headers(headers)),
        Some(RequestStreamFrame::Data(Data(mut payload))) => {
            let mut data = Vec::new();
            while let Some(segment) = payload
                .read_chunk_unpin(NonZeroUsize::new(64).unwrap())
                .await
                .expect("the payload is read")
            {
                let mut chunk = segment.chunk;
                data.extend(chunk.copy_to_bytes(chunk.remaining()));
            }
            Ok(Seen::Data(data))
        }
        None => Ok(Seen::End),
    }
}

/// A frame of type `ty` whose payload is `payload`, shorter than 16384
/// octets.
pub(crate) fn frame(ty: u8, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(payload.len()).unwrap();
    let mut bytes = vec![ty];
    if length < 64 {
        bytes.push(u8::try_from(length).unwrap());
    } else {
        bytes.push(0x40 | u8::try_from(length >> 8).unwrap());
        bytes.push(u8::try_from(length & 0xff).unwrap());
    }
    bytes.extend(payload);
    bytes
}

pub(crate) fn headers_frame(payload: &[u8]) -> Vec<u8> {
    frame(0x01, payload)
}

pub(crate) fn data_frame(payload: &[u8]) -> Vec<u8> {
    frame(0x00, payload)
}

/// The head of `GET https://example.com/` in a HEADERS frame, with a prefix
/// that needs no dynamic table.
pub(crate) fn get() -> Vec<u8> {
    let mut payload = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x0b];
    payload.extend(b"example.com");
    headers_frame(&payload)
}

/// A request head of the literal lines `lines`, in a HEADERS frame.
pub(crate) fn request_with(lines: &[(&str, &str)]) -> Vec<u8> {
    let mut all = vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ];
    all.extend_from_slice(lines);
    headers_frame(&section(&all))
}

/// A response head with the status `status`, and the fields `lines`.
pub(crate) fn response(status: &str, lines: &[(&str, &str)]) -> Vec<u8> {
    let mut all = vec![(":status", status)];
    all.extend_from_slice(lines);
    headers_frame(&section(&all))
}

/// The trailers `lines`.
pub(crate) fn trailers(lines: &[(&str, &str)]) -> Vec<u8> {
    headers_frame(&section(lines))
}

pub(crate) fn expect_request(seen: Seen) -> (Method, Vec<u8>) {
    let Seen::Headers(Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard { method, path, .. }),
        ..
    }) = seen
    else {
        panic!("not a request head: {seen:?}");
    };
    (method.value, path.value.as_bytes().to_vec())
}

pub(crate) const CAPACITY_220: [u8; 3] = [0x3f, 0xbd, 0x01];

/// Insert With Name Reference to the static name of index `index`.
pub(crate) fn insert_with_static_name(index: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xc0 | index, u8::try_from(value.len()).unwrap()];
    bytes.extend(value);
    bytes
}

/// The capacity 220 and the entries `:authority: www.example.com` and `:path:
/// /sample/path` (RFC 9204 Appendix B.2).
pub(crate) fn authority_and_path() -> Vec<u8> {
    [
        CAPACITY_220.to_vec(),
        insert_with_static_name(0, b"www.example.com"),
        insert_with_static_name(1, b"/sample/path"),
    ]
    .concat()
}

/// The payload of `GET https://www.example.com/sample/path` as the entries
/// of [`authority_and_path`] give two of its lines: the Required Insert
/// Count is 2.
pub(crate) const DYNAMIC_GET: [u8; 6] = [0x03, 0x00, 0xd1, 0xd7, 0x81, 0x80];

mod checks;
mod custom;
mod data_stream;
mod frames;
mod sections;
mod table;
mod unread;
mod waiting;
