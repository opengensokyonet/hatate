//! The writer of a request stream on in-memory streams of a real connection:
//! the peer is played by the test.
use alloc::{boxed::Box, vec, vec::Vec};

use bytes::{Bytes, BytesMut};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::{
    field::{FieldName, FieldSection, FieldValue},
    head::RequestHeadError,
    method::Method,
    protocol::Protocol,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};

use super::*;
use crate::{
    HeadersKind, ReadRequestStreamError, RequestPseudoHeaders, ResponsePseudoHeaders,
    method_slot::MethodSlot,
    request_reader::tests::{Rig, Seen, Shared, read_frame},
    test_support::{
        MemoryBidirectionalStream, MemoryReceiveStream, MemorySendStream, MemoryWriteError,
    },
};

pub(crate) type Writer = RequestStreamWriter<Shared>;
/// The failure of a write of a request stream on the in-memory layer.
pub(crate) type WriteError = WriteRequestStreamError<MemoryWriteError>;

/// A writer of `role` on a stream the test opened, and the ends of the stream
/// the peer holds: it reads what the writer wrote, and writes the other
/// direction.
pub(crate) struct Opened {
    pub(crate) writer: Writer,
    pub(crate) peer_receive: MemoryReceiveStream,
    pub(crate) _peer_send: MemorySendStream,
    /// The receiving end of the stream of this endpoint, which stays open.
    pub(crate) _receive: MemoryReceiveStream,
}

impl Opened {
    /// What the peer has read since it last did.
    pub(crate) fn written(&self) -> Vec<u8> {
        self.peer_receive.read_available()
    }
}

impl Rig {
    /// A writer of `role` on a new stream, sharing the method through `slot`.
    pub(crate) fn writer_sharing(&mut self, role: Role, slot: Option<MethodSlot>) -> Opened {
        let MemoryBidirectionalStream { receive, send } = self.own.open_bidirectional();
        let peer = self
            .peer
            .accept_bidirectional()
            .expect("the peer accepts the stream");
        Opened {
            writer: Writer::new(self.shared.clone(), send, role, slot),
            peer_receive: peer.receive,
            _peer_send: peer.send,
            _receive: receive,
        }
    }

    /// A writer of `role` on a new stream.
    pub(crate) fn writer(&mut self, role: Role) -> Opened {
        self.writer_sharing(role, None)
    }
}

pub(crate) fn fields(lines: &[(&'static str, &'static str)]) -> FieldSection {
    lines
        .iter()
        .map(|&(name, value)| {
            iku_semantics::field::FieldLine::with_default_indexing(
                FieldName::from_static(name).unwrap(),
                FieldValue::from_static(value).unwrap(),
            )
        })
        .collect()
}

pub(crate) fn authority(text: &'static str) -> Authority {
    Authority::new(text.as_bytes()).unwrap()
}

/// The head of `GET https://example.com/` with the fields `extra`.
pub(crate) fn get(extra: &[(&'static str, &'static str)]) -> Headers {
    standard(Method::GET, extra)
}

pub(crate) fn standard(method: Method, extra: &[(&'static str, &'static str)]) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method,
            scheme: Scheme::HTTPS,
            authority: Some(authority("example.com")),
            path: PathAndQuery::from_static("/").unwrap(),
        }),
        fields: fields(extra),
    }
}

/// The head of `CONNECT example.com:443`.
pub(crate) fn connect() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Connect {
            authority: authority("example.com:443"),
        }),
        fields: fields(&[]),
    }
}

/// The head of an extended CONNECT with `:protocol` `websocket`.
pub(crate) fn extended_connect() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::ExtendedConnect {
            protocol: Protocol::from_static("websocket").unwrap(),
            scheme: Scheme::HTTPS,
            authority: Some(authority("example.com")),
            path: PathAndQuery::from_static("/chat").unwrap(),
        }),
        fields: fields(&[]),
    }
}

/// A head of a response with the status `status` and the fields `extra`.
pub(crate) fn response(status: u16, extra: &[(&'static str, &'static str)]) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(ResponsePseudoHeaders {
            status: StatusCode::new(status).unwrap(),
        }),
        fields: fields(extra),
    }
}

pub(crate) fn trailers(lines: &[(&'static str, &'static str)]) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Trailers,
        fields: fields(lines),
    }
}

/// A payload of the bytes `bytes`.
pub(crate) fn data(bytes: &'static [u8]) -> Bytes {
    Bytes::from_static(bytes)
}

/// The frames of `bytes`, read by a reader of `role`, to the end of the
/// stream.
pub(crate) fn read_back(rig: &mut Rig, role: Role, bytes: &[u8]) -> Vec<Seen> {
    let (mut reader, peer) = rig.reader_on(role, bytes);
    peer.end();
    let mut seen = Vec::new();
    loop {
        match rig.run(read_frame(&mut reader)).unwrap() {
            Seen::End => return seen,
            frame => seen.push(frame),
        }
    }
}

mod checks;
mod frames;
mod lifecycle;
