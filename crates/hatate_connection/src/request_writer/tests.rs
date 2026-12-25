//! The writer of a request stream on in-memory streams of a real connection:
//! the peer is played by the test.
use alloc::{boxed::Box, rc::Rc, vec, vec::Vec};
use core::cell::Cell;

use bytes::{Bytes, BytesMut};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::{
    field::{FieldIndexing, FieldName, FieldSection, FieldValue},
    head::RequestControlError,
    method::Method,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};

use super::*;
use crate::{
    Client, HeadersKind, ReadRequestStreamError, RequestPseudoHeaders,
    request_reader::tests::{Rig, Seen, Shared, marked, read_frame},
    request_record::RequestRecord,
    test_support::{
        MemoryBidirectionalStream, MemoryReceiveStream, MemorySendStream, MemoryWriteError,
    },
};

pub(crate) type Writer<R> = RequestStreamWriter<Shared, R>;
/// The failure of a write of a request stream on the in-memory layer.
pub(crate) type WriteError = WriteRequestStreamError<MemoryWriteError>;

/// A writer of `role` on a stream the test opened, and the ends of the stream
/// the peer holds: it reads what the writer wrote, and writes the other
/// direction.
pub(crate) struct Opened<R: RequestStreamRole> {
    pub(crate) writer: Writer<R>,
    pub(crate) peer_receive: MemoryReceiveStream,
    pub(crate) _peer_send: MemorySendStream,
    /// The receiving end of the stream of this endpoint, which stays open.
    pub(crate) _receive: MemoryReceiveStream,
}

impl<R: RequestStreamRole> Opened<R> {
    /// What the peer has read since it last did.
    pub(crate) fn written(&self) -> Vec<u8> {
        self.peer_receive.read_available()
    }
}

impl Rig {
    /// A writer of `role` on a new stream, sharing the method through `slot`.
    pub(crate) fn writer_sharing<R: RequestStreamRole>(
        &mut self,
        role: R,
        slot: RequestRecord,
    ) -> Opened<R> {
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
    pub(crate) fn writer<R: RequestStreamRole>(&mut self, role: R) -> Opened<R> {
        self.writer_sharing(role, RequestRecord::new())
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
            method: marked(method),
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(authority("example.com"))),
            path: marked(PathAndQuery::from_static("/").unwrap()),
        }),
        fields: fields(extra),
    }
}

/// The head of `CONNECT example.com:443`.
pub(crate) fn connect() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Connect {
            method_indexing: FieldIndexing::Allow,
            authority: marked(authority("example.com:443")),
        }),
        fields: fields(&[]),
    }
}

/// A head of a response with the status `status` and the fields `extra`.
pub(crate) fn response(status: u16, extra: &[(&'static str, &'static str)]) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(marked(StatusCode::new(status).unwrap())),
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
pub(crate) fn data(bytes: &'static [u8]) -> nitori_call::DirectAccess<Bytes> {
    nitori_call::DirectAccess(Bytes::from_static(bytes))
}

/// The frames of `bytes`, read by a reader of `role`, to the end of the
/// stream.
pub(crate) fn read_back<R: RequestStreamRole>(rig: &mut Rig, role: R, bytes: &[u8]) -> Vec<Seen> {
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
mod data_frame_writer;
mod frames;
mod lifecycle;

/// A payload `value` that tells the outcome of the exact remaining length it
/// was made with, `Ok(length)` or `Err(error)`, through the access it
/// provides. The access reads nothing, and the payload is written as `value`
/// is.
pub(crate) struct Told<V, L, E> {
    value: V,
    /// What the access is taken from: nothing is read from it.
    gate: nitori_call::DirectAccess<()>,
    outcome: Outcome<L, E>,
}

impl<V, L, E> Told<V, L, E> {
    pub(crate) const fn new(value: V, outcome: Result<L, E>) -> Self {
        Self {
            value,
            gate: nitori_call::DirectAccess(()),
            outcome: Outcome {
                told: core::task::Poll::Ready(outcome),
                after: None,
            },
        }
    }

    /// A payload that tells its length once `after` is set, and wakes
    /// nothing then.
    pub(crate) const fn after(value: V, after: Rc<Cell<bool>>, outcome: Result<L, E>) -> Self {
        Self {
            value,
            gate: nitori_call::DirectAccess(()),
            outcome: Outcome {
                told: core::task::Poll::Ready(outcome),
                after: Some(after),
            },
        }
    }

    /// A payload that never tells its length.
    pub(crate) const fn silent(value: V) -> Self {
        Self {
            value,
            gate: nitori_call::DirectAccess(()),
            outcome: Outcome {
                told: core::task::Poll::Pending,
                after: None,
            },
        }
    }
}

/// The family of the access of [`Told`], which is its own state.
pub(crate) struct Outcome<L, E> {
    told: core::task::Poll<Result<L, E>>,
    after: Option<Rc<Cell<bool>>>,
}
nitori_call::family_receiver!(impl [L, E] for Outcome<L, E>);

impl<L: Clone, E: Clone> Outcome<L, E> {
    fn poll(&self) -> core::task::Poll<Result<L, E>> {
        match &self.after {
            Some(after) if !after.get() => core::task::Poll::Pending,
            _ => self.told.clone(),
        }
    }
}

impl<L: Clone, E: Clone> nitori_io::AtEnd for Outcome<L, E> {
    type RemainderError = E;
    fn poll_at_end<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        _: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Result<bool, E>>
    where
        Self: 'v,
    {
        host.get_pin_mut().poll().map_ok(|_| false)
    }
}

impl<L: Clone, E: Clone> nitori_io::ExactLen for Outcome<L, E> {
    type Length = L;
    fn poll_remaining_len<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        _: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Result<L, E>>
    where
        Self: 'v,
    {
        host.get_pin_mut().poll()
    }
}

/// The view of the outcome, in place of the gate's.
pub(crate) struct AsOutcome<L, E>(core::marker::PhantomData<fn() -> (L, E)>);

impl<L: Unpin, E: Unpin> nitori_call::ViewProjection<nitori_call::Lent<nitori_call::Direct<()>>>
    for AsOutcome<L, E>
{
    type State = Outcome<L, E>;
    type Family = Outcome<L, E>;
    fn project<'v>(
        _: nitori_call::ViewLoan<'v, nitori_call::Direct<()>>,
        outcome: &'v mut Outcome<L, E>,
    ) -> nitori_call::BorrowedReceiver<'v, Outcome<L, E>>
    where
        nitori_call::Lent<nitori_call::Direct<()>>: 'v,
        Outcome<L, E>: 'v,
    {
        nitori_call::BorrowedReceiver(core::pin::Pin::new(outcome))
    }
}

impl<V, L: Clone + Unpin, E: Clone + Unpin> nitori_call::ProvideAccess for Told<V, L, E> {
    type AccessFamily = Outcome<L, E>;
    type Lentness = nitori_call::AtHand;
    fn access_plan<'a>(
        &'a mut self,
    ) -> impl nitori_call::AccessPlan<'a, Family = Self::AccessFamily, Lentness = Self::Lentness>
    {
        nitori_call::project_access::<_, AsOutcome<L, E>>(&mut self.gate, &mut self.outcome)
    }
}

impl<'x, K, V: nitori_codec::EncodeOn<&'x mut K>, L, E> nitori_codec::EncodeOn<&'x mut K>
    for Told<V, L, E>
{
    type Output = V::Output;
    type Error = V::Error;
    type Encoded = V::Encoded;
    type EncodingOn = V::EncodingOn;
    fn encode_on(self, sink: &'x mut K) -> Self::EncodingOn {
        self.value.encode_on(sink)
    }
}
