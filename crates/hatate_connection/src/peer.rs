//! The node of a unidirectional stream the peer opened: what its first
//! bytes say it is, and then reading it as that.
use frunk_core::{
    HList,
    coproduct::{CNil, Coproduct},
};
use hatate_wire::{
    Part, Role,
    error_code::{ErrorCode, ErrorCodeOf},
    stream::{
        ReceivedStream,
        class::{ClientInitiatedUnidirectional, ServerInitiatedUnidirectional},
        codec::{ReadUnidirectionalStreamError, ReceivedUnidirectionalStream},
        http3::{Http3UnidirectionalStream, Http3UnidirectionalStreamError},
    },
};
use nitori_call::{LentAccess, OnReceiver, call};
use nitori_codec::{DecodeFrom, staged::MapIo};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds},
    export_needs,
    need::{Mut, OwnAddress, Requests},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};

use crate::{
    codeless::CodelessReceiveStream,
    config::ConnectionChoices,
    error::{ConnectionError, SingleStreamKind},
    qpack_table::QpackTables,
    quic::QuicLayer,
    state::{Closing, PeerSide},
    structure::{Connection, PeerAsk, PeerStart, PeerUnidirectional, WakePriority},
};

mod control;
mod qpack_streams;

/// The list of parts a connection's streams are read with.
pub(crate) type Parts = HList![Part];

/// The code of a failure of a critical stream: the one the wire gives it, or
/// H3_CLOSED_CRITICAL_STREAM when the stream itself failed or ended
/// ([RFC 9114 §6.2.1]). The streams are read through
/// [`CodelessReceiveStream`], so the code of a failure of the layer's stream
/// is never what the wire gives.
///
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
pub(crate) fn code_or_closed<E: ErrorCodeOf<ErrorCode>>(error: &E) -> ErrorCode {
    error
        .error_code()
        .unwrap_or(ErrorCode::H3_CLOSED_CRITICAL_STREAM)
}

/// The failure of a stream that its type claimed, before the stream was
/// handed over: a push stream, which a client never allows
/// ([RFC 9114 §4.6]), or the first frame of the control stream.
///
/// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
fn claimed_stream_failure<E: ErrorCodeOf<ErrorCode>>(
    failure: Coproduct<Http3UnidirectionalStreamError<E>, CNil>,
) -> ConnectionError {
    match failure {
        Coproduct::Inl(
            Http3UnidirectionalStreamError::Push { .. }
            | Http3UnidirectionalStreamError::PushId { .. }
            | Http3UnidirectionalStreamError::PushEnded,
        ) => ConnectionError::PushNotAllowed,
        Coproduct::Inl(failure) => ConnectionError::ControlStream {
            code: code_or_closed(&failure),
        },
        Coproduct::Inr(none) => match none {},
    }
}

#[export_needs]
impl<T: ConnectionChoices, Q: Composition> CallKind<Q, PeerUnidirectional<T>> for PeerStream<T> {
    type Needs = List![
        Mut<PeerSide>,
        Mut<Closing>,
        Mut<QpackTables<T::EncoderPolicy>>,
        OwnAddress<KeyAddress<Connection<T>, PeerUnidirectional<T>>>,
        Requests<NodeRequest<Connection<T>, PeerUnidirectional<T>>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(start: &mut PeerStart<T::Layer>) -> Self {
        // invariant: the node is started once, with its stream.
        let stream = start.stream.take().expect("the stream is taken once");
        PeerStream::new(stream, start.role)
    }
}

/// Reads a unidirectional stream the peer opened, as what its type says it
/// is, and ends the connection if the peer breaks a rule of it.
///
/// What the stream was for is done when this returns (an unknown stream is
/// stopped, a critical one has failed or ended), so it asks its node to end:
/// a peer that opens streams of unknown types leaves no node behind
/// ([RFC 9114 §6.2]).
///
/// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
#[call]
pub(crate) async fn peer_stream<
    T: ConnectionChoices,
    W: CallFamily<
            C = PeerStream<T>,
            K = PeerUnidirectional<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
    stream: <T::Layer as QuicLayer>::ReceiveStream,
    role: Role,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    // The class of the stream is the peer's: the peer is the client if this
    // endpoint is the server.
    let result = match role {
        Role::Server => read_from_client::<T, W>(host, stream).await,
        Role::Client => read_from_server::<T, W>(host, stream).await,
    };
    if let Err(error) = result {
        host.with(|mut view| {
            let list_pat![_, closing, _, _, _] = view.needs();
            closing.fail(error);
        });
    }
    host.with(|mut view| {
        let list_pat![_, _, _, own, requests] = view.needs();
        requests.push(NodeRequest::new(own.clone(), PeerAsk::End));
    });
}

/// Marks a stream of a kind the peer opens once as opened, or says it was.
fn claim<T: ConnectionChoices, W>(
    host: &mut impl LentAccess<Family = W>,
    kind: SingleStreamKind,
) -> Result<(), ConnectionError>
where
    W: CallFamily<
            C = PeerStream<T>,
            K = PeerUnidirectional<T>,
            Q: Composition<Priority = WakePriority>,
        >,
{
    host.with(|mut view| {
        let list_pat![peer, _, _, _, _] = view.needs();
        let opened = match kind {
            SingleStreamKind::Control => &mut peer.control,
            SingleStreamKind::QpackEncoder => &mut peer.qpack_encoder,
            SingleStreamKind::QpackDecoder => &mut peer.qpack_decoder,
        };
        if core::mem::replace(opened, true) {
            return Err(ConnectionError::DuplicateStream { kind });
        }
        Ok(())
    })
}

/// Reads the start of a stream of the class and then the stream, as a function
/// of its own for each class, so that the parts' types are known.
macro_rules! read_class {
    ($name:ident, $class:ty, $role:expr) => {
        async fn $name<T, W>(
            host: &mut impl LentAccess<Family = W>,
            stream: <T::Layer as QuicLayer>::ReceiveStream,
        ) -> Result<(), ConnectionError>
        where
            T: ConnectionChoices,
            W: CallFamily<
                    C = PeerStream<T>,
                    K = PeerUnidirectional<T>,
                    Q: Composition<Priority = WakePriority>,
                >,
        {
            type Stream<T> = CodelessReceiveStream<
                <<T as ConnectionChoices>::Layer as QuicLayer>::ReceiveStream,
            >;
            let start =
                <ReceivedUnidirectionalStream<Parts, $class, Stream<T>, ()> as DecodeFrom<
                    Stream<T>,
                    OnReceiver,
                >>::decode_from(CodelessReceiveStream::new(stream))
                .await;
            let start = match start {
                Ok(start) => start,
                // A stream that ends before its type is no failure ([RFC 9114 §6.2]);
                // nor is one the stream fails, or the peer abandons, before then.
                Err(
                    ReadUnidirectionalStreamError::EndedBeforeType
                    | ReadUnidirectionalStreamError::Type { .. },
                ) => return Ok(()),
                Err(ReadUnidirectionalStreamError::Rejected { source, .. }) => {
                    return source
                        .error_code()
                        .map_or(Ok(()), |code| Err(ConnectionError::StreamStart { code }));
                }
                Err(ReadUnidirectionalStreamError::Part { source }) => {
                    return Err(claimed_stream_failure(source.into_inner()));
                }
            };
            match start.transpose() {
                ReceivedStream::Unknown(unknown) => {
                    // RFC 9114 §6.2: abort reading, with H3_STREAM_CREATION_ERROR.
                    // The access is given to `map_io`, which stops it and
                    // gives nothing back.
                    drop(unknown.into_stream().map_io(|mut stream| {
                        stream.stop_sending(ErrorCode::H3_STREAM_CREATION_ERROR)
                    }));
                    Ok(())
                }
                ReceivedStream::Known(known) => match known.transpose() {
                    Coproduct::Inl(http3) => match http3.transpose() {
                        Http3UnidirectionalStream::Control(stream) => {
                            claim::<T, W>(host, SingleStreamKind::Control)?;
                            control::read($role, host, stream.into_stream()).await
                        }
                        Http3UnidirectionalStream::Push(_) => Err(ConnectionError::PushNotAllowed),
                        Http3UnidirectionalStream::QpackEncoder(stream) => {
                            claim::<T, W>(host, SingleStreamKind::QpackEncoder)?;
                            qpack_streams::read_encoder(host, stream.into_stream()).await
                        }
                        Http3UnidirectionalStream::QpackDecoder(stream) => {
                            claim::<T, W>(host, SingleStreamKind::QpackDecoder)?;
                            qpack_streams::read_decoder(host, stream.into_stream()).await
                        }
                    },
                    Coproduct::Inr(none) => match none.into_stream() {},
                },
            }
        }
    };
}

read_class!(
    read_from_client,
    ClientInitiatedUnidirectional,
    Role::Server
);
read_class!(
    read_from_server,
    ServerInitiatedUnidirectional,
    Role::Client
);
