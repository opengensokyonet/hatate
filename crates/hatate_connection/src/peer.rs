//! The node of a unidirectional stream the peer opened: what its first
//! bytes say it is, and then reading it as that.
use hatate_wire::stream::part::StreamSet;
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    stream::{
        ReceivedStream,
        class::{ClientInitiatedUnidirectional, ServerInitiatedUnidirectional},
        codec::{DispatchedUnidirectionalStream, ReadUnidirectionalStreamError},
        http3::Http3UnidirectionalStream,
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
    ConnectionComposition, LayerOf,
    codeless::CodelessReceiveStream,
    error::{ConnectionError, SingleStreamKind},
    origins::{Cursor, EncoderOf},
    protocol::streams::{Dispatch, Extensions, SplitHttp, Tail, Wires},
    qpack_table::QpackTablesOf,
    quic::{QuicLayer, StreamIdentity},
    state::{Closing, PeerSide},
    structure::{Connection, FinishStart, PeerStart, PeerUnidirectional, WakePriority},
};

mod control;
mod qpack_streams;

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

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, PeerUnidirectional<T>>
    for PeerStream<T>
{
    type Needs = List![
        Mut<PeerSide<T>>,
        Mut<Closing>,
        Mut<QpackTablesOf<T::Choices>>,
        OwnAddress<KeyAddress<Connection<T>, PeerUnidirectional<T>>>,
        Requests<NodeRequest<Connection<T>, PeerUnidirectional<T>>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(start: &mut PeerStart<LayerOf<T::Choices>>) -> Self {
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
pub async fn peer_stream<
    T: ConnectionComposition,
    W: CallFamily<
            C = PeerStream<T>,
            K = PeerUnidirectional<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
    stream: <LayerOf<T::Choices> as QuicLayer>::ReceiveStream,
    role: Role,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    // The class of the stream is the peer's: the peer is the client if this
    // endpoint is the server.
    let result = match role {
        Role::Server => read_from_client::<T, W>(host, stream).await,
        Role::Client => read_from_server::<T, W>(host, stream).await,
    };
    host.with(|mut view| {
        let list_pat![_, closing, _, own, requests] = view.needs();
        let ask = match result {
            Ok(ask) => ask,
            Err(error) => {
                closing.fail(error);
                FinishStart::End
            }
        };
        requests.push(NodeRequest::new(own.clone(), ask));
    });
}

/// Marks a stream of a kind the peer opens once as opened, or says it was.
fn claim<T: ConnectionComposition, W>(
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
            stream: <LayerOf<T::Choices> as QuicLayer>::ReceiveStream,
        ) -> Result<FinishStart<T>, ConnectionError>
        where
            T: ConnectionComposition,
            W: CallFamily<
                    C = PeerStream<T>,
                    K = PeerUnidirectional<T>,
                    Q: Composition<Priority = WakePriority>,
                >,
        {
            type Stream<T> = CodelessReceiveStream<
                <LayerOf<<T as ConnectionComposition>::Choices> as QuicLayer>::ReceiveStream,
            >;
            let mut cursor = EncoderOf::<T::Choices>::start(|| stream.stream_id());
            let start =
                <DispatchedUnidirectionalStream<Wires<T>, $class, Stream<T>, _> as DecodeFrom<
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
                ) => return Ok(FinishStart::End),
                Err(ReadUnidirectionalStreamError::Rejected { source, .. }) => {
                    return source.error_code().map_or(Ok(FinishStart::End), |code| {
                        Err(ConnectionError::StreamStart { code })
                    });
                }
                Err(ReadUnidirectionalStreamError::Part { source }) => {
                    return match <Wires<T> as SplitHttp<$class>>::split_error::<
                        crate::error::StreamReadError<
                            crate::quic::ReceiveError<crate::state::Layer<T>>,
                        >,
                    >(source.into_inner())
                    {
                        // HTTP/3 reads nothing after the type before `claim`.
                        Ok(failure) => failure,
                        Err(other) => other.error_code().map_or(Ok(FinishStart::End), |code| {
                            Err(ConnectionError::StreamStart { code })
                        }),
                    };
                }
            };
            match start {
                ReceivedStream::Unknown(unknown) => {
                    // RFC 9114 §6.2: abort reading, with H3_STREAM_CREATION_ERROR.
                    // The access is given to `map_io`, which stops it and
                    // gives nothing back.
                    drop(unknown.into_stream().map_io(|mut stream| {
                        stream.stop_sending(ErrorCode::H3_STREAM_CREATION_ERROR)
                    }));
                    Ok(FinishStart::End)
                }
                ReceivedStream::Known(known) => {
                    let width = known.width();
                    let result = <Wires<T> as SplitHttp<$class>>::split::<
                        Stream<T>,
                        crate::quic::Metadata<crate::state::Layer<T>>,
                    >(known.into_stream().into_stream());
                    match result {
                        Ok(Http3UnidirectionalStream::Control(stream)) => {
                            claim::<T, W>(host, SingleStreamKind::Control)?;
                            control::read($role, host, stream)
                                .await
                                .map(|()| FinishStart::End)
                        }
                        // This endpoint sends no MAX_PUSH_ID, so the type
                        // alone breaks the rule ([RFC 9114 §4.6]), whatever
                        // Push ID follows.
                        Ok(Http3UnidirectionalStream::Push(_)) => {
                            Err(ConnectionError::PushNotAllowed)
                        }
                        Ok(Http3UnidirectionalStream::QpackEncoder(stream)) => {
                            claim::<T, W>(host, SingleStreamKind::QpackEncoder)?;
                            let _ = cursor.take(|| width.encoded_len() as u64);
                            qpack_streams::read_encoder(host, cursor, stream)
                                .await
                                .map(|()| FinishStart::End)
                        }
                        Ok(Http3UnidirectionalStream::QpackDecoder(stream)) => {
                            claim::<T, W>(host, SingleStreamKind::QpackDecoder)?;
                            qpack_streams::read_decoder(host, stream)
                                .await
                                .map(|()| FinishStart::End)
                        }
                        Err(other) => {
                            type Y<T> = crate::state::Layer<T>;
                            let stream =
                                <Tail<T> as StreamSet<$class, Wires<T>>>::map_stream_io::<
                                    Stream<T>,
                                    _,
                                    crate::quic::Metadata<Y<T>>,
                                >(other, CodelessReceiveStream::into_inner);
                            Ok(FinishStart::Deliver(<Extensions<T> as Dispatch<
                                Y<T>,
                                $class,
                                Wires<T>,
                            >>::deliver(
                                stream, ()
                            )))
                        }
                    }
                }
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
