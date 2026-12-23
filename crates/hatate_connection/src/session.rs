//! The calls of the connection node: accepting the peer's streams, opening
//! this endpoint's own, and closing.
use alloc::vec::Vec;
use core::{
    future::{Future, poll_fn},
    pin::pin,
    task::{Context, Poll},
};
use nitori_sync::IsExclusive;

use bytes::Bytes;
use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{Frame, GoawayFrameType, GoawayId, SettingsFrameType},
    settings::{
        Keyed, KeyedSetting, MaxFieldSectionSize,
        codec::{SettingParameter, SettingsFrame, SettingsPayload},
    },
    stream_type::Http3StreamType,
};
use hatate_wire_qpack::{QpackBlockedStreams, QpackMaxTableCapacity, QpackStreamType};
use nitori_call::{LentAccess, call};
use nitori_codec::prelude::*;
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds},
    export_needs,
    need::{Fire, Mut, Ref, RequestBox, Requests, SequentialNeeds},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_io::Value;
use nitori_io::calls::WriteAllHostExt as _;
use sakuya_var_int::{VarInt, VarIntField};

use crate::{
    ConnectionComposition, LayerOf,
    error::{ConnectionEnd, ConnectionError, SingleStreamKind},
    protocol::{FrameSetting, SettingList as Settings, StreamSide, streams::NotRequest},
    qpack_table::QpackTablesOf,
    quic::{BidirectionalStream, QuicLayer, ResetStream, SendStream, StopSending, StreamIdentity},
    state::{CloseReason, Closing, Incoming, LocalSide, PeerSide, Quic},
    structure::{Connection, ConnectionAsk, ConnectionStart, WakePriority},
};

/// Writes `bytes` to the critical stream of `kind` that this endpoint
/// opened. A failure to write means the peer stopped the stream or the layer
/// ended; the closing call tells which, for it sees the layer.
async fn write_to<W: SendStream>(
    stream: &mut W,
    kind: SingleStreamKind,
    bytes: Vec<u8>,
) -> Result<(), ConnectionError> {
    stream
        .write_all_unpin(Bytes::from(bytes), ())
        .await
        .map(|_| ())
        .map_err(|_| ConnectionError::LocalStreamClosed { kind })
}

fn stream_type_bytes(ty: VarInt) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes
        .sync_encode_unpin(VarIntField::shortest(ty))
        .expect("a vector takes every byte");
    bytes
}

/// The bytes that start the control stream: its type and this endpoint's
/// SETTINGS frame ([RFC 9114 §6.2.1], [RFC 9114 §7.2.4]), which tells the
/// peer how large the dynamic table may be and how many streams may be
/// blocked on it ([RFC 9204 §5]), and how large a field section may be
/// ([RFC 9114 §4.2.2]).
///
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
/// [RFC 9114 §7.2.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4
/// [RFC 9204 §5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-5
fn control_stream_start<T: ConnectionComposition>(
    maximum_table_capacity: QpackMaxTableCapacity,
    maximum_blocked_streams: QpackBlockedStreams,
    parts: Vec<FrameSetting<T>>,
) -> Vec<u8> {
    let mut settings = Vec::with_capacity(3 + parts.len());
    let mut table = hatate_wire::settings::set::Settings::<Settings<T>>::new();
    for (identifier, value) in [
        keyed_parameter(maximum_table_capacity),
        keyed_parameter(MaxFieldSectionSize::new(VarIntField::shortest(
            VarInt::from_u32(crate::MAXIMUM_FIELD_SECTION_SIZE),
        ))),
        keyed_parameter(maximum_blocked_streams),
    ] {
        // invariant: the list of every composition holds the setting types
        // of HTTP/3, which accept values they wrote, and each occurs once.
        let setting = table
            .insert(SettingParameter {
                identifier: Value {
                    value: identifier,
                    metadata: (),
                },
                value: Value {
                    value,
                    metadata: (),
                },
            })
            .unwrap_or_else(|_| unreachable!("the setting types of HTTP/3 accept their values"));
        settings.push(setting);
    }
    // The settings of HTTP/3 precede those of the parts.
    settings.extend(parts);
    let payload =
        SettingsPayload::<Settings<T>>::new(settings).expect("the settings do not repeat");
    let frame: SettingsFrame<Settings<T>> =
        Frame::new(SettingsFrameType, payload).expect("the settings fit a frame");
    let mut bytes = stream_type_bytes(Http3StreamType::Control.value());
    bytes
        .sync_encode_unpin(frame)
        .unwrap_or_else(|_| unreachable!("a vector takes every byte"));
    bytes
}

/// A setting of HTTP/3 as its identifier and value are on the wire.
fn keyed_parameter<S: KeyedSetting>(setting: S) -> (VarIntField<VarInt>, VarIntField<VarInt>) {
    (Keyed::new(setting).identifier(), setting.value())
}

fn goaway_frame(id: GoawayId) -> Vec<u8> {
    let frame = Frame::new(
        GoawayFrameType,
        Value {
            value: VarIntField::shortest(id),
            metadata: (),
        },
    )
    .expect("an identifier fits a frame");
    let mut bytes = Vec::new();
    bytes
        .sync_encode_unpin(frame)
        .unwrap_or_else(|_| unreachable!("a vector takes every byte"));
    bytes
}

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for LocalStreams<T> {
    type Needs = List![
        Mut<Quic<LayerOf<T::Choices>>>,
        Mut<LocalSide>,
        Ref<QpackTablesOf<T::Choices>>,
        Mut<Closing>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(start: &mut ConnectionStart<T>) -> Self {
        LocalStreams::new(core::mem::take(&mut start.settings))
    }
}

/// Opens the control stream of this endpoint, writes SETTINGS ([RFC 9114
/// §6.2.1]), signals [`SendEncoderInstructions`] to open the QPACK encoder
/// stream, and then writes GOAWAY frames asked for ([RFC 9114 §5.2]).
///
/// When the stream cannot be opened or written, the connection fails with
/// H3_CLOSED_CRITICAL_STREAM ([RFC 9114 §6.2.1]); unless the layer has ended,
/// which ends the connection as it is.
///
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
#[call]
pub async fn local_streams<
    T: ConnectionComposition,
    W: CallFamily<C = LocalStreams<T>, K = Connection<T>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
    settings: Vec<FrameSetting<T>>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let Err(error) = run_local_streams(host, settings).await;
    host.with(|mut view| {
        let list_pat![_, _, _, closing] = view.needs();
        closing.fail(error);
    });
}

/// Opens the control stream, writes SETTINGS, and writes GOAWAY frames until
/// a write fails.
async fn run_local_streams<
    T: ConnectionComposition,
    W: CallFamily<C = LocalStreams<T>, K = Connection<T>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
    settings: Vec<FrameSetting<T>>,
) -> Result<!, ConnectionError> {
    let capacity = host.with(|mut view| {
        let list_pat![_, _, table, _] = view.needs();
        table.decoder.maximum_capacity()
    });
    let layer = host.with(|mut view| {
        let list_pat![quic, _, _, _] = view.needs();
        quic.layer.clone()
    });
    let mut control = open(&layer, SingleStreamKind::Control).await?;
    write_to(
        &mut control,
        SingleStreamKind::Control,
        control_stream_start::<T>(
            QpackMaxTableCapacity::new(VarIntField::shortest(capacity)),
            QpackBlockedStreams::new(VarIntField::shortest(crate::MAXIMUM_BLOCKED_STREAMS)),
            settings,
        ),
    )
    .await?;
    host.with(|mut view| {
        let list_pat![_, local, _, _] = view.needs();
        local.open_control_stream();
    });
    loop {
        let id = poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![_, local, _, _] = view.needs();
                local.poll_goaway(cx)
            })
        })
        .await;
        write_to(&mut control, SingleStreamKind::Control, goaway_frame(id)).await?;
    }
}

/// Opens the unidirectional stream of `kind` and checks the new end before
/// writing even the stream type.
async fn open<Y: QuicLayer>(
    layer: &Y,
    kind: SingleStreamKind,
) -> Result<Y::SendStream, ConnectionError> {
    let stream = layer
        .open_unidirectional()
        .await
        .map_err(|_| ConnectionError::LocalStreamClosed { kind })?;
    if !stream.is_exclusive() {
        return Err(ConnectionError::SharedStream {
            stream: stream.stream_id(),
            side: StreamSide::Send,
        });
    }
    Ok(stream)
}

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>>
    for SendEncoderInstructions<T>
{
    type Needs = List![
        Mut<Quic<LayerOf<T::Choices>>>,
        Mut<LocalSide>,
        Mut<QpackTablesOf<T::Choices>>,
        Mut<Closing>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        SendEncoderInstructions::new()
    }
}

/// Opens this endpoint's QPACK encoder stream after the control stream and
/// writes the instructions of the encoder as they are queued ([RFC 9204 §4.2],
/// [RFC 9204 §4.3]).
///
/// Signals [`SendDecoderInstructions`] once the encoder stream is open and its
/// stream type is written, preserving the strict opening order control ->
/// encoder -> decoder.
///
/// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
/// [RFC 9204 §4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3
#[call]
pub async fn send_encoder_instructions<
    T: ConnectionComposition,
    W: CallFamily<
            C = SendEncoderInstructions<T>,
            K = Connection<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    send_instructions::<T, W>(host).await;
}

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>>
    for SendDecoderInstructions<T>
{
    type Needs = List![
        Mut<Quic<LayerOf<T::Choices>>>,
        Mut<LocalSide>,
        Mut<QpackTablesOf<T::Choices>>,
        Mut<Closing>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        SendDecoderInstructions::new()
    }
}

/// Opens this endpoint's QPACK decoder stream and writes the instructions of
/// the decoder to it as they come ([RFC 9204 §4.2], [RFC 9204 §4.4]).
///
/// The stream is opened after the control stream and the encoder stream. The
/// instructions are the ones the readers of the request streams queue and the
/// Insert Count Increment the insertions call for; they are written in the
/// order they were queued. This call writes on its own, so that a peer that
/// leaves the decoder stream without room holds up nothing else; what piles
/// up while a write is held up, or the stream is yet to be opened, is limited
/// ([`QpackDecoderBacklog`]).
///
/// When the stream cannot be opened or written, the connection fails with
/// H3_CLOSED_CRITICAL_STREAM, as for the other streams of this endpoint;
/// unless the layer has ended, which ends the connection as it is.
///
/// [`QpackDecoderBacklog`]: ConnectionError::QpackDecoderBacklog
/// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
/// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
#[call]
pub async fn send_decoder_instructions<
    T: ConnectionComposition,
    W: CallFamily<
            C = SendDecoderInstructions<T>,
            K = Connection<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    send_instructions::<T, W>(host).await;
}

/// Each call owns its stream and selects its own queue and opening order.
trait InstructionStream<T: ConnectionComposition> {
    const KIND: SingleStreamKind;
    const STREAM_TYPE: QpackStreamType;

    fn poll_predecessor(local: &mut LocalSide, cx: &Context<'_>) -> Poll<()>;
    fn opened(signal_decoder: impl FnOnce());
    fn poll_octets(tables: &mut QpackTablesOf<T::Choices>, cx: &Context<'_>) -> Poll<Vec<u8>>;
    fn finish_write(tables: &mut QpackTablesOf<T::Choices>);
}

impl<T: ConnectionComposition> InstructionStream<T> for SendEncoderInstructions<T> {
    const KIND: SingleStreamKind = SingleStreamKind::QpackEncoder;
    const STREAM_TYPE: QpackStreamType = QpackStreamType::Encoder;

    fn poll_predecessor(local: &mut LocalSide, cx: &Context<'_>) -> Poll<()> {
        local.poll_control_stream_open(cx)
    }

    fn opened(signal_decoder: impl FnOnce()) {
        signal_decoder();
    }

    fn poll_octets(tables: &mut QpackTablesOf<T::Choices>, cx: &Context<'_>) -> Poll<Vec<u8>> {
        tables.poll_encoder_instruction_octets(cx)
    }

    fn finish_write(tables: &mut QpackTablesOf<T::Choices>) {
        tables.finish_encoder_instruction_write();
    }
}

impl<T: ConnectionComposition> InstructionStream<T> for SendDecoderInstructions<T> {
    const KIND: SingleStreamKind = SingleStreamKind::QpackDecoder;
    const STREAM_TYPE: QpackStreamType = QpackStreamType::Decoder;

    fn poll_predecessor(local: &mut LocalSide, cx: &Context<'_>) -> Poll<()> {
        local.poll_encoder_stream_open(cx)
    }

    fn opened(_: impl FnOnce()) {}

    fn poll_octets(tables: &mut QpackTablesOf<T::Choices>, cx: &Context<'_>) -> Poll<Vec<u8>> {
        tables.poll_instruction_octets(cx)
    }

    fn finish_write(tables: &mut QpackTablesOf<T::Choices>) {
        tables.finish_instruction_write();
    }
}

async fn send_instructions<T, W>(host: &mut impl LentAccess<Family = W>)
where
    T: ConnectionComposition,
    W: CallFamily<K = Connection<T>, Q: Composition<Priority = WakePriority>>,
    W::C: InstructionStream<T>
        + CallKind<
            W::Q,
            Connection<T>,
            Needs = <SendEncoderInstructions<T> as CallKind<W::Q, Connection<T>>>::Needs,
        >,
{
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let Err(error): Result<!, ConnectionError> = async {
        poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![_, local, _, _] = view.needs();
                W::C::poll_predecessor(local, cx)
            })
        })
        .await;
        let layer = host.with(|mut view| {
            let list_pat![quic, _, _, _] = view.needs();
            quic.layer.clone()
        });
        let kind = W::C::KIND;
        let mut stream = open(&layer, kind).await?;
        write_to(
            &mut stream,
            kind,
            stream_type_bytes(W::C::STREAM_TYPE.value()),
        )
        .await?;
        W::C::opened(|| {
            host.with(|mut view| {
                let list_pat![_, local, _, _] = view.needs();
                local.open_encoder_stream();
            });
        });
        loop {
            let octets = poll_fn(|cx| {
                host.with(|mut view| {
                    let list_pat![_, _, tables, _] = view.needs();
                    W::C::poll_octets(tables, cx)
                })
            })
            .await;
            write_to(&mut stream, kind, octets).await?;
            host.with(|mut view| {
                let list_pat![_, _, tables, _] = view.needs();
                W::C::finish_write(tables);
            });
        }
    }
    .await;
    host.with(|mut view| {
        let list_pat![_, _, _, closing] = view.needs();
        closing.fail(error);
    });
}

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for Accept<T> {
    type Needs = List![
        Mut<Quic<LayerOf<T::Choices>>>,
        Mut<Closing>,
        Requests<NodeRequest<Connection<T>, Connection<T>>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        Accept::new()
    }
}

/// Accepts the unidirectional streams the peer opens, and has the
/// connection add a node to read each ([RFC 9114 §6.2]).
/// A shared end from the layer fails the connection before dispatch.
///
/// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
#[call]
pub async fn accept<
    T: ConnectionComposition,
    W: CallFamily<C = Accept<T>, K = Connection<T>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let layer = host.with(|mut view| {
        let list_pat![quic, _, _] = view.needs();
        quic.layer.clone()
    });
    // A stream the future did not give stays for the next accept.
    while let Ok(stream) = layer.accept_unidirectional().await {
        let id = stream.stream_id();
        if !stream.is_exclusive() {
            host.with(|mut view| {
                let list_pat![_, closing, _] = view.needs();
                closing.fail(ConnectionError::SharedStream {
                    stream: id,
                    side: StreamSide::Receive,
                });
            });
            return;
        }
        host.with(|mut view| {
            let list_pat![_, _, requests] = view.needs();
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionAsk::PeerUnidirectional { id, stream },
            ));
        });
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for AcceptRequests<T> {
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<Quic<LayerOf<T::Choices>>>,
                Ref<LocalSide>,
                Mut<Closing>,
                Mut<QpackTablesOf<T::Choices>>,
                Mut<Incoming<T>>,
                Ref<PeerSide<T>>,
                Requests<NodeRequest<Connection<T>, Connection<T>>>
            ],
            Fire<NotRequest>
        ],
    >;
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        AcceptRequests::new()
    }
}

/// Accepts the bidirectional streams the peer opens ([RFC 9114 §6.1]).
///
/// A shared end from the local layer causes HTTP/3 to abandon this
/// stream before judging its use. The connection keeps accepting.
///
/// A server turns a stream away if its own GOAWAY frame, sent or asked for,
/// has the identifier of the stream or a lower one: the request on it has
/// not been and will not be processed, which the peer is told with
/// H3_REQUEST_REJECTED, so that it may send the request again elsewhere
/// ([RFC 9114 §5.2], [RFC 9114 §4.1.1]), and its QPACK encoder is told that
/// the stream is not read ([RFC 9204 §4.4.2]). Otherwise the connection adds a
/// node to read the start of the stream. A client has a bidirectional stream to
/// accept only if the server's settings have come and enable an extension that
/// uses it: without that, a server that opens one is a failure of the connection
/// ([RFC 9114 §6.1]).
///
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
/// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
#[call]
pub async fn accept_requests<
    T: ConnectionComposition,
    W: CallFamily<C = AcceptRequests<T>, K = Connection<T>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let layer = host.with(|mut view| {
        view.needs()
            .reborrow()
            .next(|list_pat![quic, _, _, _, _, _, _]| quic.layer.clone())
            .0
    });
    while let Ok(stream) = layer.accept_bidirectional().await {
        let BidirectionalStream { receive, send } =
            match crate::exclusive::take_bidirectional(stream) {
                Ok(ends) => ends,
                Err(error) => {
                    host.with(|mut view| {
                        let (retired, rest) = view.needs().reborrow().next(
                            |list_pat![quic, _, closing, tables, incoming, _, _]| {
                                // A client-initiated stream can have outstanding
                                // sections even if we have read none of its bytes
                                // (RFC 9204 §2.2.2.2).
                                if quic.role == Role::Server {
                                    tables.cancel_stream(closing, error.stream);
                                    incoming.retire(error.stream);
                                    return true;
                                }
                                false
                            },
                        );
                        if retired {
                            rest.next(|mut fire| fire.fire(error.stream));
                        }
                    });
                    continue;
                }
            };
        host.with(|mut view| {
            let id = receive.stream_id();
            let (retired, rest) = view.needs().reborrow().next(
                |list_pat![quic, local, closing, tables, incoming, peer, requests]| {
                    if quic.role == Role::Client && !server_bidirectional(peer) {
                        closing.fail(ConnectionError::ServerBidirectionalStream);
                        return false;
                    }
                    let accepted = accepted_bidirectional::<T>(
                        local, closing, tables, requests, receive, send,
                    );
                    if quic.role == Role::Server {
                        if accepted {
                            incoming.opened(id);
                        } else {
                            incoming.retire(id);
                            return true;
                        }
                    }
                    false
                },
            );
            if retired {
                rest.next(|mut fire| fire.fire(id));
            }
        });
    }
}

/// Whether a client may take a bidirectional stream that the server opened: the
/// server's settings enable an extension that uses it. Before they have come,
/// the client has asked for nothing that the server would answer with one.
fn server_bidirectional<T: ConnectionComposition>(peer: &PeerSide<T>) -> bool {
    use crate::protocol::streams::{Extensions, Layout};
    peer.settings()
        .is_some_and(<Extensions<T> as Layout<crate::state::Layer<T>>>::server_bidirectional)
}

/// Deals with a bidirectional stream the peer opened, which this endpoint may
/// take in its role.
fn accepted_bidirectional<T: ConnectionComposition>(
    local: &LocalSide,
    closing: &mut Closing,
    tables: &mut QpackTablesOf<T::Choices>,
    requests: RequestBox<'_, NodeRequest<Connection<T>, Connection<T>>>,
    mut receive: <LayerOf<T::Choices> as QuicLayer>::ReceiveStream,
    mut send: <LayerOf<T::Choices> as QuicLayer>::SendStream,
) -> bool {
    use crate::protocol::streams::{Extensions, Layout};
    let routes = <Extensions<T> as Layout<crate::state::Layer<T>>>::ENABLED;
    let id = receive.stream_id();
    if !routes && local.rejects(id) {
        receive.stop_sending(ErrorCode::H3_REQUEST_REJECTED);
        send.reset(ErrorCode::H3_REQUEST_REJECTED);
        tables.cancel_stream(closing, id);
        false
    } else {
        requests.push(NodeRequest::new(
            KeyAddress::here(),
            ConnectionAsk::Request { id, receive, send },
        ));
        true
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for Closer<T> {
    type Needs = List![Mut<Quic<LayerOf<T::Choices>>>, Mut<Closing>];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        Closer::new()
    }
}

/// Records how the connection ends: when the layer ends on its own
/// ([RFC 9001 §4.6.2]), or with the failure or the application's close that is
/// recorded. The driver then closes the layer with the code of either, once
/// nothing borrows the connection. A layer that has ended cannot be closed: it
/// ended the connection first, whatever failure is recorded.
///
/// [RFC 9001 §4.6.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6.2
#[call]
pub async fn closer<
    T: ConnectionComposition,
    W: CallFamily<C = Closer<T>, K = Connection<T>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let layer = host.with(|mut view| {
        let list_pat![quic, _] = view.needs();
        quic.layer.clone()
    });
    let mut ended = pin!(layer.ended());
    poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![_, closing] = view.needs();
            let end = match ended.as_mut().poll(cx) {
                Poll::Ready(end) => ConnectionEnd::LayerEnded { end },
                Poll::Pending => match closing.poll_reason(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(CloseReason::Failure(error)) => ConnectionEnd::Failed { error },
                    Poll::Ready(CloseReason::Application(code)) => ConnectionEnd::Closed { code },
                },
            };
            closing.end = Some(end);
            Poll::Ready(())
        })
    })
    .await;
}
