//! The calls of the connection node: accepting the peer's streams, opening
//! this endpoint's own, and closing.
use alloc::vec::Vec;
use core::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
};

use bytes::Bytes;
use frunk_core::coproduct::CoprodInjector;
use hatate_wire::{
    Role,
    error_code::ErrorCode,
    frame::{Frame, GoawayFrameType, GoawayId, SettingsFrameType},
    settings::{
        Keyed, KeyedSetting, MaxFieldSectionSize, Setting,
        codec::{SettingsFrame, SettingsPayload},
        set::SettingList,
    },
    stream_type::Http3StreamType,
};
use hatate_wire_qpack::{QpackBlockedStreams, QpackMaxTableCapacity, QpackStreamType};
use nitori_call::{LentAccess, call};
use nitori_codec::prelude::*;
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds},
    export_needs,
    need::{Mut, Ref, RequestBox, Requests},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_io::Value;
use nitori_io::calls::WriteAllHostExt as _;
use sakuya_var_int::{VarInt, VarIntField};

use crate::{
    config::ConnectionChoices,
    error::{ConnectionEnd, ConnectionError, SingleStreamKind},
    qpack_table::QpackTables,
    quic::{BidirectionalStream, QuicLayer, ReceiveStream, SendStream},
    state::{CloseReason, Closing, LocalSide, Quic},
    structure::{Connection, ConnectionAsk, ConnectionStart, WakePriority},
};

type Settings = crate::state::PeerSettingList;
type SettingItem = Setting<<Settings as SettingList>::Setting>;

fn setting<T: KeyedSetting, I>(value: T) -> SettingItem
where
    <Settings as SettingList>::Setting: CoprodInjector<Keyed<T>, I>,
{
    Setting::Known(<Settings as SettingList>::Setting::inject(Keyed::new(
        value,
    )))
}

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
fn control_stream_start(
    maximum_table_capacity: QpackMaxTableCapacity,
    maximum_blocked_streams: QpackBlockedStreams,
) -> Vec<u8> {
    let payload = SettingsPayload::<Settings>::new(alloc::vec![
        setting(maximum_table_capacity),
        setting(MaxFieldSectionSize::new(VarIntField::shortest(
            VarInt::from_u32(crate::MAXIMUM_FIELD_SECTION_SIZE)
        ))),
        setting(maximum_blocked_streams),
    ])
    .expect("the settings do not repeat");
    let frame: SettingsFrame<Settings> =
        Frame::new(SettingsFrameType, payload).expect("the settings fit a frame");
    let mut bytes = stream_type_bytes(Http3StreamType::Control.value());
    bytes
        .sync_encode_unpin(frame)
        .unwrap_or_else(|_| unreachable!("a vector takes every byte"));
    bytes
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

#[export_needs]
impl<T: ConnectionChoices, Q: Composition> CallKind<Q, Connection<T>> for LocalStreams<T> {
    type Needs = List![
        Mut<Quic<T::Layer>>,
        Mut<LocalSide>,
        Ref<QpackTables<T::EncoderPolicy>>,
        Mut<Closing>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        LocalStreams::new()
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
pub(crate) async fn local_streams<
    T: ConnectionChoices,
    W: CallFamily<C = LocalStreams<T>, K = Connection<T>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let Err(error) = run_local_streams(host).await;
    host.with(|mut view| {
        let list_pat![_, _, _, closing] = view.needs();
        closing.fail(error);
    });
}

/// Opens the control stream, writes SETTINGS, and writes GOAWAY frames until
/// a write fails.
async fn run_local_streams<
    T: ConnectionChoices,
    W: CallFamily<C = LocalStreams<T>, K = Connection<T>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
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
        control_stream_start(
            QpackMaxTableCapacity::new(VarIntField::shortest(capacity)),
            QpackBlockedStreams::new(VarIntField::shortest(crate::MAXIMUM_BLOCKED_STREAMS)),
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

/// Opens the unidirectional stream of `kind`, or fails if the layer cannot:
/// it has ended.
async fn open<Y: QuicLayer>(
    layer: &Y,
    kind: SingleStreamKind,
) -> Result<Y::SendStream, ConnectionError> {
    layer
        .open_unidirectional()
        .await
        .map_err(|_| ConnectionError::LocalStreamClosed { kind })
}

#[export_needs]
impl<T: ConnectionChoices, Q: Composition> CallKind<Q, Connection<T>>
    for SendEncoderInstructions<T>
{
    type Needs = List![
        Mut<Quic<T::Layer>>,
        Mut<LocalSide>,
        Mut<QpackTables<T::EncoderPolicy>>,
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
pub(crate) async fn send_encoder_instructions<
    T: ConnectionChoices,
    W: CallFamily<
            C = SendEncoderInstructions<T>,
            K = Connection<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let Err(error) = run_send_encoder_instructions(host).await;
    host.with(|mut view| {
        let list_pat![_, _, _, closing] = view.needs();
        closing.fail(error);
    });
}

async fn run_send_encoder_instructions<
    T: ConnectionChoices,
    W: CallFamily<
            C = SendEncoderInstructions<T>,
            K = Connection<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
) -> Result<!, ConnectionError> {
    poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![_, local, _, _] = view.needs();
            local.poll_control_stream_open(cx)
        })
    })
    .await;
    let kind = SingleStreamKind::QpackEncoder;
    let layer = host.with(|mut view| {
        let list_pat![quic, _, _, _] = view.needs();
        quic.layer.clone()
    });
    let mut stream = open(&layer, kind).await?;
    write_to(
        &mut stream,
        kind,
        stream_type_bytes(QpackStreamType::Encoder.value()),
    )
    .await?;
    host.with(|mut view| {
        let list_pat![_, local, _, _] = view.needs();
        local.open_encoder_stream();
    });
    loop {
        let octets = poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![_, _, tables, _] = view.needs();
                tables.poll_encoder_instruction_octets(cx)
            })
        })
        .await;
        write_to(&mut stream, kind, octets).await?;
        host.with(|mut view| {
            let list_pat![_, _, tables, _] = view.needs();
            tables.finish_encoder_instruction_write();
        });
    }
}

#[export_needs]
impl<T: ConnectionChoices, Q: Composition> CallKind<Q, Connection<T>>
    for SendDecoderInstructions<T>
{
    type Needs = List![
        Mut<Quic<T::Layer>>,
        Mut<LocalSide>,
        Mut<QpackTables<T::EncoderPolicy>>,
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
pub(crate) async fn send_decoder_instructions<
    T: ConnectionChoices,
    W: CallFamily<
            C = SendDecoderInstructions<T>,
            K = Connection<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let Err(error) = run_send_decoder_instructions(host).await;
    host.with(|mut view| {
        let list_pat![_, _, _, closing] = view.needs();
        closing.fail(error);
    });
}

/// Opens the decoder stream and writes the instructions, until a write
/// fails.
async fn run_send_decoder_instructions<
    T: ConnectionChoices,
    W: CallFamily<
            C = SendDecoderInstructions<T>,
            K = Connection<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
) -> Result<!, ConnectionError> {
    poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![_, local, _, _] = view.needs();
            local.poll_encoder_stream_open(cx)
        })
    })
    .await;
    let kind = SingleStreamKind::QpackDecoder;
    let layer = host.with(|mut view| {
        let list_pat![quic, _, _, _] = view.needs();
        quic.layer.clone()
    });
    let mut stream = open(&layer, kind).await?;
    write_to(
        &mut stream,
        kind,
        stream_type_bytes(QpackStreamType::Decoder.value()),
    )
    .await?;
    loop {
        let octets = poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![_, _, tables, _] = view.needs();
                tables.poll_instruction_octets(cx)
            })
        })
        .await;
        write_to(&mut stream, kind, octets).await?;
        host.with(|mut view| {
            let list_pat![_, _, tables, _] = view.needs();
            tables.finish_instruction_write();
        });
    }
}

#[export_needs]
impl<T: ConnectionChoices, Q: Composition> CallKind<Q, Connection<T>> for Accept<T> {
    type Needs = List![
        Mut<Quic<T::Layer>>,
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
///
/// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
#[call]
pub(crate) async fn accept<
    T: ConnectionChoices,
    W: CallFamily<C = Accept<T>, K = Connection<T>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let layer = host.with(|mut view| {
        let list_pat![quic, _] = view.needs();
        quic.layer.clone()
    });
    // A stream the future did not give stays for the next accept.
    while let Ok(stream) = layer.accept_unidirectional().await {
        host.with(|mut view| {
            let list_pat![_, requests] = view.needs();
            let id = crate::quic::ReceiveStream::stream_id(&stream);
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionAsk::PeerUnidirectional { id, stream },
            ));
        });
    }
}

#[export_needs]
impl<T: ConnectionChoices, Q: Composition> CallKind<Q, Connection<T>> for AcceptRequests<T> {
    type Needs = List![
        Mut<Quic<T::Layer>>,
        Ref<LocalSide>,
        Mut<Closing>,
        Mut<QpackTables<T::EncoderPolicy>>,
        Requests<NodeRequest<Connection<T>, Connection<T>>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        AcceptRequests::new()
    }
}

/// Accepts the bidirectional streams the peer opens ([RFC 9114 §6.1]).
///
/// A server turns a stream away if its own GOAWAY frame, sent or asked for,
/// has the identifier of the stream or a lower one: the request on it has
/// not been and will not be processed, which the peer is told with
/// H3_REQUEST_REJECTED, so that it may send the request again elsewhere
/// ([RFC 9114 §5.2], [RFC 9114 §4.1.1]), and its QPACK encoder is told that
/// the stream is not read ([RFC 9204 §4.4.2]). Otherwise the connection adds a
/// node to read the start of the stream. A client has no bidirectional stream to
/// accept: a server that opens one is a failure of the connection
/// ([RFC 9114 §6.1]).
///
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
/// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
#[call]
pub(crate) async fn accept_requests<
    T: ConnectionChoices,
    W: CallFamily<C = AcceptRequests<T>, K = Connection<T>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    let layer = host.with(|mut view| {
        let list_pat![quic, _, _, _, _] = view.needs();
        quic.layer.clone()
    });
    while let Ok(BidirectionalStream { receive, send }) = layer.accept_bidirectional().await {
        host.with(|mut view| {
            let list_pat![quic, local, closing, tables, requests] = view.needs();
            accepted_bidirectional::<T>(
                quic.role, local, closing, tables, *requests, receive, send,
            );
        });
    }
}

/// Deals with a bidirectional stream the peer opened, as an endpoint in
/// `role`.
fn accepted_bidirectional<T: ConnectionChoices>(
    role: Role,
    local: &LocalSide,
    closing: &mut Closing,
    tables: &mut QpackTables<T::EncoderPolicy>,
    requests: RequestBox<'_, NodeRequest<Connection<T>, Connection<T>>>,
    mut receive: <T::Layer as QuicLayer>::ReceiveStream,
    mut send: <T::Layer as QuicLayer>::SendStream,
) {
    match role {
        Role::Client => closing.fail(ConnectionError::ServerBidirectionalStream),
        Role::Server => {
            let id = receive.stream_id();
            if local.rejects(id) {
                receive.stop_sending(ErrorCode::H3_REQUEST_REJECTED);
                send.reset(ErrorCode::H3_REQUEST_REJECTED);
                tables.cancel_stream(closing, id);
            } else {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionAsk::Request { id, receive, send },
                ));
            }
        }
    }
}

#[export_needs]
impl<T: ConnectionChoices, Q: Composition> CallKind<Q, Connection<T>> for Closer<T> {
    type Needs = List![Mut<Quic<T::Layer>>, Mut<Closing>];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        Closer::new()
    }
}

/// Ends the connection and records how: when the layer ends on its own
/// ([RFC 9001 §4.6.2]), or, with the code of the failure or of the
/// application's close that is recorded, by closing the layer. A layer that has ended cannot be closed: it ended
/// the connection first, whatever failure is recorded.
///
/// [RFC 9001 §4.6.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6.2
#[call]
pub(crate) async fn closer<
    T: ConnectionChoices,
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
            let list_pat![quic, closing] = view.needs();
            let end = match ended.as_mut().poll(cx) {
                Poll::Ready(end) => ConnectionEnd::LayerEnded { end },
                Poll::Pending => match closing.poll_reason(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(CloseReason::Failure(error)) => {
                        quic.layer.close(error.code());
                        ConnectionEnd::Failed { error }
                    }
                    Poll::Ready(CloseReason::Application(code)) => {
                        quic.layer.close(code);
                        ConnectionEnd::Closed { code }
                    }
                },
            };
            closing.end = Some(end);
            Poll::Ready(())
        })
    })
    .await;
}
