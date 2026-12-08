//! The calls of the connection node: accepting the peer's streams, opening
//! this endpoint's own, and closing.
use alloc::vec::Vec;
use core::{future::poll_fn, task::Poll};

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
/// peer there is no dynamic table and how large a field section may be
/// ([RFC 9114 §4.2.2]).
///
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
///
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
/// [RFC 9114 §7.2.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4
fn control_stream_start(maximum_table_capacity: QpackMaxTableCapacity) -> Vec<u8> {
    let payload = SettingsPayload::<Settings>::new(alloc::vec![
        setting(maximum_table_capacity),
        setting(MaxFieldSectionSize::new(VarIntField::shortest(
            VarInt::from_u32(crate::MAXIMUM_FIELD_SECTION_SIZE)
        ))),
        setting(QpackBlockedStreams::new(VarIntField::shortest(
            VarInt::ZERO
        ))),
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
impl<Y: QuicLayer + 'static, Q: Composition> CallKind<Q, Connection<Y>> for LocalStreams<Y> {
    type Needs = List![Mut<Quic<Y>>, Mut<LocalSide>, Ref<QpackTables>, Mut<Closing>];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<Y>) -> Self {
        LocalStreams::new()
    }
}

/// Opens the streams this endpoint starts the connection with, and then
/// writes what it is asked to on the control stream.
///
/// The control stream carries SETTINGS first ([RFC 9114 §6.2.1]); the QPACK
/// encoder and decoder streams carry their type and nothing else while the
/// dynamic table has the capacity 0 ([RFC 9204 §4.2]). The three streams
/// stay open as long as the connection does. A GOAWAY frame
/// ([RFC 9114 §5.2]) is written only once all three are open: a peer whose
/// limit of unidirectional streams is below 3 breaks [RFC 9114 §6.2], and
/// leaves the frame waiting.
///
/// When one of the three cannot be opened or written, the connection fails
/// with H3_CLOSED_CRITICAL_STREAM ([RFC 9114 §6.2.1], [RFC 9204 §4.2]);
/// unless the layer has ended, which ends the connection as it is.
///
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
/// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
/// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
#[call]
pub(crate) async fn local_streams<
    Y: QuicLayer + 'static,
    W: CallFamily<C = LocalStreams<Y>, K = Connection<Y>, Q: Composition<Priority = WakePriority>>,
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

/// Opens the three streams and writes the control stream, until a write
/// fails.
async fn run_local_streams<
    Y: QuicLayer + 'static,
    W: CallFamily<C = LocalStreams<Y>, K = Connection<Y>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) -> Result<!, ConnectionError> {
    let capacity = host.with(|mut view| {
        let list_pat![_, _, table, _] = view.needs();
        table.decoder.maximum_capacity()
    });
    let mut control = open(host, SingleStreamKind::Control).await?;
    write_to(
        &mut control,
        SingleStreamKind::Control,
        control_stream_start(QpackMaxTableCapacity::new(VarIntField::shortest(capacity))),
    )
    .await?;
    let mut encoder = open(host, SingleStreamKind::QpackEncoder).await?;
    write_to(
        &mut encoder,
        SingleStreamKind::QpackEncoder,
        stream_type_bytes(QpackStreamType::Encoder.value()),
    )
    .await?;
    let mut decoder = open(host, SingleStreamKind::QpackDecoder).await?;
    write_to(
        &mut decoder,
        SingleStreamKind::QpackDecoder,
        stream_type_bytes(QpackStreamType::Decoder.value()),
    )
    .await?;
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
async fn open<Y: QuicLayer + 'static, W>(
    host: &mut impl LentAccess<Family = W>,
    kind: SingleStreamKind,
) -> Result<Y::SendStream, ConnectionError>
where
    W: CallFamily<C = LocalStreams<Y>, K = Connection<Y>, Q: Composition<Priority = WakePriority>>,
{
    poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![quic, _, _, _] = view.needs();
            quic.layer.poll_open_unidirectional(cx)
        })
    })
    .await
    .map_err(|_| ConnectionError::LocalStreamClosed { kind })
}

#[export_needs]
impl<Y: QuicLayer + 'static, Q: Composition> CallKind<Q, Connection<Y>> for Accept<Y> {
    type Needs = List![
        Mut<Quic<Y>>,
        Requests<NodeRequest<Connection<Y>, Connection<Y>>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<Y>) -> Self {
        Accept::new()
    }
}

/// Accepts the unidirectional streams the peer opens, and has the
/// connection add a node to read each ([RFC 9114 §6.2]).
///
/// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
#[call]
pub(crate) async fn accept<
    Y: QuicLayer + 'static,
    W: CallFamily<C = Accept<Y>, K = Connection<Y>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    loop {
        let accepted = poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![quic, requests] = view.needs();
                match quic.layer.poll_accept_unidirectional(cx) {
                    Poll::Ready(Ok(stream)) => {
                        let id = crate::quic::ReceiveStream::stream_id(&stream);
                        requests.push(NodeRequest::new(
                            KeyAddress::here(),
                            ConnectionAsk::PeerUnidirectional { id, stream },
                        ));
                        Poll::Ready(true)
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(false),
                    Poll::Pending => Poll::Pending,
                }
            })
        })
        .await;
        if !accepted {
            return;
        }
    }
}

#[export_needs]
impl<Y: QuicLayer + 'static, Q: Composition> CallKind<Q, Connection<Y>> for AcceptRequests<Y> {
    type Needs = List![
        Mut<Quic<Y>>,
        Ref<LocalSide>,
        Mut<Closing>,
        Requests<NodeRequest<Connection<Y>, Connection<Y>>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<Y>) -> Self {
        AcceptRequests::new()
    }
}

/// Accepts the bidirectional streams the peer opens ([RFC 9114 §6.1]).
///
/// A server turns a stream away if its own GOAWAY frame, sent or asked for,
/// has the identifier of the stream or a lower one: the request on it has
/// not been and will not be processed, which the peer is told with
/// H3_REQUEST_REJECTED, so that it may send the request again elsewhere
/// ([RFC 9114 §5.2], [RFC 9114 §4.1.1]). Otherwise the connection adds a
/// node to read the request. A client has no bidirectional stream to
/// accept: a server that opens one is a failure of the connection
/// ([RFC 9114 §6.1]).
///
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
/// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
#[call]
pub(crate) async fn accept_requests<
    Y: QuicLayer + 'static,
    W: CallFamily<C = AcceptRequests<Y>, K = Connection<Y>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    loop {
        let accepted = poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![quic, local, closing, requests] = view.needs();
                match quic.layer.poll_accept_bidirectional(cx) {
                    Poll::Ready(Ok(BidirectionalStream { receive, send })) => {
                        accepted_bidirectional(quic.role, local, closing, *requests, receive, send);
                        Poll::Ready(true)
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(false),
                    Poll::Pending => Poll::Pending,
                }
            })
        })
        .await;
        if !accepted {
            return;
        }
    }
}

/// Deals with a bidirectional stream the peer opened, as an endpoint in
/// `role`.
fn accepted_bidirectional<Y: QuicLayer + 'static>(
    role: Role,
    local: &LocalSide,
    closing: &mut Closing,
    requests: RequestBox<'_, NodeRequest<Connection<Y>, Connection<Y>>>,
    mut receive: Y::ReceiveStream,
    mut send: Y::SendStream,
) {
    match role {
        Role::Client => closing.fail(ConnectionError::ServerBidirectionalStream),
        Role::Server => {
            let id = receive.stream_id();
            if local.rejects(id) {
                receive.stop_sending(ErrorCode::H3_REQUEST_REJECTED);
                send.reset(ErrorCode::H3_REQUEST_REJECTED);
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
impl<Y: QuicLayer + 'static, Q: Composition> CallKind<Q, Connection<Y>> for Closer<Y> {
    type Needs = List![Mut<Quic<Y>>, Mut<Closing>];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<Y>) -> Self {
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
    Y: QuicLayer + 'static,
    W: CallFamily<C = Closer<Y>, K = Connection<Y>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    host.with(|mut view| view.set_wake_priority(WakePriority::Critical));
    poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![quic, closing] = view.needs();
            let end = match quic.layer.poll_ended(cx) {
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
