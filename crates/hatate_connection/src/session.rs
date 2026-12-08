//! The calls of the connection node: accepting the peer's streams, opening
//! this endpoint's own, and closing.
use alloc::vec::Vec;
use core::{future::poll_fn, task::Poll};

use bytes::Bytes;
use frunk_core::coproduct::CoprodInjector;
use hatate_wire::{
    Role,
    frame::{Frame, GoawayFrameType, GoawayId, SettingsFrameType},
    settings::{
        Keyed, KeyedSetting, Setting,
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
    need::{Mut, Ref, Requests},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_io::Value;
use nitori_io::calls::WriteAllHostExt as _;
use sakuya_var_int::{VarInt, VarIntField};

use crate::{
    qpack_table::QpackTables,
    quic::{QuicLayer, SendStream},
    state::{Closing, LocalSide, Quic},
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

/// Writes `bytes` to a stream this endpoint opened. A failure to write
/// means the layer ended, which the closing call ends the connection for.
async fn write_to<W: SendStream>(stream: &mut W, bytes: Vec<u8>) -> Result<(), ()> {
    stream
        .write_all_unpin(Bytes::from(bytes), ())
        .await
        .map(|_| ())
        .map_err(|_| ())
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
/// peer there is no dynamic table.
///
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
/// [RFC 9114 §7.2.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4
fn control_stream_start(maximum_table_capacity: u64) -> Vec<u8> {
    let capacity =
        VarInt::new(maximum_table_capacity).expect("a capacity is a variable-length integer");
    let payload = SettingsPayload::<Settings>::new(alloc::vec![
        setting(QpackMaxTableCapacity::new(VarIntField::shortest(capacity))),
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
    type Needs = List![Mut<Quic<Y>>, Mut<LocalSide>, Ref<QpackTables>];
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
/// stay open as long as the connection does.
///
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
    let capacity = host.with(|mut view| {
        let list_pat![_, _, table] = view.needs();
        table.decoder.maximum_capacity()
    });
    let Some(mut control) = open(host).await else {
        return;
    };
    if write_to(&mut control, control_stream_start(capacity))
        .await
        .is_err()
    {
        return;
    }
    let Some(mut encoder) = open(host).await else {
        return;
    };
    if write_to(
        &mut encoder,
        stream_type_bytes(QpackStreamType::Encoder.value()),
    )
    .await
    .is_err()
    {
        return;
    }
    let Some(mut decoder) = open(host).await else {
        return;
    };
    if write_to(
        &mut decoder,
        stream_type_bytes(QpackStreamType::Decoder.value()),
    )
    .await
    .is_err()
    {
        return;
    }
    loop {
        let id = poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![_, local, _] = view.needs();
                local.poll_goaway(cx)
            })
        })
        .await;
        if write_to(&mut control, goaway_frame(id)).await.is_err() {
            return;
        }
    }
}

/// Opens a unidirectional stream, or gives nothing if the layer has ended.
async fn open<Y: QuicLayer + 'static, W>(
    host: &mut impl LentAccess<Family = W>,
) -> Option<Y::SendStream>
where
    W: CallFamily<C = LocalStreams<Y>, K = Connection<Y>, Q: Composition<Priority = WakePriority>>,
{
    poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![quic, _, _] = view.needs();
            quic.layer.poll_open_unidirectional(cx).map(Result::ok)
        })
    })
    .await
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
                        let role: Role = quic.role;
                        requests.push(NodeRequest::new(
                            KeyAddress::here(),
                            ConnectionAsk::Incoming { id, stream, role },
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
impl<Y: QuicLayer + 'static, Q: Composition> CallKind<Q, Connection<Y>> for Closer<Y> {
    type Needs = List![
        Mut<Quic<Y>>,
        Mut<Closing>,
        Requests<NodeRequest<Connection<Y>, Connection<Y>>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<Y>) -> Self {
        Closer::new()
    }
}

/// Ends the connection: with the code of the failure that is recorded, by
/// closing the layer; or when the layer ends on its own
/// ([RFC 9001 §4.6.2]).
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
            let list_pat![quic, closing, requests] = view.needs();
            if let Some(error) = &closing.failure {
                quic.layer.close(error.code());
            } else if closing.poll_failure(cx).is_pending()
                && quic.layer.poll_ended(cx).is_pending()
            {
                return Poll::Pending;
            }
            requests.push(NodeRequest::new(KeyAddress::here(), ConnectionAsk::End));
            Poll::Ready(())
        })
    })
    .await;
}
