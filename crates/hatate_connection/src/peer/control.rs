//! The control stream of the peer ([RFC 9114 §6.2.1]).
//!
//! [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
use hatate_wire::{
    Role,
    frame::{GoawayId, Http3FrameType, PushId},
    settings::{codec::SettingParameter, set::Settings},
    stream::http3::ControlStream,
};
use hatate_wire_qpack::QpackMaxTableCapacity;
use nitori_call::{LentAccess, OnReceiver};
use nitori_driver::{
    call::{CallFamily, Composition, LoanNeeds},
    nitori_hetero::list_pat,
};
use nitori_io::Value;
use sakuya_var_int::{VarInt, VarIntField};

use super::{Parts, PeerStream, code_or_closed};
use crate::{
    codeless::CodelessReceiveStream,
    config::ConnectionChoices,
    error::ConnectionError,
    quic::QuicLayer,
    state::PeerSettingList,
    structure::{PeerUnidirectional, WakePriority},
};

/// Reads the control stream: the SETTINGS frame it starts with, and then the
/// frames after it, until it fails.
///
/// The stream is critical: its end is a failure of the connection. The
/// frames `hatate_wire` reads for the kind of stream are the only ones that
/// arrive here; GOAWAY and MAX_PUSH_ID are kept, CANCEL_PUSH is refused for
/// there is no push to cancel.
pub(super) async fn read<T, W>(
    role: Role,
    host: &mut impl LentAccess<Family = W>,
    mut stream: ControlStream<
        Parts,
        CodelessReceiveStream<<T::Layer as QuicLayer>::ReceiveStream>,
        (),
    >,
) -> Result<(), ConnectionError>
where
    T: ConnectionChoices,
    W: CallFamily<
            C = PeerStream<T>,
            K = PeerUnidirectional<T>,
            Q: Composition<Priority = WakePriority>,
        >,
{
    let mut settings = Settings::<PeerSettingList>::new();
    {
        let mut payload = stream.frame().into_payload();
        while payload.remaining() > 0 {
            let parameter = payload
                .decode::<SettingParameter, OnReceiver>()
                .await
                .map_err(|error| ConnectionError::ControlStream {
                    code: code_or_closed(&error),
                })?;
            settings
                .insert(parameter)
                .map_err(|error| ConnectionError::ControlStream {
                    code: code_or_closed(&error),
                })?;
        }
    }
    host.with(|mut view| {
        let list_pat![peer, _, tables, _, _] = view.needs();
        let peer_max = settings
            .get::<QpackMaxTableCapacity, _>()
            .map_or(VarInt::ZERO, |setting| setting.value().get());
        tables.apply_peer_settings(peer_max);
        peer.settings = Some(settings);
    });
    loop {
        let frame = stream
            .next_known_frame::<OnReceiver, _>()
            .await
            .map_err(|error| ConnectionError::ControlStream {
                code: code_or_closed(&error),
            })?;
        let frame_type = frame.frame_type().value();
        let mut payload = frame.into_payload();
        if frame_type == Http3FrameType::Goaway.value() {
            let id = payload
                .decode_to_end::<Value<VarIntField<GoawayId>, ()>, OnReceiver>()
                .await
                .map_err(|error| ConnectionError::ControlStream {
                    code: code_or_closed(&error),
                })?;
            host.with(|mut view| {
                let list_pat![peer, _, _, _, _] = view.needs();
                let received = id.value.get();
                // A server names a stream a client opened a request on:
                // client-initiated and bidirectional, the two low bits 0.
                if role == Role::Client && received.get().get() % 4 != 0 {
                    return Err(ConnectionError::GoawayNotRequestStream { id: received });
                }
                match peer.goaway {
                    Some(previous) if received.get().get() > previous.get().get() => {
                        Err(ConnectionError::GoawayIncreased { previous, received })
                    }
                    _ => {
                        peer.goaway = Some(received);
                        Ok(())
                    }
                }
            })?;
        } else if frame_type == Http3FrameType::MaxPushId.value() {
            let id = payload
                .decode_to_end::<Value<VarIntField<PushId>, ()>, OnReceiver>()
                .await
                .map_err(|error| ConnectionError::ControlStream {
                    code: code_or_closed(&error),
                })?;
            host.with(|mut view| {
                let list_pat![peer, _, _, _, _] = view.needs();
                let received = id.value.get();
                match peer.max_push_id {
                    Some(previous) if received.get().get() < previous.get().get() => {
                        Err(ConnectionError::MaxPushIdDecreased { previous, received })
                    }
                    _ => {
                        peer.max_push_id = Some(received);
                        Ok(())
                    }
                }
            })?;
        } else if frame_type == Http3FrameType::CancelPush.value() {
            // The payload is read first: a frame that is not a Push ID is
            // the framing's failure, and with a valid one there is still no
            // push to cancel.
            payload
                .decode_to_end::<Value<VarIntField<PushId>, ()>, OnReceiver>()
                .await
                .map_err(|error| ConnectionError::ControlStream {
                    code: code_or_closed(&error),
                })?;
            return Err(ConnectionError::PushNotAllowed);
        }
    }
}
