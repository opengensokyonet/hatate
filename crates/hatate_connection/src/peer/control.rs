//! The control stream of the peer ([RFC 9114 §6.2.1]).
//!
//! [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
use hatate_wire::{
    Role,
    frame::{
        GoawayFrameType, GoawayId, Http3FrameType, MaxPushIdFrameType, PushId, SettingsFrameType,
    },
    settings::{
        Setting,
        codec::SettingParameter,
        set::{SettingList as WireSettings, Settings},
    },
    stream::http3::UnreadControlStream,
};
use hatate_wire_qpack::QpackMaxTableCapacity;
use nitori_call::{LentAccess, OnReceiver};
use nitori_driver::{
    call::{CallFamily, Composition, LoanNeeds},
    nitori_hetero::list_pat,
};
use nitori_io::Value;
use sakuya_var_int::{VarInt, VarIntField};

use super::{PeerStream, code_or_closed};
use crate::{
    ConnectionComposition, LayerOf, ReceivedControlId, ReceivedSettings,
    codeless::CodelessReceiveStream,
    error::ConnectionError,
    protocol::{SettingList, streams::Wires},
    quic::{Metadata, QuicLayer},
    state::AcceptedSettings,
    structure::{PeerUnidirectional, WakePriority},
};

type PeerControlStream<T, Y> = UnreadControlStream<
    Wires<T>,
    CodelessReceiveStream<<Y as QuicLayer>::ReceiveStream>,
    Metadata<Y>,
>;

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
    stream: PeerControlStream<T, LayerOf<T::Choices>>,
) -> Result<(), ConnectionError>
where
    T: ConnectionComposition,
    W: CallFamily<
            C = PeerStream<T>,
            K = PeerUnidirectional<T>,
            Q: Composition<Priority = WakePriority>,
        >,
{
    let mut stream = stream
        .read_first_frame::<OnReceiver, _>()
        .await
        .map_err(|error| ConnectionError::ControlStream {
            code: code_or_closed(&error),
        })?;
    let mut settings = Settings::<SettingList<T>>::new();
    let sender = match role {
        Role::Client => Role::Server,
        Role::Server => Role::Client,
    };
    let mut original;
    {
        let mut frame = stream.frame();
        original = ReceivedSettings {
            header: frame
                .header()
                .clone()
                .try_into_type::<SettingsFrameType>()
                .expect("the control stream checked the frame type"),
            parameters: alloc::vec::Vec::new(),
        };
        let payload = frame.payload();
        while payload.remaining() != VarInt::ZERO {
            let parameter = payload
                .decode::<SettingParameter<_>, OnReceiver>()
                .await
                .map_err(|error| ConnectionError::ControlStream {
                    code: code_or_closed(&error),
                })?;
            if <SettingList<T> as WireSettings>::ignores(parameter.identifier.value.get(), sender) {
                continue;
            }
            let found = settings
                .insert(SettingParameter {
                    identifier: Value {
                        value: parameter.identifier.value,
                        metadata: (),
                    },
                    value: Value {
                        value: parameter.value.value,
                        metadata: (),
                    },
                })
                .map_err(|error| ConnectionError::ControlStream {
                    code: code_or_closed(&error),
                })?;
            if matches!(found, Setting::Known(_)) {
                original.parameters.push(parameter);
            }
        }
    }
    host.with(|mut view| {
        let list_pat![peer, _, tables, _, _] = view.needs();
        // Found by its identifier, as the list depends on the host's parts;
        // the composition starts with `Http`, whose `hatate_wire::Part`
        // claims this type, so `None` is only a setting the peer did not
        // send.
        let peer_max = settings
            .find::<QpackMaxTableCapacity>()
            .map_or(VarInt::ZERO, |setting| setting.value().get());
        tables.apply_peer_settings(peer_max);
        peer.received.settings = Some(alloc::boxed::Box::new(AcceptedSettings {
            values: settings,
            original,
            goaway: None,
            max_push_id: None,
        }));
        peer.wake_settings_waiters();
    });
    loop {
        let mut frame = stream
            .next_known_frame::<OnReceiver, _>()
            .await
            .map_err(|error| ConnectionError::ControlStream {
                code: code_or_closed(&error),
            })?;
        let frame_type = frame.frame_type().value();
        let payload = frame.payload();
        if frame_type == Http3FrameType::Goaway.value() {
            let id = payload
                .decode_to_end::<Value<VarIntField<GoawayId>, _>, OnReceiver>()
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
                match peer.view().goaway {
                    Some(previous) if received.get().get() > previous.get().get() => {
                        Err(ConnectionError::GoawayIncreased { previous, received })
                    }
                    _ => {
                        peer.received.after_settings().goaway = Some(ReceivedControlId {
                            header: frame
                                .header()
                                .clone()
                                .try_into_type::<GoawayFrameType>()
                                .expect("the control stream checked the frame type"),
                            id,
                        });
                        Ok(())
                    }
                }
            })?;
        } else if frame_type == Http3FrameType::MaxPushId.value() {
            let id = payload
                .decode_to_end::<Value<VarIntField<PushId>, _>, OnReceiver>()
                .await
                .map_err(|error| ConnectionError::ControlStream {
                    code: code_or_closed(&error),
                })?;
            host.with(|mut view| {
                let list_pat![peer, _, _, _, _] = view.needs();
                let received = id.value.get();
                match peer.view().max_push_id {
                    Some(previous) if received.get().get() < previous.get().get() => {
                        Err(ConnectionError::MaxPushIdDecreased { previous, received })
                    }
                    _ => {
                        peer.received.after_settings().max_push_id = Some(ReceivedControlId {
                            header: frame
                                .header()
                                .clone()
                                .try_into_type::<MaxPushIdFrameType>()
                                .expect("the control stream checked the frame type"),
                            id,
                        });
                        Ok(())
                    }
                }
            })?;
        } else if frame_type == Http3FrameType::CancelPush.value() {
            // The payload is read first: a frame that is not a Push ID is
            // the framing's failure, and with a valid one there is still no
            // push to cancel.
            payload
                .decode_to_end::<Value<VarIntField<PushId>, _>, OnReceiver>()
                .await
                .map_err(|error| ConnectionError::ControlStream {
                    code: code_or_closed(&error),
                })?;
            return Err(ConnectionError::PushNotAllowed);
        }
    }
}
