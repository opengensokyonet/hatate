//! Select the code space by frame type before interpreting the number.
use core::fmt;
use hatate_connection::{
    error::ConnectionEnd,
    quic::{CloseReason, ConnectionClose, LayerEnd},
};
use hatate_wire::error_code::{ErrorCode, ErrorCodePart as _};
use sakuya_connection::v1::close::{ApplicationClose, LocalCloseCause, TransportClose};
use sakuya_stream_v1::connection::{CloseReason as QuicClose, ImmediateClose};
use sakuya_wire_v1::transport_error::TransportErrorCode;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LogLayer {
    Transport,
    Tls,
    H3,
    Wt,
    App,
}

impl fmt::Display for LogLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Transport => "layer=transport",
            Self::Tls => "layer=tls",
            Self::H3 => "layer=h3",
            Self::Wt => "layer=wt",
            Self::App => "layer=app",
        })
    }
}

impl LogLayer {
    fn transport(code: TransportErrorCode) -> Self {
        if code.crypto_alert().is_some() {
            Self::Tls
        } else {
            Self::Transport
        }
    }

    fn application(code: ErrorCode) -> Self {
        type DatagramWire =
            <hatate_connection_datagram::Part as hatate_connection::protocol::PartStart>::Wire;
        if !code.is_reserved()
            && hatate_wire_web_transport::Part::ERROR_CODES.contains(code.value())
        {
            Self::Wt
        } else if hatate_wire::Part::ERROR_CODES.contains(code.value())
            || DatagramWire::ERROR_CODES.contains(code.value())
        {
            Self::H3
        } else {
            Self::App
        }
    }

    pub(crate) fn quic_end<E, T: TransportClose, A: ApplicationClose, R>(
        reason: &QuicClose<LocalCloseCause<E, T, A, R>>,
    ) -> Self {
        match reason {
            QuicClose::Local(cause) => match cause.as_ref() {
                LocalCloseCause::Handshake(error) => Self::transport(error.code()),
                LocalCloseCause::HandshakeAbandoned => Self::Tls,
                LocalCloseCause::Application(close) => Self::application(close.code().get().into()),
                _ => Self::Transport,
            },
            QuicClose::Peer(close) => Self::peer_close(close),
            _ => Self::Transport,
        }
    }

    pub(crate) fn peer_close(close: &ImmediateClose) -> Self {
        match close {
            ImmediateClose::Transport(close) => Self::transport(close.code),
            ImmediateClose::Application(close) => Self::application(close.code.get().into()),
        }
    }

    /// A layer failure may surface in an operation on a request or WT stream.
    pub(crate) fn for_error(self, mut error: &(dyn std::error::Error + 'static)) -> Self {
        loop {
            if let Some(ended) =
                error.downcast_ref::<hatate_connection::error::ConnectionEndedError>()
            {
                return Self::http_end(&ended.end);
            }
            let Some(source) = error.source() else {
                return self;
            };
            error = source;
        }
    }

    pub(crate) fn http_end(end: &ConnectionEnd) -> Self {
        match end {
            ConnectionEnd::LayerEnded {
                end:
                    LayerEnd::ConnectionClosed {
                        reason: CloseReason::Peer(close) | CloseReason::Local(close),
                    },
            } => match close {
                ConnectionClose::Transport { code, .. } => {
                    Self::transport(TransportErrorCode::new(*code))
                }
                ConnectionClose::Application { code, .. } => Self::application(*code),
            },
            ConnectionEnd::LayerEnded { .. } => Self::Transport,
            ConnectionEnd::Failed { error } => Self::application(error.code()),
            ConnectionEnd::Closed { code } => Self::application(*code),
            ConnectionEnd::DriverDropped | ConnectionEnd::Panicked => Self::H3,
        }
    }
}

/// Preserve the socket or interface failure instead of only reporting
/// the later connection timeout.
pub(crate) fn binding_end<E: std::error::Error>(
    role: &str,
    stop: sakuya_endpoint_v1::binding::BindingStopReason<E>,
) {
    if let sakuya_endpoint_v1::binding::BindingStopReason::BindingEnded(reason) = stop {
        eprintln!(
            "{role}: layer=transport binding ended: {}",
            snafu::Report::from_error(reason)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hatate_wire_web_transport::{WT_ALPN_ERROR, WT_FLOW_CONTROL_ERROR};
    use sakuya_var_int::VarInt;

    #[test]
    fn the_same_number_can_be_a_tls_alert_or_an_http_error() {
        let code = ErrorCode::H3_MISSING_SETTINGS;
        for (close, label) in [
            (
                ConnectionClose::Transport {
                    code: code.value(),
                    frame_type: None,
                    reason_phrase: "wt".into(),
                },
                "layer=tls",
            ),
            (
                ConnectionClose::Application {
                    code,
                    reason_phrase: "tls".into(),
                },
                "layer=h3",
            ),
        ] {
            let end = ConnectionEnd::LayerEnded {
                end: LayerEnd::ConnectionClosed {
                    reason: CloseReason::Peer(close),
                },
            };
            assert_eq!(LogLayer::http_end(&end).to_string(), label);
        }
        assert_eq!(
            LogLayer::transport(TransportErrorCode::NO_VIABLE_PATH).to_string(),
            "layer=transport"
        );
    }

    #[test]
    fn http_datagram_error_is_an_http3_failure() {
        // RFC 9297 §2.1, including on connections that also use WebTransport.
        let code = ErrorCode::new(VarInt::from_u32(0x33));
        assert_eq!(LogLayer::application(code).to_string(), "layer=h3");
        let error = hatate_connection::error::ConnectionEndedError {
            end: ConnectionEnd::LayerEnded {
                end: LayerEnd::ConnectionClosed {
                    reason: CloseReason::Peer(ConnectionClose::Application {
                        code,
                        reason_phrase: Default::default(),
                    }),
                },
            },
        };
        assert_eq!(LogLayer::Wt.for_error(&error), LogLayer::H3);
    }

    #[test]
    fn extension_errors_use_the_wire_registry() {
        for code in [WT_ALPN_ERROR, WT_FLOW_CONTROL_ERROR] {
            assert_eq!(
                LogLayer::http_end(&ConnectionEnd::Closed { code }).to_string(),
                "layer=wt"
            );
        }
        assert_eq!(
            LogLayer::application(ErrorCode::new(VarInt::ZERO)).to_string(),
            "layer=app"
        );
    }
}
