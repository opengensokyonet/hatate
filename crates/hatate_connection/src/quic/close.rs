//! Why a QUIC connection closed.
use core::fmt;

use bytes::Bytes;
use hatate_wire::error_code::ErrorCode;
use sakuya_var_int::VarInt;

/// Why a QUIC connection closed ([RFC 9000 §10]).
///
/// [RFC 9000 §10]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// The peer closed it with a CONNECTION_CLOSE frame ([RFC 9000 §10.2]).
    ///
    /// [RFC 9000 §10.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2
    Peer(ConnectionClose),
    /// This endpoint closed it: the QUIC layer because the peer broke a rule
    /// of the transport, or whoever else uses the QUIC connection. A close of
    /// the HTTP/3 connection itself is
    /// [`ConnectionEnd::Failed`](crate::error::ConnectionEnd::Failed) or
    /// [`ConnectionEnd::Closed`](crate::error::ConnectionEnd::Closed).
    ///
    /// This is the close it meant to send. The frame that went out can differ:
    /// before the handshake is confirmed, for example, a close of the
    /// application can go out as one of the transport, without its phrase
    /// ([RFC 9000 §10.2.3]).
    ///
    /// [RFC 9000 §10.2.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2.3
    Local(ConnectionClose),
    /// Nothing came from the peer for the idle timeout ([RFC 9000 §10.1]).
    ///
    /// [RFC 9000 §10.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.1
    IdleTimeout,
    /// The peer sent a stateless reset: it no longer has the state of the
    /// connection ([RFC 9000 §10.3]).
    ///
    /// [RFC 9000 §10.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3
    StatelessReset,
    /// It ended in another way, and no CONNECTION_CLOSE frame was sent or
    /// received: no path was left, for example, nothing drives the QUIC
    /// connection any more, or the server of a request in 0-RTT has no version
    /// of QUIC in common with this client.
    Aborted,
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Peer(close) => write!(f, "the peer closed the connection with {close}"),
            Self::Local(close) => write!(f, "this endpoint closed the connection with {close}"),
            Self::IdleTimeout => f.write_str("the connection was idle for too long"),
            Self::StatelessReset => f.write_str("the peer sent a stateless reset"),
            Self::Aborted => f.write_str("the connection ended without a close"),
        }
    }
}

/// What a CONNECTION_CLOSE frame says ([RFC 9000 §19.19]).
///
/// The reason phrase of a peer is input from the network: any octets, which
/// need not be the UTF-8 that [RFC 9000 §19.19] asks for. Nothing but the size
/// of the packet that carried it limits its length, as a frame is not split
/// between packets. The field holds it as it came. To show it, use the
/// [`Display`](fmt::Display) of this type, which escapes what is not
/// printable and cuts the phrase off after 256 characters.
///
/// [RFC 9000 §19.19]: https://www.rfc-editor.org/rfc/rfc9000.html#section-19.19
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionClose {
    /// The application closed the connection (type 0x1d): with HTTP/3, the
    /// code is an error code of [RFC 9114 §8.1] or of an extension.
    ///
    /// [RFC 9114 §8.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1
    Application {
        /// The Error Code field.
        code: ErrorCode,
        /// The Reason Phrase field, often empty.
        reason_phrase: Bytes,
    },
    /// The QUIC layer closed the connection (type 0x1c).
    Transport {
        /// The Error Code field: a transport error code ([RFC 9000 §20.1]).
        ///
        /// [RFC 9000 §20.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-20.1
        code: VarInt,
        /// The type of the frame that triggered the error, `None` if it is
        /// unknown.
        frame_type: Option<VarInt>,
        /// The Reason Phrase field, often empty.
        reason_phrase: Bytes,
    },
}

impl fmt::Display for ConnectionClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason_phrase = match self {
            Self::Application {
                code,
                reason_phrase,
            } => {
                write!(f, "application error {code}")?;
                reason_phrase
            }
            Self::Transport {
                code,
                frame_type,
                reason_phrase,
            } => {
                write!(f, "transport error {:#04x}", code.get())?;
                if let Some(frame_type) = frame_type {
                    write!(f, " for a frame of type {:#04x}", frame_type.get())?;
                }
                reason_phrase
            }
        };
        if reason_phrase.is_empty() {
            return Ok(());
        }
        write!(f, ": {}", ShownPhrase(reason_phrase))
    }
}

/// How many characters of a reason phrase are shown.
const SHOWN_CHARACTERS: usize = 256;

/// A reason phrase in quotes, as text that is safe in a log or on a terminal:
/// on one line, and without control characters or ones that change the
/// direction of the text around them.
struct ShownPhrase<'a>(&'a [u8]);

impl fmt::Display for ShownPhrase<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut left = SHOWN_CHARACTERS;
        f.write_str("\"")?;
        for chunk in self.0.utf8_chunks() {
            for character in chunk.valid().chars() {
                let Some(rest) = left.checked_sub(1) else {
                    return self.cut_off(f);
                };
                left = rest;
                write!(f, "{}", character.escape_debug())?;
            }
            for octet in chunk.invalid() {
                let Some(rest) = left.checked_sub(1) else {
                    return self.cut_off(f);
                };
                left = rest;
                write!(f, "\\x{octet:02x}")?;
            }
        }
        f.write_str("\"")
    }
}

impl ShownPhrase<'_> {
    fn cut_off(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"... ({} bytes in all)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::ToString as _, vec};

    use super::*;

    fn application(reason_phrase: impl AsRef<[u8]>) -> ConnectionClose {
        ConnectionClose::Application {
            code: ErrorCode::H3_NO_ERROR,
            reason_phrase: Bytes::copy_from_slice(reason_phrase.as_ref()),
        }
    }

    #[test]
    fn a_close_says_who_closed_and_with_which_code() {
        let transport = |frame_type, reason_phrase| ConnectionClose::Transport {
            code: VarInt::from_u32(0x0a),
            frame_type,
            reason_phrase,
        };
        for (reason, said) in [
            (
                CloseReason::Peer(application("")),
                "the peer closed the connection with application error 0x0100",
            ),
            (
                CloseReason::Peer(application("going away")),
                "the peer closed the connection with application error 0x0100: \"going away\"",
            ),
            (
                CloseReason::Local(transport(None, Bytes::new())),
                "this endpoint closed the connection with transport error 0x0a",
            ),
            (
                CloseReason::Peer(transport(Some(VarInt::from_u32(6)), "bad".into())),
                "the peer closed the connection with transport error 0x0a \
                 for a frame of type 0x06: \"bad\"",
            ),
        ] {
            assert_eq!(reason.to_string(), said);
        }
    }

    #[test]
    fn a_reason_phrase_is_shown_without_what_a_terminal_would_act_on() {
        let phrases: [(&[u8], &str); 6] = [
            ("再见".as_bytes(), "再见"),
            (b"a\"b\\c", r#"a\"b\\c"#),
            (b"\x1b[2J\r\n\0", r"\u{1b}[2J\r\n\0"),
            // an override and an isolate of the direction of text, a line
            // separator, and a C1 control
            (
                "\u{202e}\u{2066}\u{2028}\u{9b}".as_bytes(),
                r"\u{202e}\u{2066}\u{2028}\u{9b}",
            ),
            // not UTF-8, alone and between characters
            (b"\xff", r"\xff"),
            (b"a\xe5\x86b", r"a\xe5\x86b"),
        ];
        for (phrase, shown) in phrases {
            assert_eq!(
                application(phrase).to_string(),
                format!("application error 0x0100: \"{shown}\"")
            );
        }
    }

    #[test]
    fn a_long_reason_phrase_is_cut_off() {
        let shown = |octet: u8, length| application(vec![octet; length]).to_string();
        let whole = "x".repeat(SHOWN_CHARACTERS);
        assert_eq!(
            shown(b'x', SHOWN_CHARACTERS),
            format!("application error 0x0100: \"{whole}\"")
        );
        assert_eq!(
            shown(b'x', 1200),
            format!("application error 0x0100: \"{whole}\"... (1200 bytes in all)")
        );
        assert!(shown(0xff, 1200).ends_with(r#"\xff"... (1200 bytes in all)"#));
    }
}
