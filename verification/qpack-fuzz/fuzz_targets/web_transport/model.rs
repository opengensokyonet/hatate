//! What the peer of a WebTransport session sent on its CONNECT stream, read by
//! the rules of draft-ietf-webtrans-http3-17.

/// What the application is told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Drain,
    Capsule { capsule_type: u64, length: u64 },
    Closed { code: u32, message: String },
}

/// What is wrong with a capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Truncated,
    CloseTooShort,
    MessageTooLong,
    MessageNotUtf8,
    DrainNotEmpty,
    MaxStreamData,
    StreamDataBlocked,
}

/// How the CONNECT stream ends the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// The peer closed it, and ended the stream or sent more.
    Closed {
        trailing: bool,
    },
    Malformed(Fault),
    /// The stream was reset.
    Reset,
}

/// How the peer ended the CONNECT stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Finished,
    Reset,
}

#[derive(Debug, Default)]
pub struct Reading {
    pub events: Vec<Event>,
    /// Where the value of each capsule of the application starts.
    pub values: Vec<usize>,
    /// WT_CLOSE_SESSION was read, which ends the session before the stream.
    pub closed: bool,
    pub ending: Option<Ending>,
}

/// Takes an integer from the front of `bytes` (RFC 9000 §16).
fn var_int(bytes: &mut &[u8]) -> Option<u64> {
    let first = *bytes.first()?;
    let (integer, rest) = bytes.split_at_checked(1 << (first >> 6))?;
    *bytes = rest;
    Some(
        integer[1..]
            .iter()
            .fold(u64::from(first & 0x3f), |value, octet| {
                value << 8 | u64::from(*octet)
            }),
    )
}

/// Reads the capsules of `content`, the payloads of the DATA frames so far.
pub fn read(content: &[u8], end: Option<End>) -> Reading {
    let mut reading = Reading::default();
    let mut rest = content;
    let ending = loop {
        if rest.is_empty() && end == Some(End::Finished) {
            // As WT_CLOSE_SESSION with the code 0 and no message (draft §6).
            reading.events.push(Event::Closed {
                code: 0,
                message: String::new(),
            });
            break Some(Ending::Closed { trailing: false });
        }
        // Reads on, or waits, or fails where the stream ended.
        let cut = match end {
            None => None,
            Some(End::Finished) => Some(Ending::Malformed(Fault::Truncated)),
            Some(End::Reset) => Some(Ending::Reset),
        };
        let (Some(capsule_type), Some(length)) = (var_int(&mut rest), var_int(&mut rest)) else {
            break cut;
        };
        let start = content.len() - rest.len();
        let value = usize::try_from(length)
            .ok()
            .and_then(|length| rest.split_at_checked(length));
        match capsule_type {
            0x2843 if length < 4 => break Some(Ending::Malformed(Fault::CloseTooShort)),
            0x2843 if length > 1028 => break Some(Ending::Malformed(Fault::MessageTooLong)),
            0x78ae if length != 0 => break Some(Ending::Malformed(Fault::DrainNotEmpty)),
            0x190b_4d3e => break Some(Ending::Malformed(Fault::MaxStreamData)),
            0x190b_4d42 => break Some(Ending::Malformed(Fault::StreamDataBlocked)),
            0x2843 => {
                let Some((value, tail)) = value else {
                    break cut;
                };
                let (code, message) = value.split_first_chunk().expect("at least 4 octets");
                let Ok(message) = str::from_utf8(message) else {
                    break Some(Ending::Malformed(Fault::MessageNotUtf8));
                };
                reading.closed = true;
                let trailing = !tail.is_empty();
                if !trailing && end != Some(End::Finished) {
                    break cut;
                }
                reading.events.push(Event::Closed {
                    code: u32::from_be_bytes(*code),
                    message: message.to_owned(),
                });
                break Some(Ending::Closed { trailing });
            }
            0x78ae => reading.events.push(Event::Drain),
            // Flow control, which is off.
            0x190b_4d3d | 0x190b_4d3f..=0x190b_4d41 | 0x190b_4d43 | 0x190b_4d44 => {}
            _ => {
                reading.events.push(Event::Capsule {
                    capsule_type,
                    length,
                });
                reading.values.push(start);
            }
        }
        match value {
            Some((_, tail)) => rest = tail,
            None => break cut,
        }
    };
    reading.ending = ending;
    reading
}
