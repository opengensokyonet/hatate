//! What the peer sent on a stream, and an independent reading of it by the
//! rules of RFC 9114.
use std::collections::VecDeque;

use hatate_wire::{Role, error_code::ErrorCode};

/// How a request is read: what the rules of its message depend on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Other,
    Head,
    /// CONNECT, extended or not.
    Connect,
}

/// One thing the peer sent.
#[derive(Clone, Debug)]
pub enum Item {
    Headers {
        lines: Vec<Line>,
        /// The Required Insert Count.
        required: u64,
        /// Whether the head of the frame came whole.
        head: bool,
        whole: bool,
    },
    /// A HEADERS frame longer than the endpoint reads.
    TooLong,
    Data {
        length: u64,
        /// Whether the head of the frame came whole.
        head: bool,
        whole: bool,
    },
    Reserved {
        whole: bool,
    },
    Unknown {
        /// Whether the head of the frame came whole.
        head: bool,
        whole: bool,
    },
    Unexpected {
        frame_type: u64,
    },
    End,
    Reset,
}

impl Item {
    /// The frame, of which only a part came, with its head or not.
    pub fn cut(mut self, with_head: bool) -> Self {
        match &mut self {
            Self::Headers { head, whole, .. }
            | Self::Data { head, whole, .. }
            | Self::Unknown { head, whole } => (*head, *whole) = (with_head, false),
            Self::Reserved { whole } => *whole = false,
            Self::TooLong | Self::Unexpected { .. } | Self::End | Self::Reset => {}
        }
        self
    }
}

pub type Line = (&'static str, String);

/// How the reading of a stream ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ended,
    Incomplete,
    Malformed,
    /// The stream was reset.
    Reset,
    /// The connection fails with this code.
    Breach(ErrorCode),
    /// The stream never was a request.
    NoRequest,

    // Only of the application:
    ConnectionEnded,
    Interrupted,
    Stopped,
    Dropped,
}

/// What the endpoint reads of a stream.
#[derive(Default, Debug)]
pub struct Reading {
    pub heads: usize,
    /// How many of them came until the content, with the final head.
    pub until_content: usize,
    /// Where each DATA frame starts in the content, and its length.
    pub frames: Vec<(u64, u64)>,
    pub outcome: Option<Outcome>,
    /// Whether it waits for the dynamic table.
    pub blocked: bool,
}

/// A stream, as the peer wrote it and as the application read it.
pub struct Stream {
    pub role: Role,
    pub request: Request,
    pub items: Vec<Item>,
    /// A frame is in part written.
    pub midway: bool,
    pub unknown: bool,

    pub script: VecDeque<u8>,
    pub heads: usize,
    /// The first DATA frame that was not given, and the position in the content.
    pub next: usize,
    pub position: u64,
    /// A dropped read skipped some of the content.
    pub skipped: bool,
    /// A read was dropped where that abandons the reader.
    pub abandoned: bool,
    /// The same, and the reader is certain to be abandoned.
    pub lost: bool,
    pub outcome: Option<Outcome>,
}

/// RFC 9114 §4.2; only the head of a request may have TE.
pub fn malformed_line((name, value): &Line, request_head: bool) -> bool {
    name.bytes().any(|byte| byte.is_ascii_uppercase())
        || *name == "connection"
        || *name == "te" && !(request_head && value == "trailers")
}

/// What the lines of a head say, if they are no malformed message.
pub struct Head {
    pub informational: bool,
    pub tunnel: bool,
    /// How many octets the content has, if the head says it.
    pub announced: Option<u64>,
}

/// RFC 9114 §4.2, §4.3, §4.4, RFC 9220 §3.
pub fn read_head(lines: &[Line], role: Role, request: Request, extended: bool) -> Option<Head> {
    let regular = lines.iter().position(|(name, _)| !name.starts_with(':'));
    let (pseudo, fields) = lines.split_at(regular.unwrap_or(lines.len()));
    let malformed = |line| malformed_line(line, role == Role::Server);
    if lines.iter().any(malformed) || fields.iter().any(|(name, _)| name.starts_with(':')) {
        return None;
    }
    let find = |lines: &[Line], wanted| {
        lines
            .iter()
            .find(|(name, _)| *name == wanted)
            .map(|(_, value)| value.clone())
    };
    let known: &[&str] = match role {
        Role::Server => &[":method", ":scheme", ":authority", ":path", ":protocol"],
        Role::Client => &[":status"],
    };
    for (place, (name, _)) in pseudo.iter().enumerate() {
        if !known.contains(name) || pseudo[..place].iter().any(|(other, _)| other == name) {
            return None;
        }
    }
    let announced = find(fields, "content-length").map(|value| value.parse().unwrap());
    if role == Role::Client {
        // Three digits (RFC 9110 §15).
        let status = find(pseudo, ":status").filter(|status| status.len() == 3)?;
        let status: u16 = status.parse().ok()?;
        return match status {
            101 => None,
            100..=199 => Some(Head {
                informational: true,
                tunnel: false,
                announced: None,
            }),
            200..=299 if request == Request::Connect => Some(Head {
                informational: false,
                tunnel: true,
                announced: None,
            }),
            _ => Some(Head {
                informational: false,
                tunnel: false,
                // No content (RFC 9110 §6.4.1), whatever the field says.
                announced: if request == Request::Head || matches!(status, 204 | 304) {
                    Some(0)
                } else {
                    announced
                },
            }),
        };
    }
    let [method, scheme, authority, path, protocol] =
        [":method", ":scheme", ":authority", ":path", ":protocol"].map(|name| find(pseudo, name));
    let host = find(fields, "host");
    let method = method?;
    if let (Some(authority), Some(host)) = (&authority, &host)
        && authority != host
    {
        return None;
    }
    if protocol.is_some() && (!extended || method != "CONNECT") {
        return None;
    }
    if method == "CONNECT" && protocol.is_none() {
        if scheme.is_some() || path.is_some() || authority.is_none() {
            return None;
        }
    } else {
        let (scheme, path) = (scheme?, path?);
        if path.is_empty() && (scheme == "https" || method == "OPTIONS")
            || scheme == "https" && authority.is_none() && host.is_none()
        {
            return None;
        }
    }
    Some(Head {
        informational: false,
        tunnel: method == "CONNECT",
        announced: announced.filter(|_| method != "CONNECT"),
    })
}

impl Stream {
    pub fn new(role: Role, request: Request, script: VecDeque<u8>) -> Self {
        Self {
            role,
            request,
            items: Vec::new(),
            midway: false,
            unknown: false,
            script,
            heads: 0,
            next: 0,
            position: 0,
            skipped: false,
            abandoned: false,
            lost: false,
            outcome: None,
        }
    }

    /// Whether a part of the head of a frame is what came last.
    pub fn inside_a_head(&self) -> bool {
        matches!(
            self.items.last(),
            Some(
                Item::Headers { head: false, .. }
                    | Item::Data { head: false, .. }
                    | Item::Unknown { head: false, .. }
            )
        )
    }

    /// Reads what the peer sent, by the rules.
    pub fn read(&self, inserts: u64, extended: bool) -> Reading {
        #[derive(PartialEq)]
        enum Stage {
            Head,
            Content,
            Trailers,
        }
        const UNEXPECTED: Outcome = Outcome::Breach(ErrorCode::H3_FRAME_UNEXPECTED);
        const TRUNCATED: Outcome = Outcome::Breach(ErrorCode::H3_FRAME_ERROR);
        let mut reading = Reading::default();
        let mut stage = Stage::Head;
        let mut tunnel = false;
        let mut forbid_trailers = false;
        let mut announced = None;
        let mut received = 0;
        // The stream ends, or is reset, in the frame.
        let mut cut = false;
        // Whether the first frame was found.
        let mut started = self.role == Role::Client;
        for item in &self.items {
            let outcome = match item {
                Item::End if cut => Some(TRUNCATED),
                Item::End | Item::Reset if !started => Some(Outcome::NoRequest),
                Item::Reset => Some(Outcome::Reset),
                Item::End if stage == Stage::Head => Some(Outcome::Incomplete),
                Item::End if announced.is_some_and(|announced| announced != received) => {
                    Some(Outcome::Malformed)
                }
                Item::End => Some(Outcome::Ended),
                Item::Reserved { whole } | Item::Unknown { whole, .. } => {
                    cut = !whole;
                    None
                }
                // Only DATA in a tunnel (RFC 9114 §4.4); elsewhere no push is
                // allowed (§4.6).
                Item::Unexpected { frame_type: 5 } if self.role == Role::Client && !tunnel => {
                    Some(Outcome::Breach(ErrorCode::H3_ID_ERROR))
                }
                Item::Unexpected { .. } => Some(UNEXPECTED),
                Item::Headers { head: false, .. } | Item::Data { head: false, .. } => {
                    cut = true;
                    None
                }
                Item::Data { length, whole, .. } => {
                    received += length;
                    if stage != Stage::Content {
                        Some(UNEXPECTED)
                    } else if announced.is_some_and(|announced| received > announced) {
                        Some(Outcome::Malformed)
                    } else {
                        reading.frames.push((received - length, *length));
                        cut = !whole;
                        None
                    }
                }
                Item::Headers { .. } | Item::TooLong
                    if stage == Stage::Trailers || stage == Stage::Content && tunnel =>
                {
                    Some(UNEXPECTED)
                }
                Item::Headers { .. } | Item::TooLong
                    if stage == Stage::Content
                        && (forbid_trailers
                            || announced.is_some_and(|announced| announced != received)) =>
                {
                    Some(Outcome::Malformed)
                }
                Item::TooLong => Some(Outcome::Malformed),
                // A reset ends the wait for the table.
                Item::Headers { required, .. } if *required > inserts => {
                    if matches!(self.items.last(), Some(Item::Reset)) {
                        reading.outcome = Some(Outcome::Reset);
                    } else {
                        reading.blocked = true;
                    }
                    return reading;
                }
                Item::Headers { whole: false, .. } => {
                    started = true;
                    cut = true;
                    None
                }
                Item::Headers { lines, .. } if stage == Stage::Head => {
                    started = true;
                    match read_head(lines, self.role, self.request, extended) {
                        None => Some(Outcome::Malformed),
                        Some(head) => {
                            reading.heads += 1;
                            if !head.informational {
                                stage = Stage::Content;
                                reading.until_content = reading.heads;
                                tunnel = head.tunnel;
                                forbid_trailers = self.role == Role::Client
                                    && !tunnel
                                    && lines.iter().any(|(name, value)| {
                                        *name == ":status"
                                            && matches!(value.as_str(), "204" | "304")
                                    });
                                announced = head.announced;
                            }
                            None
                        }
                    }
                }
                Item::Headers { lines, .. } => {
                    stage = Stage::Trailers;
                    if lines
                        .iter()
                        .any(|line| malformed_line(line, false) || line.0.starts_with(':'))
                    {
                        Some(Outcome::Malformed)
                    } else {
                        reading.heads += 1;
                        None
                    }
                }
            };
            if outcome.is_some() {
                reading.outcome = outcome;
                return reading;
            }
        }
        reading
    }

    /// The application was given a DATA frame of `length` octets.
    pub fn given(&mut self, length: u64, reading: &Reading, streamed: bool) {
        if self.unknown {
            return;
        }
        // The data stream may have read through frames without content.
        while let Some(&(_, 0)) = reading.frames.get(self.next)
            && length != 0
            && streamed
        {
            self.next += 1;
        }
        let (start, expected) = reading.frames[self.next];
        assert_eq!(length, expected, "another DATA frame than the next");
        self.position = start;
        self.skipped = false;
        self.next += 1;
    }

    /// The application is past all of the content that came.
    pub fn passed(&mut self, reading: &Reading) {
        if let Some((start, length)) = reading.frames.last() {
            self.position = start + length;
        }
        self.skipped = false;
        self.next = reading.frames.len();
    }

    /// The application was given trailers.
    pub fn given_trailers(&mut self, reading: &Reading, streamed: bool) {
        if self.unknown {
            return;
        }
        let left = &reading.frames[self.next..];
        assert!(
            left.iter().all(|(_, length)| streamed && *length == 0),
            "DATA frames before it were not given"
        );
        self.passed(reading);
    }

    /// The application read `octets` of the content.
    pub fn took(&mut self, octets: &[u8], reading: &Reading) {
        if self.unknown {
            return;
        }
        let end = reading
            .frames
            .last()
            .map_or(0, |(start, length)| start + length);
        while self.skipped && octets.first() != Some(&content(self.position)) {
            self.position += 1;
            assert!(self.position < end, "octets that were not sent");
        }
        self.skipped = false;
        for octet in octets {
            assert_eq!(*octet, content(self.position), "at {}", self.position);
            self.position += 1;
        }
        while let Some((start, _)) = reading.frames.get(self.next)
            && *start < self.position
        {
            self.next += 1;
        }
    }
}

/// The octet of the content at `position`.
pub fn content(position: u64) -> u8 {
    (position % 251) as u8
}
