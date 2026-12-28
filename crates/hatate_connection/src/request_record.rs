//! The two ends of one request share their identity, the method class
//! needed by a response and the indications to stop either direction.
//! The [`HttpSend`] of a client or [`HttpReceive`] of a
//! server supplies the method. A response to HEAD has no content. A
//! successful response to CONNECT starts a tunnel ([RFC 9114 §4.1.2],
//! [RFC 9114 §4.4]).
//!
//! [`HttpReceive`]: crate::HttpReceive
//! [`HttpSend`]: crate::HttpSend
//! [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
//! [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
use crate::{
    ConnectionDriver, SharedConnection,
    protocol::{RequestAbort, SettledRequestHead, StreamSide},
    shared::Operate as _,
};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use iku_semantics::{
    field::{Field, FieldName, FieldSection},
    method::Method,
    protocol::Protocol,
};

/// A content field an extension can exclude from a CONNECT message.
/// HTTP/3 already excludes Transfer-Encoding. Content-Length takes
/// precedence over Content-Type when a head contains both (RFC 9297 §3.2).
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentField {
    /// A Content-Length field, including an explicit zero.
    Length,
    /// A Content-Type field.
    Type,
}

impl ContentField {
    pub(crate) fn in_section<L: Field>(fields: &FieldSection<L>) -> Option<Self> {
        if fields.contains(&FieldName::CONTENT_LENGTH) {
            return Some(Self::Length);
        }
        // A lowercase constant HTTP token.
        let name = FieldName::from_static("content-type").expect("valid field name");
        fields.contains(&name).then_some(Self::Type)
    }
}

/// What a response depends on of the method of its request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MethodClass {
    /// CONNECT, extended CONNECT included: a successful response starts a
    /// tunnel.
    Connect,
    /// HEAD: the response has no content.
    Head,
    /// Any other method.
    Other,
}

impl MethodClass {
    /// The class of `method`.
    pub(crate) fn of<D: nitori_bytes::AsBuf>(method: &Method<D>) -> Self {
        if method == &Method::CONNECT {
            Self::Connect
        } else if method == &Method::HEAD {
            Self::Head
        } else {
            Self::Other
        }
    }

    /// Whether a successful response to the request starts a tunnel: the
    /// request is CONNECT or extended CONNECT ([RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    pub(crate) const fn starts_tunnel(self) -> bool {
        matches!(self, Self::Connect)
    }

    /// The value of the method bits of a record, which are 0 while the
    /// request head has not been seen.
    const fn code(self) -> u8 {
        match self {
            Self::Other => 1,
            Self::Head => 2,
            Self::Connect => 3,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Other),
            2 => Some(Self::Head),
            3 => Some(Self::Connect),
            _ => None,
        }
    }
}

/// What a request head says that the rest of the request depends on.
pub(crate) enum RequestFacts {
    /// Any request but extended CONNECT.
    Plain(MethodClass),
    /// CONNECT with the `:protocol` pseudo-header field, extended CONNECT
    /// ([RFC 9220 §3]).
    ///
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    ExtendedConnect(ExtendedConnectFacts),
}

impl RequestFacts {
    /// The class of the method of the request.
    pub(crate) const fn method(&self) -> MethodClass {
        match self {
            Self::Plain(method) => *method,
            Self::ExtendedConnect(_) => MethodClass::Connect,
        }
    }

    /// What the protocol parts are told of the request.
    pub(crate) const fn settled(&self) -> SettledRequestHead<'_> {
        match self {
            Self::Plain(MethodClass::Connect) => SettledRequestHead::Connect,
            Self::Plain(MethodClass::Head | MethodClass::Other) => SettledRequestHead::Ordinary,
            Self::ExtendedConnect(ExtendedConnectFacts { protocol, marks }) => {
                SettledRequestHead::ExtendedConnect {
                    protocol,
                    https: marks.https,
                    authority: marks.authority,
                    content_field: marks.content,
                }
            }
        }
    }
}

/// What the head of an extended CONNECT request says.
pub(crate) struct ExtendedConnectFacts {
    /// The value of `:protocol`.
    pub(crate) protocol: Protocol,
    /// The rest, which the record of the request keeps.
    pub(crate) marks: ExtendedConnectMarks,
}

/// What the record of a request keeps of an extended CONNECT request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExtendedConnectMarks {
    /// Whether `:scheme` is `https`, for an extension that takes no other.
    pub(crate) https: bool,
    /// Whether the request has an `:authority`, for an extension that takes
    /// no Host field instead of it.
    pub(crate) authority: bool,
    /// The content field of the request, if any.
    pub(crate) content: Option<ContentField>,
}

impl ExtendedConnectMarks {
    /// Never 0, which stands for a request that is not extended CONNECT.
    const fn code(self) -> u8 {
        let content = match self.content {
            None => 1,
            Some(ContentField::Length) => 2,
            Some(ContentField::Type) => 3,
        };
        content << 4 | (self.authority as u8) << 1 | self.https as u8
    }

    const fn from_code(code: u8) -> Option<Self> {
        let content = match code >> 4 {
            1 => None,
            2 => Some(ContentField::Length),
            3 => Some(ContentField::Type),
            _ => return None,
        };
        Some(Self {
            https: code & 1 != 0,
            authority: code & 2 != 0,
            content,
        })
    }
}

/// Bits 0 and 1 of [`Shared::state`]: the class of the method of the request
/// ([`MethodClass::code`]).
const METHOD: u8 = 0b11;
/// The final response was decoded, or taken for encoding.
const FINAL_RESPONSE: u8 = 1 << 2;
/// The head of the request was written to its last octet.
const HEAD_WRITTEN: u8 = 1 << 3;

/// Where the reason to abort `side` is in [`Shared::state`]: two bits, 0
/// while there is none ([`abort_code`]). Bits 4 and 5 for receiving, 6 and 7
/// for sending.
const fn abort_shift(side: StreamSide) -> u32 {
    match side {
        StreamSide::Receive => 4,
        StreamSide::Send => 6,
    }
}

const fn abort_mask(side: StreamSide) -> u8 {
    0b11 << abort_shift(side)
}

const fn abort_code(reason: RequestAbort) -> u8 {
    match reason {
        RequestAbort::DatagramWithoutSemantics => 1,
        RequestAbort::WtFlowControl => 2,
    }
}

const fn abort_reason(code: u8) -> Option<RequestAbort> {
    match code {
        1 => Some(RequestAbort::DatagramWithoutSemantics),
        2 => Some(RequestAbort::WtFlowControl),
        _ => None,
    }
}

#[derive(Default, Debug)]
struct Shared {
    writing: AtomicBool,
    /// The method class, how far the request got, and the reasons to abort
    /// either direction, each in bits of its own.
    state: AtomicU8,
    /// The marks of an extended CONNECT request
    /// ([`ExtendedConnectMarks::code`]), or 0.
    extended: AtomicU8,
}

/// Identity and state shared only within this request.
#[derive(Clone, Debug, Default)]
pub(crate) struct RequestRecord(Arc<Shared>);

/// A protocol part can notify either end of this request that it was
/// aborted, which the next operation of the reader or the writer reports. This
/// grants no access to the stream and wakes nothing: the part then has the
/// connection abort the stream ([`ConnectionDriver::abort_request_end`]),
/// which wakes an operation that waits.
/// Dropping a handle cannot withdraw an abort left through any of them.
#[derive(Clone, Debug)]
pub struct RequestAbortHandle(Arc<Shared>);

impl RequestAbortHandle {
    /// Leave a reason for the indicated end. The first reason left for a
    /// direction stays until the end of that direction acts on it: what is
    /// left for it before then has no effect.
    pub fn abort(&self, side: StreamSide, reason: RequestAbort) {
        let code = abort_code(reason) << abort_shift(side);
        // An error says an earlier reason is still there, which wins.
        _ = self
            .0
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state & abort_mask(side) == 0).then_some(state | code)
            });
    }

    /// The record that the reader and the writer of the request share.
    #[cfg(test)]
    pub(crate) fn record(&self) -> RequestRecord {
        RequestRecord(self.0.clone())
    }

    /// Independent request for a protocol component's tests.
    #[cfg(feature = "test-support")]
    pub fn for_test() -> Self {
        RequestRecord::new().abort_handle()
    }

    /// Simulate one operation of a live request end in component tests.
    #[cfg(feature = "test-support")]
    pub fn test_take(&self, side: StreamSide) -> Option<RequestAbort> {
        self.0.take(side)
    }
}

impl Shared {
    /// Takes the reason to abort `side` and clears its bits.
    fn take(&self, side: StreamSide) -> Option<RequestAbort> {
        let mask = abort_mask(side);
        let previous = self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state & mask != 0).then_some(state & !mask)
            })
            .ok()?;
        abort_reason((previous & mask) >> abort_shift(side))
    }
}

impl RequestRecord {
    pub(crate) fn abort_handle(&self) -> RequestAbortHandle {
        RequestAbortHandle(self.0.clone())
    }

    pub(crate) fn pending_abort<S: SharedConnection>(
        &self,
        shared: &S,
        side: StreamSide,
    ) -> Option<RequestAbort> {
        if !ConnectionDriver::<S::Composition>::TRACKS {
            return None;
        }
        let reason = self.0.take(side)?;
        // Only a signalled end needs to consult the connection. Once it
        // has ended, late notifications lose to the connection outcome.
        shared.operate(|driver| driver.end_mut().is_none().then_some(reason))
    }

    /// Takes the reason to abort `side`, for an operation that borrows the
    /// connection. It does not look at whether the connection ended, which
    /// [`pending_abort`](Self::pending_abort) does.
    pub(crate) fn take_abort(&self, side: StreamSide) -> Option<RequestAbort> {
        self.0.take(side)
    }

    /// Whether an abort of `side` is left for its end to act on.
    #[cfg(test)]
    pub(crate) fn abort_is_due(&self, side: StreamSide) -> bool {
        self.0.state.load(Ordering::Acquire) & abort_mask(side) != 0
    }

    /// Claims exclusive use for encoding or writing a frame.
    pub(crate) fn claim_write(&self) -> bool {
        !self.0.writing.swap(true, Ordering::AcqRel)
    }
    pub(crate) fn writing(&self) -> bool {
        self.0.writing.load(Ordering::Acquire)
    }
    pub(crate) fn release_write(&self) {
        self.0.writing.store(false, Ordering::Release)
    }
    /// A new request.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The reader and writer must belong to the same open or accept.
    pub(crate) fn same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Notes the method of the request.
    #[cfg(test)]
    pub(crate) fn set(&self, method: &Method) {
        self.note_request(&RequestFacts::Plain(MethodClass::of(method)));
    }

    /// Notes what the head of the request says, in place of what an earlier
    /// head said: a client may write another head after one of which nothing
    /// was sent.
    pub(crate) fn note_request(&self, facts: &RequestFacts) {
        let marks = match facts {
            RequestFacts::Plain(_) => 0,
            RequestFacts::ExtendedConnect(extended) => extended.marks.code(),
        };
        // Before the method: who sees the method sees the marks of its head.
        self.0.extended.store(marks, Ordering::Release);
        let method = facts.method().code();
        self.0
            .state
            .update(Ordering::AcqRel, Ordering::Acquire, |state| {
                state & !METHOD | method
            });
    }

    /// Forgets what the head of the request says: a client gave up a head of
    /// which nothing was sent, and the connection does not learn what the
    /// request is.
    pub(crate) fn forget_request(&self) {
        // The method first: who sees the method sees the marks of its head.
        self.0.state.fetch_and(!METHOD, Ordering::AcqRel);
        self.0.extended.store(0, Ordering::Release);
    }

    /// The class of the method of the request, or `None` while the request
    /// head has not been seen.
    pub(crate) fn method(&self) -> Option<MethodClass> {
        MethodClass::from_code(self.0.state.load(Ordering::Acquire) & METHOD)
    }

    /// The marks of the request if its head, as far as it has been seen, is
    /// that of an extended CONNECT request.
    pub(crate) fn extended_connect(&self) -> Option<ExtendedConnectMarks> {
        ExtendedConnectMarks::from_code(self.0.extended.load(Ordering::Acquire))
    }

    /// Notes that the final response was decoded, or taken for encoding.
    pub(crate) fn note_final_response(&self) {
        self.0.state.fetch_or(FINAL_RESPONSE, Ordering::AcqRel);
    }

    /// Whether the final response was decoded, or taken for encoding.
    pub(crate) fn final_response_reached(&self) -> bool {
        self.0.state.load(Ordering::Acquire) & FINAL_RESPONSE != 0
    }

    /// Notes that the head of the request was written to its last octet.
    pub(crate) fn note_head_written(&self) {
        self.0.state.fetch_or(HEAD_WRITTEN, Ordering::AcqRel);
    }

    /// Whether the head of the request was written to its last octet.
    pub(crate) fn head_written(&self) -> bool {
        self.0.state.load(Ordering::Acquire) & HEAD_WRITTEN != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const METHODS: [MethodClass; 3] = [MethodClass::Connect, MethodClass::Head, MethodClass::Other];
    const SIDES: [StreamSide; 2] = [StreamSide::Receive, StreamSide::Send];

    fn every_marks() -> impl Iterator<Item = ExtendedConnectMarks> {
        [(true, true), (true, false), (false, true), (false, false)]
            .into_iter()
            .flat_map(|(https, authority)| {
                [None, Some(ContentField::Length), Some(ContentField::Type)].map(|content| {
                    ExtendedConnectMarks {
                        https,
                        authority,
                        content,
                    }
                })
            })
    }

    fn extended(marks: ExtendedConnectMarks) -> RequestFacts {
        RequestFacts::ExtendedConnect(ExtendedConnectFacts {
            protocol: Protocol::new(bytes::Bytes::from_static(b"websocket")).unwrap(),
            marks,
        })
    }

    #[test]
    fn every_method_and_every_marks_are_read_back() {
        let record = RequestRecord::new();
        assert_eq!(record.method(), None);
        assert_eq!(record.extended_connect(), None);
        for method in METHODS {
            record.note_request(&RequestFacts::Plain(method));
            assert_eq!(record.method(), Some(method));
            assert_eq!(record.extended_connect(), None);
        }
        for marks in every_marks() {
            record.note_request(&extended(marks));
            assert_eq!(record.method(), Some(MethodClass::Connect));
            assert_eq!(record.extended_connect(), Some(marks));
        }
        // A later head replaces an earlier one altogether.
        record.note_request(&RequestFacts::Plain(MethodClass::Head));
        assert_eq!(record.method(), Some(MethodClass::Head));
        assert_eq!(record.extended_connect(), None);
    }

    #[test]
    fn a_head_that_is_forgotten_leaves_the_rest_of_the_state() {
        let record = RequestRecord::new();
        let reason = RequestAbort::WtFlowControl;
        record.abort_handle().abort(StreamSide::Receive, reason);
        record.note_final_response();
        for marks in every_marks() {
            record.note_request(&extended(marks));
            record.forget_request();
            assert_eq!(record.method(), None);
            assert_eq!(record.extended_connect(), None);
        }
        assert!(record.final_response_reached());
        assert_eq!(record.0.take(StreamSide::Receive), Some(reason));
    }

    #[test]
    fn a_notification_belongs_to_its_request_and_direction() {
        let record = RequestRecord::new();
        let reader = record.clone();
        let writer = record.clone();
        let other = RequestRecord::new();
        let sender = record.abort_handle();
        let reason = RequestAbort::DatagramWithoutSemantics;
        let another = record.abort_handle();
        sender.abort(StreamSide::Send, reason);
        drop(another);
        assert_eq!(other.0.take(StreamSide::Send), None);
        assert_eq!(reader.0.take(StreamSide::Receive), None);
        assert_eq!(writer.0.take(StreamSide::Send), Some(reason));
        assert_eq!(writer.0.take(StreamSide::Send), None);

        sender.abort(StreamSide::Send, reason);
        sender.abort(StreamSide::Receive, reason);
        sender.abort(StreamSide::Receive, reason);
        drop(sender);
        assert_eq!(reader.0.take(StreamSide::Receive), Some(reason));
        assert_eq!(reader.0.take(StreamSide::Receive), None);
        assert_eq!(writer.0.take(StreamSide::Send), Some(reason));
    }

    #[test]
    fn the_first_reason_of_a_direction_wins_until_it_is_taken() {
        let datagram = RequestAbort::DatagramWithoutSemantics;
        let flow = RequestAbort::WtFlowControl;
        for side in SIDES {
            for (first, later) in [(datagram, flow), (flow, datagram)] {
                let record = RequestRecord::new();
                let handle = record.abort_handle();
                handle.abort(side, first);
                handle.abort(side, later);
                assert_eq!(record.0.take(side), Some(first));
                assert_eq!(record.0.take(side), None);
                handle.abort(side, later);
                assert_eq!(record.0.take(side), Some(later));
            }
        }
        // The two directions keep reasons of their own.
        let record = RequestRecord::new();
        let handle = record.abort_handle();
        handle.abort(StreamSide::Receive, flow);
        handle.abort(StreamSide::Send, datagram);
        assert_eq!(record.0.take(StreamSide::Receive), Some(flow));
        assert_eq!(record.0.take(StreamSide::Send), Some(datagram));
    }

    #[test]
    fn the_parts_of_the_state_leave_each_other_alone() {
        let record = RequestRecord::new();
        let handle = record.abort_handle();
        let reason = RequestAbort::WtFlowControl;
        for side in SIDES {
            handle.abort(side, reason);
        }
        assert!(!record.final_response_reached());
        assert!(!record.head_written());
        for method in METHODS {
            record.note_request(&RequestFacts::Plain(method));
            assert_eq!(record.method(), Some(method));
        }
        record.note_final_response();
        assert!(record.final_response_reached());
        assert!(!record.head_written());
        record.note_head_written();
        assert!(record.head_written());

        assert_eq!(record.0.take(StreamSide::Receive), Some(reason));
        assert!(!record.abort_is_due(StreamSide::Receive));
        assert!(record.abort_is_due(StreamSide::Send));
        assert_eq!(record.0.take(StreamSide::Send), Some(reason));
        assert_eq!(record.method(), Some(MethodClass::Other));
        assert!(record.final_response_reached());
        assert!(record.head_written());
    }
}
