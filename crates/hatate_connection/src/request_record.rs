//! The two ends of one request share their identity, the method class
//! needed by a response and the indications to stop either direction.
//! The [`RequestStreamWriter`] of a client or [`RequestStreamReader`] of a
//! server supplies the method. A response to HEAD has no content. A
//! successful response to CONNECT starts a tunnel ([RFC 9114 §4.1.2],
//! [RFC 9114 §4.4]).
//!
//! [`RequestStreamReader`]: crate::RequestStreamReader
//! [`RequestStreamWriter`]: crate::RequestStreamWriter
//! [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
//! [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
use crate::{
    ConnectionDriver, SharedConnection,
    protocol::{RequestAbort, StreamSide},
    shared::Operate as _,
};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU8, Ordering};

use iku_semantics::{
    field::{Field, FieldName, FieldSection},
    method::Method,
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
    /// CONNECT: a successful response starts a tunnel.
    Connect,
    /// CONNECT with the `:protocol` pseudo-header field, extended CONNECT
    /// ([RFC 9220 §3]): a successful response starts a tunnel, as for
    /// CONNECT.
    ///
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    ExtendedConnect {
        /// Whether `:scheme` is `https`, for an extension that takes no
        /// other.
        https: bool,
        /// Whether the request has an `:authority`, for an extension that
        /// takes no Host field instead of it.
        authority: bool,
        /// The content field of the request, if any.
        content: Option<ContentField>,
    },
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
        matches!(self, Self::Connect | Self::ExtendedConnect { .. })
    }

    const fn code(self) -> u8 {
        match self {
            Self::Connect => 1,
            Self::Head => 2,
            Self::Other => 3,
            Self::ExtendedConnect {
                https,
                authority,
                content,
            } => {
                let content = match content {
                    None => 1,
                    Some(ContentField::Length) => 2,
                    Some(ContentField::Type) => 3,
                };
                content << 4 | (authority as u8) << 1 | https as u8
            }
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        let content = match code >> 4 {
            0 => {
                return match code {
                    1 => Some(Self::Connect),
                    2 => Some(Self::Head),
                    3 => Some(Self::Other),
                    _ => None,
                };
            }
            1 => None,
            2 => Some(ContentField::Length),
            3 => Some(ContentField::Type),
            _ => return None,
        };
        Some(Self::ExtendedConnect {
            https: code & 1 != 0,
            authority: code & 2 != 0,
            content,
        })
    }
}

#[derive(Default, Debug)]
struct Shared {
    method: AtomicU8,
    pending: AtomicU8,
}

/// Identity and state shared only within this request.
#[derive(Clone, Debug, Default)]
pub(crate) struct RequestRecord(Arc<Shared>);

/// A protocol part can notify either end of this request that it was
/// aborted, which the next operation of the reader or the writer reports. This
/// grants no access to the stream: the part has the connection abort it
/// ([`ConnectionDriver::abort_request_end`]). Nor does it wake an operation
/// that waits: the part does, with the waker that
/// [`TrackRequestStreams::waits`](crate::protocol::TrackRequestStreams::waits)
/// gave it.
/// Dropping a handle cannot withdraw an abort left by another part.
#[derive(Debug)]
pub struct RequestAbortHandle(Arc<Shared>);

impl RequestAbortHandle {
    /// Leave a reason for the indicated end. Repeated notifications for
    /// that direction before the end acts on them have the same effect.
    pub fn abort(&self, side: StreamSide, reason: RequestAbort) {
        match reason {
            RequestAbort::DatagramWithoutSemantics => {
                self.0.pending.fetch_or(mask(side), Ordering::Release);
            }
        }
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

const fn mask(side: StreamSide) -> u8 {
    match side {
        StreamSide::Receive => 1,
        StreamSide::Send => 2,
    }
}

impl Shared {
    fn take(&self, side: StreamSide) -> Option<RequestAbort> {
        let bit = mask(side);
        if self.pending.load(Ordering::Acquire) & bit == 0 {
            return None;
        }
        (self.pending.fetch_and(!bit, Ordering::AcqRel) & bit != 0)
            .then_some(RequestAbort::DatagramWithoutSemantics)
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

    /// Whether an abort of `side` is left for its end to act on.
    pub(crate) fn abort_is_due(&self, side: StreamSide) -> bool {
        self.0.pending.load(Ordering::Acquire) & mask(side) != 0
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
        self.set_class(MethodClass::of(method));
    }

    /// Notes the class of the method of the request.
    pub(crate) fn set_class(&self, class: MethodClass) {
        self.0.method.store(class.code(), Ordering::Release);
    }

    /// The class of the method of the request, or `None` while the request
    /// head has not been seen.
    pub(crate) fn get(&self) -> Option<MethodClass> {
        MethodClass::from_code(self.0.method.load(Ordering::Acquire))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_is_read_back_from_its_code() {
        let extended = [(true, true), (true, false), (false, true), (false, false)]
            .into_iter()
            .flat_map(|(https, authority)| {
                [None, Some(ContentField::Length), Some(ContentField::Type)].map(|content| {
                    MethodClass::ExtendedConnect {
                        https,
                        authority,
                        content,
                    }
                })
            });
        let classes = [MethodClass::Connect, MethodClass::Head, MethodClass::Other]
            .into_iter()
            .chain(extended);
        for class in classes {
            assert_eq!(MethodClass::from_code(class.code()), Some(class));
        }
        assert_eq!(MethodClass::from_code(0), None);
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
}
