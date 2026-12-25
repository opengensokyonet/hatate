//! What a protocol part is told of the request streams of the application,
//! and why a part stops one of them.

use super::{RequestAbortHandle, StreamSide};
use crate::{
    ConnectionComposition, ConnectionDriver, Http, quic::StreamId, request_record::ContentField,
    shared::Operate as _, wakes::Wakes,
};
use iku_semantics::{protocol::Protocol, status::StatusCode};
use nitori_driver::nitori_hetero::list::{FullList, for_list_shapes};

/// What the head of a request says that a protocol part decides on: a server
/// decoded the head, or a client encoded it.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub enum SettledRequestHead<'a> {
    /// A request with any method but CONNECT.
    Ordinary,
    /// CONNECT without the `:protocol` pseudo-header field.
    Connect,
    /// CONNECT with the `:protocol` pseudo-header field, extended CONNECT.
    ExtendedConnect {
        /// The value of `:protocol`.
        protocol: &'a Protocol,
        /// Whether `:scheme` is `https`.
        https: bool,
        /// Whether the head has an `:authority`.
        authority: bool,
        /// The content field of the head, if it has one.
        content_field: Option<ContentField>,
    },
}

/// Why an extension stopped a request stream.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestAbort {
    /// A datagram arrived for a request without datagram semantics.
    DatagramWithoutSemantics,
    /// The peer did not keep to the flow control of a WebTransport session.
    WtFlowControl,
}

impl RequestAbort {
    pub(crate) const fn code(self) -> hatate_wire::error_code::ErrorCode {
        match self {
            Self::DatagramWithoutSemantics => hatate_wire_datagram::H3_DATAGRAM_ERROR,
            Self::WtFlowControl => hatate_wire_web_transport::WT_FLOW_CONTROL_ERROR,
        }
    }
}

/// What a protocol part is told of the request streams of the application:
/// for a part that keeps something of each stream, such as the HTTP
/// datagrams that come for it. Every part implements it; a part that keeps
/// nothing implements it empty, which is the default of every method. The
/// list of the parts of a composition tells each part in turn. Not stable.
///
/// The connection tells the parts from its handles and from the readers
/// and writers of the streams, while they borrow it
/// ([`SharedConnection::with`](crate::SharedConnection::with)): a method
/// reaches what its part keeps through
/// [`ConnectionDriver::lend`](crate::ConnectionDriver::lend), and does not
/// borrow the shared connection again.
#[doc(hidden)]
pub trait TrackRequestStreams<T: ConnectionComposition> {
    /// Whether the part tracks requests, including any rights it shares.
    /// When no part tracks requests, the connection skips notifications
    /// and exclusivity queries without borrowing the driver.
    const TRACKS: bool = false;

    /// What the part leaves to do when nothing borrows the connection,
    /// besides wakers: dropping it does that. Such as resetting a stream, for
    /// the QUIC layer may wake the tasks that wait on the stream there and
    /// then.
    type Later: Default = ();

    /// Whether this part leaves the complete end of `stream` as the only
    /// holder of the right to operate `side`. A part that can give out
    /// independent handles sets [`TRACKS`](Self::TRACKS) and accounts for
    /// them here, including after connection end. This query must not
    /// acquire a handle or change the request's state.
    fn is_exclusive(
        _driver: &mut ConnectionDriver<T>,
        _stream: StreamId,
        _side: StreamSide,
    ) -> bool {
        true
    }

    /// Whether a request for `protocol`, extended CONNECT with this value of
    /// `:protocol`, has datagram semantics that this part knows of
    /// ([RFC 9297 §2]). It is asked about the protocol alone, whether or not
    /// the part serves the request.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    fn uses_datagrams(_protocol: &Protocol) -> bool {
        false
    }

    /// The application took over the request stream `stream`: a server
    /// accepted it, or a client opened it. A part that may stop the request
    /// later keeps `abort`, with which it leaves the reason for the reader and
    /// the writer of this request.
    ///
    /// The connection keeps its share of the ends only after this returned:
    /// [`ConnectionDriver::abort_request_end`] finds nothing to abort here. A
    /// part that stops the request at once leaves the reason with `abort` here,
    /// asks for [`collect_later`](Self::collect_later), which comes as the same
    /// operation ends, and aborts the ends there.
    fn delivered(_driver: &mut ConnectionDriver<T>, _stream: StreamId, _abort: RequestAbortHandle) {
    }

    /// The head of the request on `stream` is known: a server decoded it, or
    /// a client encoded it for writing. The reader and the writer know the
    /// method by then. A client may write another head after one of which
    /// nothing was written, so this can come more than once for a stream: the
    /// last one counts, unless [`request_head_given_up`] comes after it.
    ///
    /// [`request_head_given_up`]: Self::request_head_given_up
    fn request_head_settled(
        _driver: &mut ConnectionDriver<T>,
        _stream: StreamId,
        _head: SettledRequestHead<'_>,
    ) {
    }

    /// The application took the raw stream `stream` before the head of the
    /// request was read, or before any of it was written: the connection does
    /// not learn what the request is. It comes also after
    /// [`request_head_settled`](Self::request_head_settled), when a client
    /// dropped the write of that head before the stream took an octet: what was
    /// told then does not count.
    fn request_head_given_up(_driver: &mut ConnectionDriver<T>, _stream: StreamId) {}

    /// The reader now lends DATA segments and can no longer issue new
    /// handles for an extension. Previously issued handles remain valid.
    /// The HTTP receiving direction may still be open.
    fn reader_converted(_driver: &mut ConnectionDriver<T>, _stream: StreamId) {}

    /// The `side` of the request stream `stream` closed, as far as the
    /// application is concerned: its reader read it to its end, stopped it,
    /// gave it up or was dropped, or the peer reset it; its writer finished
    /// it, reset it, gave it up or was dropped.
    fn side_closed(_driver: &mut ConnectionDriver<T>, _stream: StreamId, _side: StreamSide) {}

    /// The application no longer holds the reader or the writer of the
    /// request stream `stream`, as `side` names it: it was dropped, or a
    /// method that consumes it is done with it, whatever the method did to
    /// the stream. Told after the side closed
    /// ([`side_closed`](Self::side_closed)); a side may close well before,
    /// while the application still holds its reader or writer.
    fn released(_driver: &mut ConnectionDriver<T>, _stream: StreamId, _side: StreamSide) {}

    /// The final response of the request on `stream` is known, with the
    /// status code `status` and the content field `content_field` if it has
    /// one: a client decoded it (`side` is the receiving one), or a server
    /// took it for encoding (the sending one). A server whose head was not
    /// written may take another one, so this can come more than once for a
    /// stream: the last one counts.
    ///
    /// A part that stops the request here leaves the reason for each side
    /// with the handle it was [given](Self::delivered)
    /// ([`RequestAbortHandle::abort`]). The operation that handles the
    /// response then fails with the one for `side`.
    fn final_response(
        _driver: &mut ConnectionDriver<T>,
        _stream: StreamId,
        _side: StreamSide,
        _status: StatusCode,
        _content_field: Option<ContentField>,
    ) {
    }

    /// The connection ended: the tasks of the application that wait on the
    /// part are woken to find it.
    fn connection_ended(_driver: &mut ConnectionDriver<T>) {}

    /// The operation that borrowed the connection is over: the part moves the
    /// wakers it is done with into `wakes`, to be woken and dropped when
    /// nothing borrows the connection. A part never does either itself, as
    /// both may run code of the application that borrows the connection. It
    /// keeps them until then in the
    /// [`Wakes`](crate::driver_declarations::Wakes) that
    /// [`ConnectionStart::wakes`](crate::driver_declarations::ConnectionStart::wakes)
    /// gives. Called only when [`TRACKS`](Self::TRACKS) is set.
    fn collect_wakes(_driver: &mut ConnectionDriver<T>, _wakes: &mut Wakes) {}

    /// The same for what the part left for [`Later`](Self::Later), which it
    /// told with
    /// [`Wakes::note_later`](crate::driver_declarations::Wakes::note_later).
    /// `later` may already have some of an earlier operation.
    fn collect_later(_driver: &mut ConnectionDriver<T>, _later: &mut Self::Later) {}
}

/// HTTP/3 itself keeps nothing of the request streams beyond the core.
impl<T: ConnectionComposition> TrackRequestStreams<T> for Http {}

// HTTP/3 checked the original QUIC ends before taking them over. Only
// the parts can share additional rights while the application holds a
// complete end.
pub(crate) fn request_end_is_exclusive<S: crate::SharedConnection>(
    shared: &S,
    stream: StreamId,
    side: StreamSide,
) -> bool {
    !ConnectionDriver::<S::Composition>::TRACKS
        || shared.operate(|driver| {
            <S::Composition as ConnectionComposition>::Protocol::is_exclusive(driver, stream, side)
        })
}

macro_rules! track_request_streams {
    (empty $empty:path) => {
        impl<T: ConnectionComposition> TrackRequestStreams<T> for $empty {}
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<
            T: ConnectionComposition,
            $head: TrackRequestStreams<T>,
            $($ty: TrackRequestStreams<T>,)*
            $r: FullList + TrackRequestStreams<T>,
        > TrackRequestStreams<T> for $krate::list::$shape<$head, $($ty,)* $r>
        {
            const TRACKS: bool = $head::TRACKS $(|| $ty::TRACKS)* || $r::TRACKS;
            type Later = ($head::Later, $($ty::Later,)* $r::Later);
            fn is_exclusive(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) -> bool {
                $head::is_exclusive(driver, stream, side)
                    $(&& $ty::is_exclusive(driver, stream, side))*
                    && $r::is_exclusive(driver, stream, side)
            }
            fn uses_datagrams(protocol: &Protocol) -> bool {
                $head::uses_datagrams(protocol)
                    $(|| $ty::uses_datagrams(protocol))*
                    || $r::uses_datagrams(protocol)
            }
            fn delivered(driver: &mut ConnectionDriver<T>, stream: StreamId, abort: RequestAbortHandle) {
                $head::delivered(driver, stream, abort.clone());
                $($ty::delivered(driver, stream, abort.clone());)*
                $r::delivered(driver, stream, abort);
            }
            fn request_head_settled(
                driver: &mut ConnectionDriver<T>,
                stream: StreamId,
                head: SettledRequestHead<'_>,
            ) {
                $head::request_head_settled(driver, stream, head);
                $($ty::request_head_settled(driver, stream, head);)*
                $r::request_head_settled(driver, stream, head);
            }
            fn request_head_given_up(driver: &mut ConnectionDriver<T>, stream: StreamId) {
                $head::request_head_given_up(driver, stream);
                $($ty::request_head_given_up(driver, stream);)*
                $r::request_head_given_up(driver, stream);
            }
            fn reader_converted(driver: &mut ConnectionDriver<T>, stream: StreamId) {
                $head::reader_converted(driver, stream);
                $($ty::reader_converted(driver, stream);)*
                $r::reader_converted(driver, stream);
            }
            fn side_closed(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
                $head::side_closed(driver, stream, side);
                $($ty::side_closed(driver, stream, side);)*
                $r::side_closed(driver, stream, side);
            }
            fn released(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
                $head::released(driver, stream, side);
                $($ty::released(driver, stream, side);)*
                $r::released(driver, stream, side);
            }
            fn final_response(
                driver: &mut ConnectionDriver<T>,
                stream: StreamId,
                side: StreamSide,
                status: StatusCode,
                content_field: Option<ContentField>,
            ) {
                $head::final_response(driver, stream, side, status, content_field);
                $($ty::final_response(driver, stream, side, status, content_field);)*
                $r::final_response(driver, stream, side, status, content_field);
            }
            fn connection_ended(driver: &mut ConnectionDriver<T>) {
                $head::connection_ended(driver);
                $($ty::connection_ended(driver);)*
                $r::connection_ended(driver);
            }
            fn collect_wakes(driver: &mut ConnectionDriver<T>, wakes: &mut Wakes) {
                $head::collect_wakes(driver, wakes);
                $($ty::collect_wakes(driver, wakes);)*
                $r::collect_wakes(driver, wakes);
            }
            fn collect_later(driver: &mut ConnectionDriver<T>, later: &mut Self::Later) {
                let ($first, $($value,)* rest) = later;
                $head::collect_later(driver, $first);
                $($ty::collect_later(driver, $value);)*
                $r::collect_later(driver, rest);
            }
        }
    };
}
for_list_shapes!(track_request_streams);
