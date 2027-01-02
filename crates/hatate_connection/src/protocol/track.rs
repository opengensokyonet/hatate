//! What a protocol part is told of the request streams of the application,
//! and why a part stops one of them.

use super::{RequestAbortHandle, StreamSide};
use crate::{
    ConnectionComposition, Http, quic::StreamId, request_record::ContentField, wakes::Wakes,
};
use iku_semantics::{status::StatusCode, token::Token};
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
        protocol: &'a Token,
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
/// The connection tells the parts from its handles and from the ends of the
/// streams, while they borrow it
/// ([`SharedConnection::with_connection`](crate::SharedConnection::with_connection)): a method
/// reaches what its part keeps through
/// [`ConnectionOp::lend`](crate::ConnectionOp::lend), and does not
/// borrow the shared connection again.
#[doc(hidden)]
pub trait TrackRequestStreams<T: ConnectionComposition> {
    /// Whether the part is told of the request streams. If no part is, the
    /// connection does not borrow the driver to tell it.
    const TRACKS: bool = false;

    /// What the part leaves to do when nothing borrows the connection,
    /// besides wakers: dropping it does that. Such as resetting a stream, for
    /// the QUIC layer may wake the tasks that wait on the stream there and
    /// then.
    type Later: Default = ();

    /// The application took over the request stream `stream`: a server
    /// accepted it, or a client opened it. A part that may stop the request
    /// later keeps `abort`, with which it leaves the reason for the two ends of
    /// this request.
    ///
    /// The connection keeps its share of the ends only after this returned:
    /// [`crate::ConnectionOp::abort_request_end`] finds nothing to abort here. A
    /// part that stops the request at once leaves the reason with `abort` here,
    /// asks for [`collect_later`](Self::collect_later), which comes as the same
    /// operation ends, and aborts the ends there.
    fn delivered(
        _driver: &mut crate::ConnectionOp<'_, T>,
        _stream: StreamId,
        _abort: RequestAbortHandle,
    ) {
    }

    /// The head of the request on `stream` is known: a server decoded it, or
    /// a client encoded it for writing. The two ends know the method by
    /// then. A client may write another head after one of which
    /// nothing was written, so this can come more than once for a stream: the
    /// last one counts, unless [`request_head_given_up`] comes after it.
    ///
    /// [`request_head_given_up`]: Self::request_head_given_up
    fn request_head_settled(
        _driver: &mut crate::ConnectionOp<'_, T>,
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
    fn request_head_given_up(_driver: &mut crate::ConnectionOp<'_, T>, _stream: StreamId) {}

    /// The `side` of the request stream `stream` closed, as far as the
    /// application is concerned: the receiving end was read to the end of the
    /// stream, stopped or dropped, or the peer reset it; the sending end was
    /// finished, reset or dropped. A side whose stream was handed out closes
    /// when that stream is done with.
    fn side_closed(_driver: &mut crate::ConnectionOp<'_, T>, _stream: StreamId, _side: StreamSide) {
    }

    /// The application no longer holds the end of the request stream `stream`
    /// that `side` names: it was dropped, or the stream that it handed out was.
    /// Told after the side closed ([`side_closed`](Self::side_closed)); a side
    /// may close well before, while the application still holds its end.
    fn released(_driver: &mut crate::ConnectionOp<'_, T>, _stream: StreamId, _side: StreamSide) {}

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
        _driver: &mut crate::ConnectionOp<'_, T>,
        _stream: StreamId,
        _side: StreamSide,
        _status: StatusCode,
        _content_field: Option<ContentField>,
    ) {
    }

    /// A server committed a GOAWAY boundary. No request on or above
    /// `first` can be handed to the application. Release any early input
    /// for that range, including streams that have not arrived yet.
    fn refused_from(_driver: &mut crate::ConnectionOp<'_, T>, _first: StreamId) {}

    /// The connection ended: the tasks of the application that wait on the
    /// part are woken to find it.
    fn connection_ended(_driver: &mut crate::ConnectionOp<'_, T>) {}

    /// The operation that borrowed the connection is over: the part moves the
    /// wakers it is done with into `wakes`, to be woken and dropped when
    /// nothing borrows the connection. A part never does either itself, as
    /// both may run code of the application that borrows the connection. It
    /// keeps them until then in the
    /// [`Wakes`](crate::driver_declarations::Wakes) that
    /// [`ConnectionStart::wakes`](crate::driver_declarations::ConnectionStart::wakes)
    /// gives. Called only when [`TRACKS`](Self::TRACKS) is set.
    fn collect_wakes(_driver: &mut crate::ConnectionOp<'_, T>, _wakes: &mut Wakes) {}

    /// The same for what the part left for [`Later`](Self::Later), which it
    /// told with
    /// [`Wakes::note_later`](crate::driver_declarations::Wakes::note_later).
    /// `later` may already have some of an earlier operation.
    fn collect_later(_driver: &mut crate::ConnectionOp<'_, T>, _later: &mut Self::Later) {}
}

/// HTTP/3 itself keeps nothing of the request streams beyond the core.
impl<T: ConnectionComposition> TrackRequestStreams<T> for Http {}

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
            fn delivered(driver: &mut crate::ConnectionOp<'_,T>, stream: StreamId, abort: RequestAbortHandle) {
                $head::delivered(driver, stream, abort.clone());
                $($ty::delivered(driver, stream, abort.clone());)*
                $r::delivered(driver, stream, abort);
            }
            fn request_head_settled(
                driver: &mut crate::ConnectionOp<'_,T>,
                stream: StreamId,
                head: SettledRequestHead<'_>,
            ) {
                $head::request_head_settled(driver, stream, head);
                $($ty::request_head_settled(driver, stream, head);)*
                $r::request_head_settled(driver, stream, head);
            }
            fn request_head_given_up(driver: &mut crate::ConnectionOp<'_,T>, stream: StreamId) {
                $head::request_head_given_up(driver, stream);
                $($ty::request_head_given_up(driver, stream);)*
                $r::request_head_given_up(driver, stream);
            }
            fn side_closed(driver: &mut crate::ConnectionOp<'_,T>, stream: StreamId, side: StreamSide) {
                $head::side_closed(driver, stream, side);
                $($ty::side_closed(driver, stream, side);)*
                $r::side_closed(driver, stream, side);
            }
            fn released(driver: &mut crate::ConnectionOp<'_,T>, stream: StreamId, side: StreamSide) {
                $head::released(driver, stream, side);
                $($ty::released(driver, stream, side);)*
                $r::released(driver, stream, side);
            }
            fn final_response(
                driver: &mut crate::ConnectionOp<'_,T>,
                stream: StreamId,
                side: StreamSide,
                status: StatusCode,
                content_field: Option<ContentField>,
            ) {
                $head::final_response(driver, stream, side, status, content_field);
                $($ty::final_response(driver, stream, side, status, content_field);)*
                $r::final_response(driver, stream, side, status, content_field);
            }
            fn refused_from(driver: &mut crate::ConnectionOp<'_,T>, first: StreamId) {
                $head::refused_from(driver, first);
                $($ty::refused_from(driver, first);)*
                $r::refused_from(driver, first);
            }
            fn connection_ended(driver: &mut crate::ConnectionOp<'_,T>) {
                $head::connection_ended(driver);
                $($ty::connection_ended(driver);)*
                $r::connection_ended(driver);
            }
            fn collect_wakes(driver: &mut crate::ConnectionOp<'_,T>, wakes: &mut Wakes) {
                $head::collect_wakes(driver, wakes);
                $($ty::collect_wakes(driver, wakes);)*
                $r::collect_wakes(driver, wakes);
            }
            fn collect_later(driver: &mut crate::ConnectionOp<'_,T>, later: &mut Self::Later) {
                let ($first, $($value,)* rest) = later;
                $head::collect_later(driver, $first);
                $($ty::collect_later(driver, $value);)*
                $r::collect_later(driver, rest);
            }
        }
    };
}
for_list_shapes!(track_request_streams);
