//! Reading a message through an end that lends its receiving component.
use core::{fmt, marker::PhantomData, pin::Pin};

use hatate_wire::error_code::ErrorCode;
use nitori_call::{
    AccessPlan, AtHand, Direct, DirectAccess, Lent, ProvideAccess, ViewLoan, ViewProjection,
    project_access,
};

use super::receive::{
    ConnectionOf, HttpReceiveEnd, HttpReceiveSource, HttpReceiveView, LendHttpReceive, RoleOf,
};
use crate::quic::{StreamId, StreamIdentity};

/// Reads the frames of the message that the peer sends on a request stream
/// through the end `E` ([RFC 9114 §4.1]).
///
/// It reads a server's request, or a client's response. A server reads the
/// head of the request, the DATA frames and the trailers. A client reads the
/// informational responses, the final response, the DATA frames and the
/// trailers. [`next_frame`](Self::next_frame) gives them one at a time, with
/// the head built by the builder that is chosen there.
///
/// `E` is any end that lends its HTTP component ([`HttpReceiveEnd`]): the
/// [`ReceiveEnd`](crate::ReceiveEnd) that the connection made, what is left of
/// it once other components were [taken out](crate::ReceiveEnd::take), an
/// [`HttpReceive`](crate::HttpReceive) on its own, or a borrow `&mut` of any
/// of them. The reader is an access to what the end lends
/// ([`ProvideAccess`]), so a frame is a value that is decoded from it with
/// `nitori_codec`, and a read of a frame may be written into another future.
///
/// # Checks
///
/// What the reader gives is a valid message ([RFC 9114 §4.1],
/// [RFC 9114 §4.1.2]), or it fails with an error that has told the peer:
///
/// - the frames of a type that no part of the connection has, and the
///   reserved ones, are skipped ([RFC 9114 §9]);
/// - the order of the frames: the head first, the DATA frames after it, the
///   trailers last; only DATA frames in the tunnel of a CONNECT request that
///   was accepted ([RFC 9114 §4.4]); a violation fails the connection with
///   H3_FRAME_UNEXPECTED. A PUSH_PROMISE frame fails it with
///   H3_FRAME_UNEXPECTED on a server, which receives none ([RFC 9114
///   §7.2.5]), and in such a tunnel, and elsewhere with H3_ID_ERROR on a
///   client, since this endpoint allows no push ([RFC 9114 §4.6]);
/// - a head or the trailers that break a rule of HTTP/3 ([RFC 9114 §4.2],
///   [RFC 9114 §4.3]), a `:protocol` that this endpoint did not enable
///   ([RFC 9220 §3]), a section over the size this endpoint takes
///   ([RFC 9114 §4.2.2]), and DATA frames whose lengths together are not the
///   Content-Length of the head ([RFC 9114 §4.1.2]; the frames count, and not
///   the bytes the application read) make the message malformed: the peer is
///   stopped with H3_MESSAGE_ERROR. A response to HEAD, and one with status 204
///   or 304, has no content, whatever its Content-Length says ([RFC 9110
///   §6.4.1]): any octet in DATA frames makes it malformed;
/// - a field section that QPACK cannot decompress, or that blocks more
///   streams than the peer's encoder may leave, fails the connection
///   ([RFC 9204 §2.2.3], [RFC 9204 §2.1.2]).
///
/// # Malformed messages
///
/// A malformed message stops the receiving end only: the reader reads no more,
/// and the sending end of the same stream is not touched. What the application
/// does after [`ReadRequestStreamError::Malformed`] is its own: a server may
/// still write an error response ([RFC 9114 §4.1.2]), or reset the stream.
///
/// # QPACK
///
/// A field section that refers to entries of the dynamic table that the
/// peer's encoder has not sent yet is read as far as its prefix, which says
/// what it needs, and then waits for the table in the read, with the rest of
/// its payload still in the stream ([RFC 9204 §2.2.1]). If the peer resets the
/// stream meanwhile, the read fails with it. The section is acknowledged to the
/// peer's encoder once it is read ([RFC 9204 §4.4.1]).
///
/// # Dropping
///
/// The end that is dropped before the stream ended stops the peer from sending
/// the rest, with H3_NO_ERROR for a server (the application has the request
/// it needs, or has answered it; [RFC 9114 §4.1]), or the reserved code that
/// [`ReservedValuePolicy::no_error_code`](crate::ReservedValuePolicy::no_error_code)
/// gives in its place, and with H3_REQUEST_CANCELLED for a client ([RFC 9114
/// §4.1.1]), and tells the peer's QPACK encoder that the stream is no longer
/// read ([RFC 9204 §4.4.2]). [`stop_sending`](Self::stop_sending) does it with
/// the code the application chooses. A stream that a protocol part aborted was
/// stopped with the code of the abort already, and neither changes that. A
/// reader of a borrowed end leaves the end as it is when it is dropped.
///
/// # Cancellation
///
/// A read of a frame dropped before it completes loses nothing while it waits
/// for the frame to begin, and the next read goes on. That is also so for the
/// first read of a client, from a stream of which nothing was read. What was
/// left of a DATA frame is given up by the read that skips it: dropped, it gives
/// back none of what it skipped. Dropped inside the head of a frame or inside a field section, it leaves the end
/// abandoned: later reads fail with [`ReadRequestStreamError::Interrupted`],
/// and the stream is given up as above.
///
/// [`ReadRequestStreamError::Interrupted`]: crate::ReadRequestStreamError::Interrupted
/// [`ReadRequestStreamError::Malformed`]: crate::ReadRequestStreamError::Malformed
/// [RFC 9110 §6.4.1]: https://www.rfc-editor.org/rfc/rfc9110.html#section-6.4.1
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
/// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
/// [RFC 9114 §7.2.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
/// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §2.2.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3
/// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
/// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
pub struct RequestStreamReader<E> {
    end: DirectAccess<E>,
}

impl<E> RequestStreamReader<E> {
    /// Reads through `end`.
    pub const fn new(end: E) -> Self {
        Self {
            end: DirectAccess(end),
        }
    }

    /// The end.
    pub const fn get_ref(&self) -> &E {
        &self.end.0
    }

    /// The end, such as to share its datagram component. What is known of the
    /// message, also inside a frame, is in the end and not here: another reader
    /// of the end goes on from there.
    pub const fn get_mut(&mut self) -> &mut E {
        &mut self.end.0
    }

    /// The end by value.
    pub fn into_inner(self) -> E {
        self.end.0
    }
}

impl<E: StreamIdentity> RequestStreamReader<E> {
    /// The identifier of the stream.
    pub fn id(&self) -> StreamId {
        self.get_ref().stream_id()
    }
}

impl<E: HttpReceiveEnd> RequestStreamReader<E> {
    pub(super) fn view(&mut self) -> HttpReceiveView<'_, ConnectionOf<E>, RoleOf<E>> {
        <E::Family as LendHttpReceive>::http_receive(Pin::new(&mut self.end.0).view())
    }

    /// Stops the peer from sending on the stream with `code` ([RFC 9000
    /// §3.5]), and tells the peer's QPACK encoder that the stream is no
    /// longer read. The reader reads no more. A stream that a protocol part
    /// aborted, as for an HTTP datagram ([RFC 9297 §2]), is stopped with the
    /// code of the abort instead.
    ///
    /// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    pub fn stop_sending(&mut self, code: ErrorCode) {
        let http = self.view().http;
        if http.aborted().is_none() {
            http.stop(code);
        }
    }
}

impl<E> fmt::Debug for RequestStreamReader<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestStreamReader")
            .finish_non_exhaustive()
    }
}

struct ToHttp<E>(PhantomData<fn() -> E>);

impl<E: HttpReceiveEnd> ViewProjection<Lent<Direct<E>>> for ToHttp<E> {
    type State = [(); 0];
    type Family = HttpReceiveSource<ConnectionOf<E>, RoleOf<E>>;

    fn project<'v>(
        view: ViewLoan<'v, Direct<E>>,
        _: &'v mut [(); 0],
    ) -> HttpReceiveView<'v, ConnectionOf<E>, RoleOf<E>>
    where
        Lent<Direct<E>>: 'v,
        Self::Family: 'v,
    {
        let end = view.project(|access| access.into_pin().get_pin_mut());
        <E::Family as LendHttpReceive>::http_receive(end.view())
    }
}

impl<E: HttpReceiveEnd> ProvideAccess for RequestStreamReader<E> {
    type AccessFamily = HttpReceiveSource<ConnectionOf<E>, RoleOf<E>>;
    type Lentness = AtHand;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = AtHand> {
        project_access::<_, ToHttp<E>>(&mut self.end, &mut [])
    }
}
