//! Writing a message through an end that lends its sending component.
use core::{fmt, marker::PhantomData, pin::Pin};

use hatate_wire::error_code::ErrorCode;
use nitori_call::{
    AccessPlan, AtHand, Direct, DirectAccess, Lent, ProvideAccess, ViewLoan, ViewProjection,
    project_access,
};

use super::{
    FinishRequestStreamError,
    send::{
        HttpSendEnd, HttpSendSource, HttpSendView, LendHttpSend, SendConnectionOf, SendErrorOf,
        SendRoleOf,
    },
};
use crate::quic::{StreamId, StreamIdentity};

/// Writes the frames of the message that this endpoint sends on a request
/// stream through the end `E` ([RFC 9114 §4.1]).
///
/// It writes a client's request, or a server's response. A client writes the
/// head of the request, the DATA frames and the trailers. A server writes the
/// informational responses, the final response, the DATA frames and the
/// trailers. [`finish`](Self::finish) ends the message.
///
/// The frames are values that are encoded into the writer with
/// `nitori_codec`:
///
/// - [`HeadersFrame`](crate::HeadersFrame): a head or the trailers.
/// - [`Data`](crate::Data): a whole DATA frame.
/// - [`DataFrameHead`](crate::DataFrameHead): the head of a DATA frame, which
///   gives the sink that the application then writes the payload to.
///
/// `E` is any end that lends its HTTP component ([`HttpSendEnd`]): the
/// [`SendEnd`](crate::SendEnd) that the connection made, what is left of it
/// once other components were [taken out](crate::SendEnd::take), an
/// [`HttpSend`](crate::HttpSend) on its own, or a borrow `&mut` of any of
/// them.
///
/// # Checks
///
/// A frame that breaks a rule is not written, and the writer is as it was:
///
/// - the order of the frames: the head first, the DATA frames after it, the
///   trailers last; only DATA frames follow the head of a CONNECT request,
///   and the successful response to one ([RFC 9114 §4.1],
///   [RFC 9114 §4.4]). A server's writer learns whether the
///   request was a CONNECT from the receiving end of the same stream, once the
///   head of the request was read from it;
/// - the pseudo-header fields are of the kind the position has: the head of a
///   request for a client, the head of a response for a server, the trailers
///   after the content, with none ([RFC 9114 §4.3]);
/// - no field that HTTP/3 does not carry: the connection-specific fields,
///   except `TE` with the only value `trailers` in a request ([RFC 9114
///   §4.2]). A head that was converted from one of `iku_semantics` has them
///   removed;
/// - no `:protocol` in a request, unless the peer enabled the extended
///   CONNECT ([RFC 8441 §3], [RFC 9220 §3]);
/// - no head of a request that a GOAWAY frame of the server turns away
///   ([RFC 9114 §5.2], [`WriteRequestStreamError::Goaway`]);
/// - no 101 response, which HTTP/3 does not have ([RFC 9114 §4.5]);
/// - the head makes a message that is not malformed by the rules that the
///   reader of the peer holds a head to, which are the rules that
///   [`RequestStreamReader`](crate::RequestStreamReader) applies to what it
///   reads, so far as they can be broken by the headers that [`Headers`]
///   holds: a Host field that is not valid, or that differs from
///   `:authority`; no `:authority` and no Host field in a request with the
///   scheme `http` or `https`; an empty Host field without `:authority`,
///   whatever the scheme; an empty `:path` in a request with the scheme
///   `http` or `https` or the method OPTIONS; a `:path` that starts with
///   `//` in a request without an authority ([RFC 3986 §3.3]); an authority
///   without a port in a CONNECT request ([RFC 9114 §4.3.1], [RFC 9114
///   §4.4]); a Content-Length field that is not valid, in a request or a
///   response ([RFC 9110 §8.6]); the trailers do not have it checked, as the
///   reader does not ([`WriteRequestStreamError::Malformed`]).
///
/// The head is not checked against the size the peer allows with
/// SETTINGS_MAX_FIELD_SECTION_SIZE, which an endpoint SHOULD NOT exceed
/// ([RFC 9114 §4.2.2]); the octets of the DATA frames are not counted
/// against a Content-Length field of the head, and a response that has no
/// content (to a HEAD request, 204, 304) may be written with DATA frames:
/// what does not fit the Content-Length is malformed to the peer ([RFC 9114
/// §4.1.2]), and the rest is semantics of HTTP that the application keeps.
///
/// # Buffered DATA frames
///
/// [`data_frame_writer`](Self::data_frame_writer) lends a sink
/// ([`DataFrameWriter`](crate::DataFrameWriter)) that writes each payload lent
/// to it as one DATA frame, with the checks of [`Data`](crate::Data). The
/// application gives it to
/// [`UnitWriteBuffer::new`](nitori_io::adapters::UnitWriteBuffer::new) with
/// storage it owns, such as `[u8; N]`, whose length is the most a DATA frame
/// holds, and pins the buffer. The buffer copies what is written to it into
/// the storage, and writes the storage out as one DATA frame when it is full
/// and a write needs room, or when it is flushed and holds a byte; a flush of
/// an empty buffer writes no frame. It allocates nothing. Its writes and
/// flushes fail with [`WriteRequestStreamError`].
///
/// The bytes the buffer holds when it is dropped are not written: flush it
/// before. A buffer keeps its bytes when writing them out fails, and writes
/// them out again as a new frame on its next write or flush; the writer
/// refuses that frame with [`WriteRequestStreamError::Interrupted`] when the
/// failed one put out a part of itself, so that no frame follows the part
/// ([`WriteDataFrame`](crate::WriteDataFrame)). A buffer dropped while it was
/// writing a frame out is a write dropped before it completed (see
/// [Cancellation](#cancellation)). While the buffer lives it borrows the
/// writer; the frames written around it follow the frames it wrote out, in the
/// order they were written.
///
/// # Malformed messages
///
/// The sending end of a stream does not stop when the message of the peer
/// was found malformed ([RFC 9114 §4.1.2]): that stops reading only. What the
/// application does then is its own: a server may still write an error
/// response ([RFC 9114 §4.1.2]), or [`reset`](Self::reset) the stream.
///
/// # Dropping
///
/// The end that is dropped before the message is finished resets the stream
/// with H3_REQUEST_CANCELLED: the message is not complete ([RFC 9114
/// §4.1.1]). [`reset`](Self::reset) does it with the code the application
/// chooses. A stream that a protocol part aborted was reset with the code of
/// the abort already, and neither changes that. A writer of a borrowed end
/// leaves the end as it is when it is dropped.
///
/// # Cancellation
///
/// A write that is dropped before the stream took an octet of its frame leaves
/// the writer as it was. Dropped later, it leaves the stream inside the frame:
/// the end is abandoned, later writes and flushes fail with
/// [`WriteRequestStreamError::Interrupted`], and the stream is reset when the
/// end is dropped.
///
/// [`WriteRequestStreamError`]: crate::WriteRequestStreamError
/// [`WriteRequestStreamError::Goaway`]: crate::WriteRequestStreamError::Goaway
/// [`WriteRequestStreamError::Interrupted`]: crate::WriteRequestStreamError::Interrupted
/// [`WriteRequestStreamError::Malformed`]: crate::WriteRequestStreamError::Malformed
/// [`Headers`]: crate::Headers
/// [RFC 3986 §3.3]: https://www.rfc-editor.org/rfc/rfc3986.html#section-3.3
/// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
/// [RFC 9110 §8.6]: https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
/// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
/// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
/// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
/// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
pub struct RequestStreamWriter<E> {
    end: DirectAccess<E>,
}

impl<E> RequestStreamWriter<E> {
    /// Writes through `end`.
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
    /// message, also inside a frame, is in the end and not here: another writer
    /// of the end goes on from there.
    pub const fn get_mut(&mut self) -> &mut E {
        &mut self.end.0
    }

    /// The end by value.
    pub fn into_inner(self) -> E {
        self.end.0
    }
}

impl<E: StreamIdentity> RequestStreamWriter<E> {
    /// The identifier of the stream.
    pub fn id(&self) -> StreamId {
        self.get_ref().stream_id()
    }
}

impl<E: HttpSendEnd> RequestStreamWriter<E> {
    pub(super) fn view(&mut self) -> HttpSendView<'_, SendConnectionOf<E>, SendRoleOf<E>> {
        <E::Family as LendHttpSend>::http_send(Pin::new(&mut self.end.0).view())
    }

    /// Ends the message: the stream is finished, and the peer reads it to its
    /// end ([RFC 9114 §4.1]). It returns once the transport has taken the end
    /// of the stream, as
    /// [`FinishSending::finish`](crate::quic::FinishSending::finish) does, and
    /// not when the peer has read it.
    ///
    /// # Errors
    ///
    /// [`FinishRequestStreamError`]: the message is not complete, which is
    /// the case for a client that wrote no request head and a server that
    /// wrote no final response ([RFC 9114 §4.1]), the stream cannot be
    /// written, or an earlier write was dropped inside a frame. A message that
    /// is not complete, or that a write was dropped inside a frame of, is
    /// abandoned: the stream is reset with H3_REQUEST_CANCELLED, also when this
    /// is the writer of a borrowed end. Or a protocol part aborted the stream,
    /// which is reset with the code of the abort.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    pub fn finish(
        mut self,
    ) -> Result<(), FinishRequestStreamError<SendErrorOf<SendConnectionOf<E>>>> {
        self.view().http.finish()
    }

    /// Abandons the message: resets the stream with `code` ([RFC 9000 §3.5]),
    /// or with the code of an abort of a protocol part that is due.
    ///
    /// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
    pub fn reset(mut self, code: ErrorCode) {
        self.view().http.reset(code);
    }
}

impl<E> fmt::Debug for RequestStreamWriter<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestStreamWriter")
            .finish_non_exhaustive()
    }
}

struct ToHttp<E>(PhantomData<fn() -> E>);

impl<E: HttpSendEnd> ViewProjection<Lent<Direct<E>>> for ToHttp<E> {
    type State = [(); 0];
    type Family = HttpSendSource<SendConnectionOf<E>, SendRoleOf<E>>;

    fn project<'v>(
        view: ViewLoan<'v, Direct<E>>,
        _: &'v mut [(); 0],
    ) -> HttpSendView<'v, SendConnectionOf<E>, SendRoleOf<E>>
    where
        Lent<Direct<E>>: 'v,
        Self::Family: 'v,
    {
        let end = view.project(|access| access.into_pin().get_pin_mut());
        <E::Family as LendHttpSend>::http_send(end.view())
    }
}

impl<E: HttpSendEnd> ProvideAccess for RequestStreamWriter<E> {
    type AccessFamily = HttpSendSource<SendConnectionOf<E>, SendRoleOf<E>>;
    type Lentness = AtHand;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = AtHand> {
        project_access::<_, ToHttp<E>>(&mut self.end, &mut [])
    }
}
