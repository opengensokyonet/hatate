use core::task::{Poll, Waker};

use hatate_qpack::section::SectionPrefix;

use super::ConnectionOp;
#[cfg(doc)]
use crate::qpack_table::QpackTables;
use crate::{
    ConnectionComposition, DecoderOriginsOf,
    error::ConnectionEnd,
    head::{DecodeHeadError, Decoded},
    headers::Headers,
    origins::EntryOf,
    protocol::{Selected, Selection},
    qpack_table::{DecodeFailure, DecoderTable, HeadersFrame, SectionToken},
    quic::StreamId,
};

impl<T: ConnectionComposition> ConnectionOp<'_, T> {
    /// Reads the field section of the stream `stream` with `decode` against
    /// the decoder's dynamic table, for a task of the application: the waker
    /// of `cx` is woken when the table has the entries the section
    /// requires, which it waits for, or when the connection ended.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    pub(crate) fn poll_decode_section<R>(
        &mut self,
        task: &mut Option<Waker>,
        stream: StreamId,
        decode: impl FnOnce(
            &DecoderTable<EntryOf<T::Choices>>,
            &mut DecoderOriginsOf<T::Choices>,
        ) -> Result<Decoded<R>, DecodeHeadError>,
    ) -> Poll<Result<Result<R, DecodeFailure>, ConnectionEnd>> {
        let mut decode = Some(decode);
        if let Some(polled) = self.try_enter(|core| {
            let decode = decode.take().expect("decode runs at most once");
            core.tables.poll_decode(core.closing, task, stream, decode)
        }) {
            return polled.map(Ok);
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Poll::Ready(Err(end))
    }

    /// Whether the dynamic table has the insertions that the section of the
    /// request stream `stream` with the prefix `prefix` requires: see
    /// [`QpackTables::poll_section_ready`]. A task waits for it without the
    /// rest of the section.
    ///
    /// # Errors
    ///
    /// How the connection ended, if it did.
    pub(crate) fn poll_section_ready(
        &mut self,
        task: &mut Option<Waker>,
        stream: StreamId,
        prefix: SectionPrefix,
    ) -> Poll<Result<Result<(), DecodeFailure>, ConnectionEnd>> {
        if let Some(polled) =
            self.try_enter(|core| core.tables.poll_section_ready(task, stream, prefix))
        {
            return polled.map(Ok);
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Poll::Ready(Err(end))
    }

    /// How many streams are blocked on the dynamic table now.
    #[cfg(test)]
    pub(crate) fn blocked_streams(&mut self) -> usize {
        self.try_enter(|core| core.tables.blocked_streams())
            .unwrap_or(0)
    }

    /// How many sections that were sent refer to the dynamic table and are
    /// not acknowledged.
    #[cfg(test)]
    pub(crate) fn outstanding_sections(&mut self) -> usize {
        self.try_enter(|core| core.tables.encoder.outstanding_sections())
            .unwrap_or(0)
    }

    /// Tells the peer's encoder that the application stopped reading the
    /// request stream `stream` before the end of it, or that the peer reset
    /// it ([RFC 9204 §2.2.2.2]). It does nothing when the connection is
    /// ending or ended, which the peer's encoder is told of by the close; it
    /// is also called when the stream is dropped, so it does not panic when
    /// an earlier entry of the driver panicked.
    ///
    /// [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
    pub(crate) fn cancel_stream(&mut self, stream: StreamId) {
        if self.end().is_some() {
            return;
        }
        let _ = self.try_enter(|core| {
            if core.closing.reason.is_none() {
                core.tables.cancel_stream(core.closing, stream);
            }
        });
    }

    /// Encodes `headers` for `stream` into a HEADERS frame against the
    /// connection's QPACK encoder table, returning `ConnectionEnded` without
    /// touching the table if the connection has already ended, or
    /// `PayloadTooLong` if the section exceeds the QUIC frame length limit.
    pub(crate) fn encode_headers<N: nitori_bytes::AsBuf, V: nitori_bytes::AsBuf>(
        &mut self,
        stream: StreamId,
        headers: Headers<
            iku_semantics::field::FieldSection<iku_semantics::field::FieldLine<N, V>>,
            crate::protocol::WireRequest,
        >,
    ) -> Result<(HeadersFrame, Option<SectionToken>), EncodeHeadersError> {
        if let Some(end) = self.end_mut() {
            return Err(EncodeHeadersError::ConnectionEnded(end.clone()));
        }
        if matches!(
            &headers.pseudo,
            crate::PseudoHeaders::Request(crate::protocol::WireRequest::ExtendedConnect { .. })
        ) {
            match self
                .with_settings_received(|s| s.map(Selected::<T>::peer_permits_extended_connect))
            {
                None => return Err(EncodeHeadersError::SettingsPending),
                Some(false) => return Err(EncodeHeadersError::ExtendedConnectNotEnabled),
                Some(true) => {}
            }
        }
        let mut headers = Some(headers);
        if let Some(encoded) = self.try_enter(|core| {
            let headers = headers.take().expect("headers consumed once");
            core.tables.encode_headers(stream, headers)
        }) {
            return encoded.map_err(EncodeHeadersError::PayloadTooLong);
        }
        let end = self.end().cloned().expect("ended after try_enter failed");
        Err(EncodeHeadersError::ConnectionEnded(end))
    }

    /// Rolls back an unacknowledged HEADERS section registered by
    /// [`encode_headers`](Self::encode_headers), when the peer is not going to
    /// decode it: writing the frame failed, or was dropped before the stream
    /// took any of it. Safe to call after an earlier driver panic.
    pub(crate) fn rollback_headers(&mut self, stream: StreamId, token: SectionToken) {
        let _ = self.try_enter(|core| {
            core.tables.encoder.rollback_outstanding(stream, token);
        });
    }
}

/// Why encoding outgoing HEADERS into an HTTP/3 frame failed.
#[derive(Debug)]
pub(crate) enum EncodeHeadersError {
    SettingsPending,
    ExtendedConnectNotEnabled,
    /// The connection had already ended.
    ConnectionEnded(ConnectionEnd),
    /// The encoded section length exceeded the QUIC frame length limit.
    PayloadTooLong(u64),
}
