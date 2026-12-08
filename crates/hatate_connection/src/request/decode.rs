//! Decoding the head of a request against the dynamic table of the decoder,
//! once its HEADERS frame was read.
use core::future::poll_fn;

use bytes::Bytes;
use hatate_wire::error_code::ErrorCode;
use iku_semantics::head::RequestHead;
use nitori_call::LentAccess;
use nitori_driver::{
    call::{CallFamily, Composition, LoanNeeds},
    nitori_hetero::list_pat,
};

use super::{ReadRequest, Refusal, refuse};
use crate::{
    head,
    message::maximum_section_size,
    qpack_table::DecodeFailure,
    quic::{QuicLayer, StreamId},
    state::RequestFrames,
    structure::{RequestStream, WakePriority},
};

/// Decodes the head of the request on the stream `stream` from the field
/// section `section`, which is the payload of its HEADERS frame.
///
/// A section that needs entries the dynamic table has not received waits, as
/// a blocked stream, for the insertions ([RFC 9204 §2.2.1]); the table wakes
/// the call when they arrive. The head that is read is acknowledged to the
/// peer's encoder ([RFC 9204 §4.4.1]), and so is one that makes a malformed
/// message ([RFC 9204 §2.2.2.1]), before the stream is turned away.
///
/// A section QPACK cannot decompress, or one that leaves more streams blocked
/// than the connection allows, fails the connection; a head that is no valid
/// message, or that is over the size limit, is refused with an error of the
/// stream, as is a request with `:protocol`, which this endpoint did not
/// send SETTINGS_ENABLE_CONNECT_PROTOCOL for ([RFC 8441 §4], [RFC 9220 §3]).
///
/// [RFC 8441 §4]: https://www.rfc-editor.org/rfc/rfc8441.html#section-4
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §2.2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.1
/// [RFC 9204 §4.4.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
/// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
pub(super) async fn decode_head<Y, W>(
    host: &mut impl LentAccess<Family = W>,
    stream: StreamId,
    frames: RequestFrames<Y>,
    section: Bytes,
) -> Result<(RequestFrames<Y>, RequestHead), Refusal>
where
    Y: QuicLayer + 'static,
    W: CallFamily<
            C = ReadRequest<Y>,
            K = RequestStream<Y>,
            Q: Composition<Priority = WakePriority>,
        >,
{
    let decoded = poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![closing, _, _, tables, _, _] = view.needs();
            tables.poll_decode(closing, cx, stream, |table| {
                head::decode_request_head(section.clone(), maximum_section_size(), table)
            })
        })
    })
    .await;
    match decoded {
        // This endpoint does not send SETTINGS_ENABLE_CONNECT_PROTOCOL, so a
        // request with `:protocol` is malformed ([RFC 8441 §4], [RFC 9220
        // §3]).
        //
        // [RFC 8441 §4]: https://www.rfc-editor.org/rfc/rfc8441.html#section-4
        // [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
        Ok(head) if head.protocol().is_some() => {
            Err(refuse::<Y>(frames, ErrorCode::H3_MESSAGE_ERROR))
        }
        Ok(head) => Ok((frames, head)),
        Err(DecodeFailure::Connection(error)) => {
            frames.into_io().done();
            Err(Refusal::Connection(error))
        }
        // A section over the limit is malformed, as a payload over the limit
        // of the payloads is ([RFC 9114 §10.5.1]).
        //
        // [RFC 9114 §10.5.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-10.5.1
        Err(DecodeFailure::Malformed(_) | DecodeFailure::TooLarge) => {
            Err(refuse::<Y>(frames, ErrorCode::H3_MESSAGE_ERROR))
        }
    }
}
