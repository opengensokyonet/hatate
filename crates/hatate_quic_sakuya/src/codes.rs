//! Application error codes and stream identifiers, which both sides have a
//! type of their own for, with the same values.
use hatate_connection::quic::StreamId;
use hatate_wire::error_code::ErrorCode;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

pub(crate) fn application_code(code: ErrorCode) -> ApplicationErrorCode {
    ApplicationErrorCode::new(code.value())
}

pub(crate) fn http3_code(code: ApplicationErrorCode) -> ErrorCode {
    ErrorCode::new(code.get())
}

pub(crate) fn stream_id(id: sakuya_wire_v1::stream_id::StreamId) -> StreamId {
    StreamId::new(id.into())
}
