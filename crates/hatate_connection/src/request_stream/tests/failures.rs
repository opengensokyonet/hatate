//! The errors of reading and writing, as errors that have a source.
use hatate_wire::error_code::ErrorCode;
use sakuya_var_int::VarInt;

use super::received::ReadError;
use crate::test_support::MemoryReadError;

#[test]
fn the_failures_of_the_streams_are_errors_that_have_the_failure_of_the_layer_as_a_source() {
    use hatate_wire::frame::payload::PayloadError;

    use crate::{
        FinishRequestStreamError, WriteRequestStreamError,
        error::{StreamReadError, StreamWriteError},
        test_support::MemoryWriteError,
    };

    fn is_error<E: core::error::Error + 'static>() {}
    /// The failures in the chain of sources of `error`, from the error on.
    fn chain<'e>(
        error: &'e (dyn core::error::Error + 'static),
    ) -> impl Iterator<Item = &'e (dyn core::error::Error + 'static)> {
        core::iter::successors(Some(error), |error| error.source())
    }

    is_error::<ReadError>();
    is_error::<PayloadError<ReadError, VarInt>>();
    is_error::<WriteRequestStreamError<MemoryWriteError>>();
    is_error::<FinishRequestStreamError<MemoryWriteError>>();

    let reset = MemoryReadError::Reset {
        code: ErrorCode::H3_REQUEST_REJECTED,
    };
    let error = ReadError::from(StreamReadError { source: reset });
    assert!(chain(&error).any(|error| error.downcast_ref::<MemoryReadError>() == Some(&reset)));
    let failure = PayloadError::<_, VarInt>::Host {
        source: ReadError::from(StreamReadError { source: reset }),
    };
    assert!(chain(&failure).any(|error| error.downcast_ref::<MemoryReadError>() == Some(&reset)));
    let stopped = MemoryWriteError::Stopped {
        code: ErrorCode::H3_NO_ERROR,
    };
    let error =
        WriteRequestStreamError::<MemoryWriteError>::from(StreamWriteError { source: stopped });
    assert!(chain(&error).any(|error| error.downcast_ref::<MemoryWriteError>() == Some(&stopped)));
}
