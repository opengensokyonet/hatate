//! Failures that come from one part of a list of parts.
use crate::error_code::ErrorCodeOf;
pub use nitori_hetero::PartsError;

impl<X, C: ErrorCodeOf<X>> ErrorCodeOf<X> for PartsError<C> {
    fn error_code(&self) -> Option<X> {
        self.get().error_code()
    }
}
