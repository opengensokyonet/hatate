//! The heads of the responses a server sends, by the kind of response: an
//! informational one before the final one ([`InterimResponseHead`]), and the
//! final one ([`FinalResponseHead`]) ([RFC 9114 §4.1]).
//!
//! The kind follows from the status, which a [`ResponseHead`] holds as any
//! status; the types here check it once, where the head is made, so that
//! sending it cannot fail for its status.
//!
//! [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
use core::fmt;

use iku_semantics::{
    head::ResponseHead,
    status::{StatusClass, StatusCode},
};
use snafu::Snafu;

/// A status code from 100 to 199 ([RFC 9110 §15.2]): that of an
/// informational response.
///
/// It is made only where a check finds it, to be the payload of an error.
///
/// [RFC 9110 §15.2]: https://www.rfc-editor.org/rfc/rfc9110.html#section-15.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InformationalStatus(StatusCode);

impl InformationalStatus {
    /// The status code.
    pub const fn get(self) -> StatusCode {
        self.0
    }
}

impl fmt::Display for InformationalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.get())
    }
}

/// A status code from 200 to 599 ([RFC 9110 §15.3] to [RFC 9110 §15.6]): that
/// of a final response.
///
/// It is made only where a check finds it, to be the payload of an error.
///
/// [RFC 9110 §15.3]: https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3
/// [RFC 9110 §15.6]: https://www.rfc-editor.org/rfc/rfc9110.html#section-15.6
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FinalStatus(StatusCode);

impl FinalStatus {
    /// The status code.
    pub const fn get(self) -> StatusCode {
        self.0
    }
}

impl fmt::Display for FinalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.get())
    }
}

/// The head of a final response, whose status is from 200 to 599
/// ([RFC 9114 §4.1]): what
/// [`ResponseSender::send`](crate::ResponseSender::send) sends.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalResponseHead(ResponseHead);

/// The status of a response head is informational, so it is not the head of
/// a final response ([RFC 9114 §4.1]).
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the status {status} of the final response is informational"))]
pub struct FinalResponseHeadError {
    /// The status.
    pub status: InformationalStatus,
}

impl TryFrom<ResponseHead> for FinalResponseHead {
    type Error = FinalResponseHeadError;

    /// # Errors
    ///
    /// [`FinalResponseHeadError`] for a 1xx status.
    fn try_from(head: ResponseHead) -> Result<Self, Self::Error> {
        let status = head.status();
        if status.class() == StatusClass::Informational {
            return Err(FinalResponseHeadError {
                status: InformationalStatus(status),
            });
        }
        Ok(Self(head))
    }
}

impl FinalResponseHead {
    /// The head.
    pub const fn head(&self) -> &ResponseHead {
        &self.0
    }

    /// The head, with its status from 200 to 599.
    pub fn into_head(self) -> ResponseHead {
        self.0
    }
}

impl From<FinalResponseHead> for ResponseHead {
    fn from(head: FinalResponseHead) -> Self {
        head.0
    }
}

/// The head of an informational response, whose status is 1xx and not 101
/// ([RFC 9114 §4.1], [RFC 9114 §4.5]): what
/// [`ResponseSender::send_interim`](crate::ResponseSender::send_interim)
/// sends.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterimResponseHead(ResponseHead);

/// The status of a response head is not that of an informational response
/// ([RFC 9114 §4.1], [RFC 9114 §4.5]).
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum InterimResponseHeadError {
    /// The status is not 1xx.
    #[snafu(display("the status {status} of an informational response is not 1xx"))]
    NotInformational {
        /// The status.
        status: FinalStatus,
    },
    /// The status is 101, which HTTP/3 does not have ([RFC 9114 §4.5]).
    ///
    /// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
    #[snafu(display("HTTP/3 has no 101 response"))]
    SwitchingProtocols,
}

impl TryFrom<ResponseHead> for InterimResponseHead {
    type Error = InterimResponseHeadError;

    /// # Errors
    ///
    /// [`InterimResponseHeadError`] for a status that is not 1xx, or is
    /// 101.
    fn try_from(head: ResponseHead) -> Result<Self, Self::Error> {
        let status = head.status();
        if status.class() != StatusClass::Informational {
            return Err(InterimResponseHeadError::NotInformational {
                status: FinalStatus(status),
            });
        }
        if status.get() == 101 {
            return Err(InterimResponseHeadError::SwitchingProtocols);
        }
        Ok(Self(head))
    }
}

impl InterimResponseHead {
    /// The head.
    pub const fn head(&self) -> &ResponseHead {
        &self.0
    }

    /// The head, with its status 1xx other than 101.
    pub fn into_head(self) -> ResponseHead {
        self.0
    }
}

impl From<InterimResponseHead> for ResponseHead {
    fn from(head: InterimResponseHead) -> Self {
        head.0
    }
}
