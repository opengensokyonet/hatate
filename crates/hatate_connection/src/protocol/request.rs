//! Typed boundary between the selected request forms and the HTTP/3 stream.
use crate::{
    Http, RequestPseudoHeaders, ResponsePseudoHeaders,
    error::MalformedMessageError,
    head::AuthorityNeed,
    request_record::{ExtendedConnectFacts, ExtendedConnectMarks, MethodClass, RequestFacts},
};
use bytes::{Buf, Bytes};
use iku_pseudo_headers::{
    AuthorityField, MethodField, Part, PathField, PseudoHeaderCollector, PseudoHeadersPart,
    ReadPseudoHeaderList, SchemeField, StatusField, StorageFor,
};
use iku_semantics::{field::WithIndexing, protocol::Protocol};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_bytes::AsBuf;
use nitori_driver::nitori_hetero::sum::Sum5;

/// Storage for the five base pseudo-headers when decoding a QPACK field.
/// The authority also participates in comparison with a later Host line.
pub trait Storage:
    StorageFor<MethodField, Data: From<Bytes> + Default + Unpin>
    + StorageFor<AuthorityField, Data: From<Bytes> + Default + Unpin + Clone>
    + StorageFor<SchemeField, Data: From<Bytes> + Default + Unpin>
    + StorageFor<PathField, Data: From<Bytes> + Default + Unpin>
    + StorageFor<StatusField, Data: From<Bytes> + Default + Unpin>
{
}
impl<S> Storage for S where
    S: StorageFor<MethodField, Data: From<Bytes> + Default + Unpin>
        + StorageFor<AuthorityField, Data: From<Bytes> + Default + Unpin + Clone>
        + StorageFor<SchemeField, Data: From<Bytes> + Default + Unpin>
        + StorageFor<PathField, Data: From<Bytes> + Default + Unpin>
        + StorageFor<StatusField, Data: From<Bytes> + Default + Unpin>
{
}

/// Storage shared by an explicit authority and the Host fallback.
pub type AuthorityData<S> = <S as StorageFor<AuthorityField>>::Data;

/// Information HTTP/3 keeps when the request is handed to the builder.
pub struct RequestInfo<S: Storage> {
    pub(crate) facts: RequestFacts,
    pub(crate) explicit: Option<Authority<AuthorityData<S>>>,
    pub(crate) need: AuthorityNeed,
    /// An OPTIONS request with an empty `:path`, which should have been `*`.
    pub(crate) options_without_path: bool,
}
impl<S: Storage> RequestInfo<S> {
    /// Inspect a base request before moving it to the builder.
    pub fn http(request: &iku_pseudo_headers::RequestPseudoHeaders<S>) -> Self {
        use iku_pseudo_headers::RequestPseudoHeaders::*;
        let (class, explicit, need) = match request {
            Standard {
                method,
                scheme,
                authority,
                path,
            } => (
                MethodClass::of(&method.value),
                authority.as_ref(),
                AuthorityNeed::of_target(&scheme.value, &path.value),
            ),
            Asterisk {
                scheme, authority, ..
            } => (
                MethodClass::Other,
                authority.as_ref(),
                AuthorityNeed::of_scheme(&scheme.value),
            ),
            Connect { authority, .. } => {
                (MethodClass::Connect, Some(authority), AuthorityNeed::None)
            }
        };
        Self {
            facts: RequestFacts::Plain(class),
            explicit: explicit.map(|a| a.value.clone()),
            need,
            options_without_path: crate::head::is_options_without_path(request),
        }
    }

    /// Inspect an extended CONNECT target before moving it to the builder.
    pub fn extended_connect(
        protocol: &Protocol<impl AsBuf>,
        scheme: &Scheme<<S as StorageFor<SchemeField>>::Data>,
        authority: Option<&Authority<AuthorityData<S>>>,
        path: &PathAndQuery<<S as StorageFor<PathField>>::Data>,
    ) -> Self {
        Self {
            facts: RequestFacts::ExtendedConnect(ExtendedConnectFacts {
                // The same octets, which were checked already.
                protocol: Protocol::new(retain(protocol)).expect("reusing the same checked octets"),
                marks: ExtendedConnectMarks {
                    https: scheme == &Scheme::HTTPS,
                    authority: authority.is_some(),
                    content: None,
                },
            }),
            explicit: authority.cloned(),
            need: AuthorityNeed::of_target(scheme, path),
            options_without_path: false,
        }
    }
}

/// The errors in a collector's flat list of field declarations.
pub type ValueErrors<F, S> = <F as ReadPseudoHeaderList<S, Bytes>>::ValueErrors;

/// Interpretation of a selected pseudo-header list for a storage choice.
pub trait ReadRequest<S: Storage> {
    /// A flat list of pseudo-header declarations.
    type Fields: ReadPseudoHeaderList<S, Bytes>;
    /// The request forms available to the receiving application.
    type Request;
    /// Start an empty collector for this selection's distinct wire names.
    fn collector(
        kind: iku_pseudo_headers::PseudoHeaderKind,
    ) -> PseudoHeaderCollector<Self::Fields, S>;
    /// Interpret all request fields at the first ordinary field or section end.
    ///
    /// # Errors
    ///
    /// Returns the violated request rule.
    fn request(
        fields: PseudoHeaderCollector<Self::Fields, S>,
    ) -> Result<Self::Request, MalformedMessageError>;
    /// Extract the facts needed for stream processing.
    fn inspect(request: &Self::Request) -> RequestInfo<S>;
    /// Extract the response status and its policy.
    ///
    /// # Errors
    ///
    /// A response must have a status.
    fn response(
        fields: PseudoHeaderCollector<Self::Fields, S>,
    ) -> Result<ResponsePseudoHeaders, MalformedMessageError>;
    /// Preserve the domain error for a rejected field.
    fn invalid(error: ValueErrors<Self::Fields, S>) -> MalformedMessageError;
}
impl<S: Storage> ReadRequest<S> for Http {
    type Fields = <Part as PseudoHeadersPart>::Fields;
    type Request = iku_pseudo_headers::RequestPseudoHeaders<S>;
    fn collector(
        kind: iku_pseudo_headers::PseudoHeaderKind,
    ) -> PseudoHeaderCollector<Self::Fields, S> {
        // The fixed HTTP declarations in this selection have distinct names.
        PseudoHeaderCollector::new(kind).expect("distinct pseudo-header names")
    }

    fn request(
        fields: PseudoHeaderCollector<Self::Fields, S>,
    ) -> Result<Self::Request, MalformedMessageError> {
        Part::request(fields).map_err(Into::into)
    }
    fn inspect(request: &Self::Request) -> RequestInfo<S> {
        RequestInfo::http(request)
    }
    fn response(
        fields: PseudoHeaderCollector<Self::Fields, S>,
    ) -> Result<ResponsePseudoHeaders, MalformedMessageError> {
        Part::response(fields).map_err(|_| MalformedMessageError::MissingStatus)
    }
    fn invalid(error: ValueErrors<Self::Fields, S>) -> MalformedMessageError {
        use MalformedMessageError as E;
        match error {
            Sum5::V0(source) => E::InvalidMethod { source },
            Sum5::V1(source) => E::InvalidScheme { source },
            Sum5::V2(source) => E::InvalidAuthority { source },
            Sum5::V3(source) => E::InvalidPath { source },
            Sum5::V4(source) => E::InvalidStatus { source },
            Sum5::Next(rest) => match rest {},
        }
    }
}

/// Checked pseudo-header components supplied to the HTTP/3 encoder by a
/// protocol selection. The writer only accepts the selection's inputs.
#[doc(hidden)]
pub enum WireRequest {
    Http(RequestPseudoHeaders),
    ExtendedConnect {
        method_indexing: iku_semantics::field::FieldIndexing,
        protocol: WithIndexing<Protocol>,
        scheme: WithIndexing<Scheme>,
        authority: Option<WithIndexing<Authority>>,
        path: WithIndexing<PathAndQuery>,
    },
}

/// Converts the selected request representation for writing.
pub trait SendRequest<R> {
    /// Moves or borrows the components of one request.
    fn prepare(request: R) -> WireRequest;
}
// BytesCursor shares the selected range. Other stores need only provide
// a repeatable cursor, even if their values are borrowed and non-Clone.
pub(crate) fn retain(value: &impl AsBuf) -> Bytes {
    let mut cursor = value.as_buf();
    cursor.copy_to_bytes(cursor.remaining())
}

// All inputs below have been validated at construction. Rebuilding their
// domain wrappers over the same octets cannot change the syntax.
fn marked<D: AsBuf, T, E: core::fmt::Debug>(
    value: &WithIndexing<D>,
    make: impl FnOnce(Bytes) -> Result<T, E>,
) -> WithIndexing<T> {
    WithIndexing {
        value: make(retain(&value.value)).expect("reusing the same checked octets"),
        indexing: value.indexing,
    }
}

impl WireRequest {
    /// Prepare the five components contributed by an extended CONNECT request.
    pub fn extended_connect(
        method_indexing: iku_semantics::field::FieldIndexing,
        protocol: &WithIndexing<Protocol<impl AsBuf>>,
        scheme: &WithIndexing<Scheme<impl AsBuf>>,
        authority: Option<&WithIndexing<Authority<impl AsBuf>>>,
        path: &WithIndexing<PathAndQuery<impl AsBuf>>,
    ) -> Self {
        Self::ExtendedConnect {
            method_indexing,
            protocol: marked(protocol, Protocol::new),
            scheme: marked(scheme, Scheme::new),
            authority: authority.map(|a| marked(a, Authority::from_data)),
            path: marked(path, PathAndQuery::new),
        }
    }
}
impl<S> SendRequest<iku_pseudo_headers::RequestPseudoHeaders<S>> for Http
where
    S: StorageFor<MethodField>
        + StorageFor<SchemeField>
        + StorageFor<AuthorityField>
        + StorageFor<PathField>,
{
    fn prepare(request: iku_pseudo_headers::RequestPseudoHeaders<S>) -> WireRequest {
        Self::prepare(&request)
    }
}
impl<S> SendRequest<&iku_pseudo_headers::RequestPseudoHeaders<S>> for Http
where
    S: StorageFor<MethodField>
        + StorageFor<SchemeField>
        + StorageFor<AuthorityField>
        + StorageFor<PathField>,
{
    fn prepare(request: &iku_pseudo_headers::RequestPseudoHeaders<S>) -> WireRequest {
        use iku_pseudo_headers::RequestPseudoHeaders::*;
        WireRequest::Http(match request {
            Standard {
                method,
                scheme,
                authority,
                path,
            } => Standard {
                method: marked(method, iku_semantics::method::Method::new),
                scheme: marked(scheme, Scheme::new),
                authority: authority.as_ref().map(|a| marked(a, Authority::from_data)),
                path: marked(path, PathAndQuery::new),
            },
            Asterisk {
                method_indexing,
                scheme,
                authority,
                path_indexing,
            } => Asterisk {
                method_indexing: *method_indexing,
                scheme: marked(scheme, Scheme::new),
                authority: authority.as_ref().map(|a| marked(a, Authority::from_data)),
                path_indexing: *path_indexing,
            },
            Connect {
                method_indexing,
                authority,
            } => Connect {
                method_indexing: *method_indexing,
                authority: marked(authority, Authority::from_data),
            },
        })
    }
}
impl From<RequestPseudoHeaders> for WireRequest {
    fn from(value: RequestPseudoHeaders) -> Self {
        Self::Http(value)
    }
}
