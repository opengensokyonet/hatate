//! Connects the extended request forms to the HTTP/3 reader and writer.

use bytes::Bytes;
use hatate_connection::{
    Http, ResponsePseudoHeaders,
    error::MalformedMessageError,
    protocol::{ReadRequest, RequestInfo, SendRequest, Storage, ValueErrors, WireRequest},
};
use iku_pseudo_headers::{
    Part as HttpFields, PseudoHeaderCollector, PseudoHeadersPart,
    RequestPseudoHeaders as HttpRequest, StorageFor,
};
use iku_pseudo_headers_extended_connect::{
    ExtendedConnect, Part as ExtendedConnectFields, ProtocolField, RequestError,
};
use nitori_driver::nitori_hetero::{
    list::Concat,
    sum::{Sum, Sum2, Sum6},
};

use crate::{Part, RequestPseudoHeaders};

impl<S> ReadRequest<S> for Part
where
    S: Storage + StorageFor<ProtocolField, Data: From<Bytes> + Default + Unpin>,
{
    type Fields = <<HttpFields as PseudoHeadersPart>::Fields as Concat<
        <ExtendedConnectFields as PseudoHeadersPart>::Fields,
    >>::Output;
    type Request = Sum![HttpRequest<S>, ExtendedConnect<S>];

    fn collector(
        kind: iku_pseudo_headers::PseudoHeaderKind,
    ) -> PseudoHeaderCollector<Self::Fields, S> {
        // The fixed HTTP declarations in this selection have distinct names.
        PseudoHeaderCollector::new(kind).expect("distinct pseudo-header names")
    }

    fn request(
        fields: PseudoHeaderCollector<Self::Fields, S>,
    ) -> Result<Self::Request, MalformedMessageError> {
        ExtendedConnectFields::request(fields).map_err(|error| match error {
            RequestError::Http { source } => source.into(),
            RequestError::ProtocolWithoutConnect => MalformedMessageError::ProtocolWithoutConnect,
        })
    }

    fn inspect(request: &Self::Request) -> RequestInfo<S> {
        match request {
            Sum2::V0(request) => RequestInfo::http(request),
            Sum2::V1(request) => RequestInfo::extended_connect(
                &request.protocol.value,
                &request.scheme.value,
                request.authority.as_ref().map(|authority| &authority.value),
                &request.path.value,
            ),
            Sum2::Next(rest) => match *rest {},
        }
    }

    fn response(
        fields: PseudoHeaderCollector<Self::Fields, S>,
    ) -> Result<ResponsePseudoHeaders, MalformedMessageError> {
        HttpFields::response(fields).map_err(|_| MalformedMessageError::MissingStatus)
    }

    fn invalid(error: ValueErrors<Self::Fields, S>) -> MalformedMessageError {
        use MalformedMessageError as Error;

        match error {
            Sum6::V0(source) => Error::InvalidMethod { source },
            Sum6::V1(source) => Error::InvalidScheme { source },
            Sum6::V2(source) => Error::InvalidAuthority { source },
            Sum6::V3(source) => Error::InvalidPath { source },
            Sum6::V4(source) => Error::InvalidStatus { source },
            Sum6::V5(source) => Error::InvalidProtocol { source },
            Sum6::Next(rest) => match rest {},
        }
    }
}

impl<S> SendRequest<RequestPseudoHeaders<S>> for Part
where
    S: StorageFor<iku_pseudo_headers::MethodField>
        + StorageFor<iku_pseudo_headers::SchemeField>
        + StorageFor<iku_pseudo_headers::AuthorityField>
        + StorageFor<iku_pseudo_headers::PathField>
        + StorageFor<ProtocolField>,
{
    fn prepare(request: RequestPseudoHeaders<S>) -> WireRequest {
        Self::prepare(&request)
    }
}

impl<S> SendRequest<&RequestPseudoHeaders<S>> for Part
where
    S: StorageFor<iku_pseudo_headers::MethodField>
        + StorageFor<iku_pseudo_headers::SchemeField>
        + StorageFor<iku_pseudo_headers::AuthorityField>
        + StorageFor<iku_pseudo_headers::PathField>
        + StorageFor<ProtocolField>,
{
    fn prepare(request: &RequestPseudoHeaders<S>) -> WireRequest {
        match request {
            Sum2::V0(base) => Http::prepare(base),
            Sum2::V1(r) => WireRequest::extended_connect(
                r.method_indexing,
                &r.protocol,
                &r.scheme,
                r.authority.as_ref(),
                &r.path,
            ),
            Sum2::Next(rest) => match *rest {},
        }
    }
}
