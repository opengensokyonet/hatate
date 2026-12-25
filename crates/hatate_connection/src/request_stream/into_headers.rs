//! What a HEADERS frame that is written can be made from.
use bytes::Bytes;
use iku_semantics::field::{FieldLine, FieldSection};
use nitori_bytes::AsBuf;

/// Supplies typed pseudo-headers and the ordinary field lines of one
/// HEADERS frame, in section order. The writer consumes the source once.
/// The encoder may access and drop field storage under the shared connection
/// borrow. Its byte cursors and destructors must not reenter this connection.
pub trait IntoHeaders {
    /// The selected protocol's request pseudo-headers, owned or borrowed.
    type Request = crate::RequestPseudoHeaders;
    /// Storage of the names of ordinary field lines.
    type NameData: AsBuf = Bytes;
    /// Storage of the values of ordinary field lines.
    type ValueData: AsBuf = Bytes;
    /// A source that transfers each line with its indexing policy.
    type Fields: IntoIterator<Item = FieldLine<Self::NameData, Self::ValueData>>;

    /// Decomposes the input before the writer checks the section.
    fn into_headers(self) -> crate::Headers<Self::Fields, Self::Request>;
}

impl<R, N: AsBuf, V: AsBuf, F: IntoIterator<Item = FieldLine<N, V>>> IntoHeaders
    for crate::Headers<F, R>
{
    type Request = R;
    type NameData = N;
    type ValueData = V;
    type Fields = F;

    fn into_headers(self) -> Self {
        self
    }
}

impl<'a, R, N: AsBuf, V: AsBuf> IntoHeaders
    for &'a crate::Headers<FieldSection<FieldLine<N, V>>, R>
{
    type Request = &'a R;
    type NameData = &'a N;
    type ValueData = &'a V;
    type Fields = impl Iterator<Item = FieldLine<Self::NameData, Self::ValueData>>;

    fn into_headers(self) -> crate::Headers<Self::Fields, Self::Request> {
        crate::Headers {
            pseudo: match &self.pseudo {
                crate::PseudoHeaders::Request(r) => crate::PseudoHeaders::Request(r),
                crate::PseudoHeaders::Response(status) => crate::PseudoHeaders::Response(*status),
                crate::PseudoHeaders::Trailers => crate::PseudoHeaders::Trailers,
            },
            fields: self.fields.iter().map(|line| FieldLine {
                name: (&line.name).into(),
                value: (&line.value).into(),
                indexing: line.indexing,
            }),
        }
    }
}
