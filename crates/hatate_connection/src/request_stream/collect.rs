//! Building a head or trailers with the builder of the application.
use super::received::{ReceivedLineOf, StartOf};
use crate::{
    BuildHeaders, DecoderOriginsOf, HeadersKind, SharedConnection,
    head::{Built, DecodeHeadError, Decoded, ReceivedSection, read_received_section},
    origins::EntryOf,
    protocol::{ReadRequest, Selected},
    qpack_table::DecoderTable,
};

/// A field section that was read, and the table it is decoded against.
pub struct Section<'a, S: SharedConnection> {
    pub(super) received: ReceivedSection<'a, S::Choices>,
    pub(super) kind: HeadersKind,
    pub(super) advertised: bool,
    pub(super) table: &'a DecoderTable<EntryOf<S::Choices>>,
    pub(super) origins: &'a mut DecoderOriginsOf<S::Choices>,
}

/// What decoding a [`Section`] gave.
pub struct Collected<B: BuildHeaders>(pub(super) Result<Decoded<Built<B>>, DecodeHeadError>);

mod sealed {
    pub trait Sealed<S> {}
}

/// A [`BuildHeaders`] that can take what is read on the connection `S`.
///
/// It is implemented for every builder whose request is the one the
/// connection reads, and whose start and lines convert from what a reader
/// gives, so generic code states this one bound.
pub trait CollectHeaders<S: SharedConnection>: BuildHeaders + sealed::Sealed<S> {
    /// Decodes `section` into the builder.
    #[doc(hidden)]
    fn collect(section: Section<'_, S>) -> Collected<Self>;
}

impl<S, B> sealed::Sealed<S> for B
where
    S: SharedConnection,
    B: BuildHeaders,
    B::Start: for<'m> From<StartOf<'m, B::Request, S::Choices>>,
    B::Line: From<ReceivedLineOf<S::Choices>>,
    Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
{
}

impl<S, B> CollectHeaders<S> for B
where
    S: SharedConnection,
    B: BuildHeaders,
    B::Start: for<'m> From<StartOf<'m, B::Request, S::Choices>>,
    B::Line: From<ReceivedLineOf<S::Choices>>,
    Selected<S::Composition>: ReadRequest<B::Storage, Request = B::Request>,
{
    fn collect(section: Section<'_, S>) -> Collected<B> {
        Collected(read_received_section::<
            B,
            Selected<S::Composition>,
            S::Choices,
        >(
            section.received,
            section.kind,
            section.advertised,
            section.table,
            section.origins,
        ))
    }
}
