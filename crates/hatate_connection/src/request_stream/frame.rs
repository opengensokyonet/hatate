//! The frames of a request stream as values, and decoding the next one from
//! an access to the receiving component.
use core::fmt;

use hatate_wire::{
    frame::{DataFrameType, FrameHeader},
    stream::{next_known_frame_lent, read_first_frame_lent},
};
use nitori_call::{ProvideAccess, ReceiverAccess};
use nitori_codec::{
    DecodeOn,
    staged::{MapIo, MaybeKeepsIo, MaybeMapIo},
};

use super::{
    CollectHeaders, HttpReceive,
    lend::{Frames, with_http, with_stream},
    receive::{HttpReceiveSource, MetaOf, Next, ReadErrorOf, Seen},
    section::{BuiltBy, Settled, read_section},
};
use crate::{BuildHeaders, RequestStreamRole, SharedConnection, origins::ReadsOf};

/// A frame that carries a message: HEADERS or DATA.
///
/// Decoded from a [`HttpReceive`] as `Option<FrameOf<B, _>>`, which is
/// `None` when the message ended. Reserved and unknown frames are skipped,
/// also when nothing but them is left of the stream. A read dropped while it
/// waits for a frame to begin loses nothing. One dropped inside a frame head
/// or a field section leaves the reader failing with
/// [`Interrupted`](crate::ReadRequestStreamError::Interrupted).
#[derive(Debug)]
pub enum RequestStreamFrame<P, D> {
    /// The head of the message, an informational response, or the trailers.
    Headers(P),
    /// Content.
    Data(D),
}

/// The payload of a DATA frame, read from the reader `R`: an access that
/// reads, reads chunks, skips, and tells its end and its exact length.
///
/// What is left unread is skipped by the next read of a frame, which gives it
/// up: dropping that read gives back none of what it skipped.
pub struct DataPayload<R, M> {
    pub(super) io: R,
    header: FrameHeader<DataFrameType, M>,
}

impl<R, M> DataPayload<R, M> {
    /// The head of the frame, with the metadata of its bytes.
    pub const fn header(&self) -> &FrameHeader<DataFrameType, M> {
        &self.header
    }

    /// The reader, inside this frame.
    pub fn into_reader(self) -> R {
        self.io
    }
}

impl<R, M: fmt::Debug> fmt::Debug for DataPayload<R, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataPayload")
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

impl<R, M> MapIo for DataPayload<R, M> {
    type Io = R;
    type With<U> = DataPayload<U, M>;

    fn map_io<U>(self, f: impl FnOnce(R) -> U) -> DataPayload<U, M> {
        DataPayload {
            io: f(self.io),
            header: self.header,
        }
    }
}

impl<H, D: MapIo> MaybeMapIo for RequestStreamFrame<H, D> {
    type Io = D::Io;
    type With<U> = RequestStreamFrame<H, D::With<U>>;
    fn maybe_map_io<U>(self, f: impl FnOnce(D::Io) -> U) -> Self::With<U> {
        match self {
            Self::Headers(h) => RequestStreamFrame::Headers(h),
            Self::Data(d) => RequestStreamFrame::Data(d.map_io(f)),
        }
    }
}

mod sealed {
    pub trait Sealed {}
}

/// The types of the frames read through the views of a family.
pub trait HttpFamily: sealed::Sealed {
    /// The metadata of what is read.
    type Metadata;
    /// Why a read fails.
    type Error;
    /// What a read keeps of the reads of a field section until it is decoded.
    /// Generic code names it to say that its futures are `Send`, which it is
    /// when the metadata is.
    type SectionReads;
}

impl<S, R> sealed::Sealed for HttpReceiveSource<S, R> {}

impl<S: SharedConnection, R: RequestStreamRole> HttpFamily for HttpReceiveSource<S, R> {
    type Metadata = MetaOf<S>;
    type Error = ReadErrorOf<S>;
    type SectionReads = ReadsOf<S::Choices>;
}

/// A frame read from the reader `R`, or a borrow of one, whose head the
/// builder `B` takes.
pub type FrameOf<B, R> = RequestStreamFrame<
    BuiltBy<B>,
    DataPayload<R, <<R as ProvideAccess>::AccessFamily as HttpFamily>::Metadata>,
>;

/// A frame that was read, without the reader.
pub(super) enum Decoded<B: BuildHeaders, M> {
    Headers(BuiltBy<B>),
    Data(FrameHeader<DataFrameType, M>),
}

impl<B: BuildHeaders, M> Decoded<B, M> {
    fn attach<R>(self, reader: R) -> RequestStreamFrame<BuiltBy<B>, DataPayload<R, M>> {
        match self {
            Self::Headers(headers) => RequestStreamFrame::Headers(headers),
            Self::Data(header) => RequestStreamFrame::Data(DataPayload { io: reader, header }),
        }
    }
}

/// Reads the next frame: moves to it, checks it, and decodes the field section
/// of a HEADERS frame.
async fn next_frame<A, S, R, B>(io: &mut A) -> Result<Option<Decoded<B, MetaOf<S>>>, ReadErrorOf<S>>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpReceiveSource<S, R>>,
    B: CollectHeaders<S>,
{
    next_frame_with::<A, S, R, B>(io, &mut |_: &mut _, _, _| {}).await
}

/// Reads the next frame as [`next_frame`] does, and calls `settled` if it is
/// the head of the final response: in the borrow of the connection in which it
/// was decoded, once the parts were told of it and none of them aborted the
/// request.
pub(super) async fn next_frame_with<A, S, R, B>(
    io: &mut A,
    settled: &mut impl Settled<S>,
) -> Result<Option<Decoded<B, MetaOf<S>>>, ReadErrorOf<S>>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpReceiveSource<S, R>>,
    B: CollectHeaders<S>,
{
    let (id, mut begun) = with_http(io, |http| (http.id, http.next())).await;
    let seen = loop {
        match begun? {
            Next::Give(seen) => break seen,
            Next::Ended => return Ok(None),
            Next::First => {
                let read = read_first_frame_lent(&mut Frames { io: &mut *io, id }, R::ROLE).await;
                if !with_stream(io, id, |http| http.after_first(read)).await? {
                    return Ok(None);
                }
                begun = with_stream(io, id, |http| http.next()).await;
            }
            Next::Advance => {
                let advanced = next_known_frame_lent(&mut Frames { io: &mut *io, id }).await;
                let given = with_stream(io, id, |http| {
                    http.after_advance(advanced)?
                        .map(|head| http.give(head))
                        .transpose()
                });
                match given.await? {
                    Some(seen) => break seen,
                    None => return Ok(None),
                }
            }
        }
    };
    Ok(Some(match seen {
        Seen::Data(header) => Decoded::Data(header),
        Seen::Headers(kind) => {
            Decoded::Headers(read_section::<A, S, R, B>(io, id, kind, settled).await?)
        }
    }))
}

// Option is foreign, so each implementation names its local reader.
// The codec infers the builder from the output. The inherent method also
// supports collectors with a separate output type.
macro_rules! optional_frame {
    ([$($lt:lifetime),+] $reader:ty) => {
        impl<$($lt,)+ S: SharedConnection, R: RequestStreamRole, B, E> DecodeOn<&'x mut $reader>
            for Option<RequestStreamFrame<Result<B, E>, DataPayload<$reader, MetaOf<S>>>>
        where
            B: CollectHeaders<S, Output = B, Error = E>,
        {
            type Error = ReadErrorOf<S>;
            type Decoded = MaybeKeepsIo<Self>;
            type DecodingOn = impl Future<Output = Result<Self::Decoded, Self::Error>>;

            fn decode_on(io: &'x mut $reader) -> Self::DecodingOn {
                async move {
                    let frame = next_frame::<_, S, R, B>(io).await?;
                    Ok(MaybeKeepsIo::new(|io| frame.map(|frame| frame.attach(io))))
                }
            }
        }
    };
}
optional_frame!(['x] HttpReceive<S, R>);
optional_frame!(['x, 'r] &'r mut HttpReceive<S, R>);

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    /// Reads the next frame. Local builder failures consume only the HEADERS frame.
    pub async fn next_frame<B: CollectHeaders<S>>(
        &mut self,
    ) -> Result<Option<FrameOf<B, &mut Self>>, ReadErrorOf<S>> {
        let frame = next_frame::<_, S, R, B>(self).await?;
        Ok(frame.map(|frame| frame.attach(self)))
    }
    /// Reads a frame with an infallible header collector.
    pub async fn next_frame_infallible<B: CollectHeaders<S, Error = !>>(
        &mut self,
    ) -> Result<
        Option<RequestStreamFrame<B::Output, DataPayload<&mut Self, MetaOf<S>>>>,
        ReadErrorOf<S>,
    > {
        Ok(self.next_frame::<B>().await?.map(|frame| match frame {
            RequestStreamFrame::Headers(Ok(headers)) => RequestStreamFrame::Headers(headers),
            RequestStreamFrame::Data(data) => RequestStreamFrame::Data(data),
        }))
    }
}
