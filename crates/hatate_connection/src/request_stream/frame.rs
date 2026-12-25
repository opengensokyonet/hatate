//! The frames of a request stream as values, and decoding the next one from
//! an access to the receiving component.
use core::fmt;

use hatate_wire::{
    frame::DataFrameType,
    stream::{next_known_frame_lent, read_first_frame_lent},
};
use nitori_call::{ProvideAccess, ReceiverAccess};
use nitori_codec::{
    DecodeFrom, DecodeOn,
    staged::{KeepsIo, MapIo},
};
use nitori_io::Value;
use sakuya_var_int::{VarInt, VarIntField};

use super::{
    CollectHeaders, RequestStreamReader,
    lend::{Frames, with_http, with_stream},
    receive::{
        ConnectionOf, HttpReceiveEnd, HttpReceiveSource, MetaOf, Next, ReadErrorOf, RoleOf, Seen,
    },
    section::{BuiltBy, Settled, read_section},
};
use crate::{BuildHeaders, RequestStreamRole, SharedConnection, origins::ReadsOf};

/// A frame that carries a message: HEADERS or DATA.
///
/// Decoded from a [`RequestStreamReader`] as `Option<FrameOf<B, _>>`, which is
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

/// The two fields of a received frame header, each with its original
/// encoding width and the combined metadata of its own bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameHeader<T, M = ()> {
    /// The type of the frame.
    pub r#type: Value<VarIntField<T>, M>,
    /// The length of its payload in bytes.
    pub length: Value<VarIntField<VarInt>, M>,
}

impl<T, M: Clone> FrameHeader<T, &M> {
    /// Keep the header beyond the borrow of the frame stream.
    pub(super) fn cloned(self) -> FrameHeader<T, M> {
        FrameHeader {
            r#type: Value {
                value: self.r#type.value,
                metadata: self.r#type.metadata.clone(),
            },
            length: Value {
                value: self.length.value,
                metadata: self.length.metadata.clone(),
            },
        }
    }
}

/// A HEADERS frame that was read, with the reader `R` it was read from.
pub struct ReceivedHeaders<B: BuildHeaders, R> {
    /// What the builder made. If it failed, the frame is consumed all the
    /// same, and the reader reads the next one.
    pub headers: Result<B::Output, B::Error>,
    reader: R,
}

impl<B: BuildHeaders, R> ReceivedHeaders<B, R> {
    /// The reader, past this frame.
    pub fn into_reader(self) -> R {
        self.reader
    }
}

impl<B: BuildHeaders<Output: fmt::Debug, Error: fmt::Debug>, R> fmt::Debug
    for ReceivedHeaders<B, R>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedHeaders")
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

impl<B: BuildHeaders, R> MapIo for ReceivedHeaders<B, R> {
    type Io = R;
    type With<U> = ReceivedHeaders<B, U>;

    fn map_io<U>(self, f: impl FnOnce(R) -> U) -> ReceivedHeaders<B, U> {
        ReceivedHeaders {
            headers: self.headers,
            reader: f(self.reader),
        }
    }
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

impl<P: MapIo, D: MapIo<Io = P::Io>> MapIo for RequestStreamFrame<P, D> {
    type Io = P::Io;
    type With<U> = RequestStreamFrame<P::With<U>, D::With<U>>;

    fn map_io<U>(self, f: impl FnOnce(P::Io) -> U) -> Self::With<U> {
        match self {
            Self::Headers(headers) => RequestStreamFrame::Headers(headers.map_io(f)),
            Self::Data(payload) => RequestStreamFrame::Data(payload.map_io(f)),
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
    ReceivedHeaders<B, R>,
    DataPayload<R, <<R as ProvideAccess>::AccessFamily as HttpFamily>::Metadata>,
>;

/// The next frame read from a reader held by value, which is given back when
/// the message ended.
#[derive(Debug)]
pub enum NextFrame<F, R> {
    /// A frame, which has the reader.
    Frame(F),
    /// The message ended.
    Ended(R),
}

impl<F: MapIo> MapIo for NextFrame<F, F::Io> {
    type Io = F::Io;
    type With<U> = NextFrame<F::With<U>, U>;

    fn map_io<U>(self, f: impl FnOnce(F::Io) -> U) -> Self::With<U> {
        match self {
            Self::Frame(frame) => NextFrame::Frame(frame.map_io(f)),
            Self::Ended(io) => NextFrame::Ended(f(io)),
        }
    }
}

/// A frame that was read, without the reader.
pub(super) enum Decoded<B: BuildHeaders, M> {
    Headers(BuiltBy<B>),
    Data(FrameHeader<DataFrameType, M>),
}

impl<B: BuildHeaders, M> Decoded<B, M> {
    fn attach<R>(self, reader: R) -> RequestStreamFrame<ReceivedHeaders<B, R>, DataPayload<R, M>> {
        match self {
            Self::Headers(headers) => {
                RequestStreamFrame::Headers(ReceivedHeaders { headers, reader })
            }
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

// `Option` is not of this crate, so the reader has to be named: a
// `RequestStreamReader` held by value, and a borrow of one.
macro_rules! optional_frame {
    ([$($lifetimes:tt)*] $reader:ty) => {
        impl<$($lifetimes)*, E, B> DecodeOn<&'x mut $reader> for Option<FrameOf<B, $reader>>
        where
            E: HttpReceiveEnd,
            B: CollectHeaders<ConnectionOf<E>>,
        {
            type Error = ReadErrorOf<ConnectionOf<E>>;
            type Decoded = Option<KeepsIo<FrameOf<B, $reader>>>;
            type DecodingOn = impl Future<Output = Result<Self::Decoded, Self::Error>>;

            fn decode_on(io: &'x mut $reader) -> Self::DecodingOn {
                async move {
                    let frame = next_frame::<_, ConnectionOf<E>, RoleOf<E>, B>(io).await?;
                    Ok(frame.map(|frame| KeepsIo::new(|io| frame.attach(io))))
                }
            }
        }
    };
}
optional_frame!(['x] RequestStreamReader<E>);
optional_frame!(['x, 'r] &'r mut RequestStreamReader<E>);

impl<'x, A, S, R, B> DecodeOn<&'x mut A>
    for NextFrame<RequestStreamFrame<ReceivedHeaders<B, A>, DataPayload<A, MetaOf<S>>>, A>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpReceiveSource<S, R>>,
    B: CollectHeaders<S>,
{
    type Error = ReadErrorOf<S>;
    type Decoded = KeepsIo<Self>;
    type DecodingOn = impl Future<Output = Result<KeepsIo<Self>, Self::Error>>;

    fn decode_on(io: &'x mut A) -> Self::DecodingOn {
        async move {
            let frame = next_frame::<A, S, R, B>(io).await?;
            Ok(KeepsIo::new(|io| match frame {
                Some(frame) => NextFrame::Frame(frame.attach(io)),
                None => NextFrame::Ended(io),
            }))
        }
    }
}

impl<E: HttpReceiveEnd> RequestStreamReader<E> {
    /// Decodes the next frame from this reader, or `None` when the message
    /// ended: `Option::<FrameOf<B, &mut Self>>::decode_from(self)`.
    pub fn next_frame<B: CollectHeaders<ConnectionOf<E>>>(
        &mut self,
    ) -> impl Future<Output = Result<Option<FrameOf<B, &mut Self>>, ReadErrorOf<ConnectionOf<E>>>>
    {
        Option::<FrameOf<B, &mut Self>>::decode_from(self)
    }
}
